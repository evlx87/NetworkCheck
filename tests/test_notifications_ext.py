#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты ncheck.server.notifications.

Закрывают ветки, не покрытые tests/test_notifications.py:
некорректные webhook_timeout_seconds / dedup_window_hours, SMTP без host,
webhook с не-2xx ответом, отправка e-mail (SMTP/SMTP_SSL, starttls,
login, ошибки quit/send), Telegram Bot API (успех и ошибки API),
замыкания каналов email/telegram в iter_channels и сквозная доставка
по всем каналам на моках. Реальных сетевых вызовов нет.
"""

import smtplib
import urllib.request

import pytest

from ncheck import db, settings
from ncheck.server import notifications


@pytest.fixture(autouse=True)
def _isolated_settings():
    """Конфиг не зависит от config.toml разработчика."""
    settings.reset_settings()
    yield
    settings.reset_settings()


def make_cfg(**overrides):
    """Полный набор настроек уведомлений для тестов (изолирован от конфига)."""
    cfg = {
        "enabled": True,
        "dedup_window_hours": 24.0,
        "event_types": {"IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE",
                        "DEVICE_ONLINE"},
        "webhook_url": "",
        "webhook_timeout": 5.0,
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "smtp_from": "",
        "smtp_to": "",
        "smtp_to_list": [],
        "smtp_starttls": True,
        "smtp_ssl": False,
        "telegram_bot_token": "",
        "telegram_chat_id": "",
    }
    cfg.update(overrides)
    if cfg["smtp_to"]:
        cfg["smtp_to_list"] = [
            part.strip() for part in cfg["smtp_to"].split(",") if part.strip()
        ]
    return cfg


class _FakeResponse:
    """Контекст-менеджер, имитирующий объект ответа urllib.request.urlopen."""

    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def read(self):
        return self._body


# --- validate_config: числовые ветки ошибок ----------------------------------

def test_validate_config_rejects_bad_webhook_timeout():
    """webhook_timeout_seconds <= 0 или не число — ошибка валидации."""
    errors = notifications.validate_config({"webhook_timeout_seconds": 0})
    assert any("webhook_timeout_seconds" in e for e in errors)

    errors = notifications.validate_config({"webhook_timeout_seconds": -5})
    assert any("webhook_timeout_seconds" in e for e in errors)

    errors = notifications.validate_config({"webhook_timeout_seconds": "abc"})
    assert any("webhook_timeout_seconds" in e for e in errors)


def test_validate_config_rejects_bad_dedup_window():
    """dedup_window_hours < 0 или не число — ошибка валидации."""
    errors = notifications.validate_config({"dedup_window_hours": -1})
    assert any("dedup_window_hours" in e for e in errors)

    errors = notifications.validate_config({"dedup_window_hours": "x"})
    assert any("dedup_window_hours" in e for e in errors)


def test_validate_config_smtp_without_host():
    """Почта настроена (from/to), но smtp_host пуст — ровно одна ошибка."""
    errors = notifications.validate_config(
        {"smtp_from": "nc@example.com", "smtp_to": "admin@example.com"}
    )
    assert any("smtp_host" in e for e in errors)
    assert not any("smtp_from" in e for e in errors)
    assert not any("smtp_to" in e for e in errors)


# --- send_webhook: ветки успешного ответа и не-2xx ---------------------------

def test_send_webhook_success(monkeypatch):
    """Успешный POST: запрос собран корректно, таймаут проброшен."""
    captured = {}

    def fake_urlopen(request, timeout=None):
        captured["request"] = request
        captured["timeout"] = timeout
        return _FakeResponse(status=204)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    notifications.send_webhook(
        "https://example.com/hook", {"x": "привет"}, timeout=3.5
    )
    assert captured["timeout"] == 3.5
    assert captured["request"].full_url == "https://example.com/hook"
    assert captured["request"].get_method() == "POST"


def test_send_webhook_raises_on_error_status(monkeypatch):
    """HTTP 500 от webhook — send_webhook бросает RuntimeError."""

    def fake_urlopen(request, timeout=None):
        return _FakeResponse(status=500)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match="HTTP 500"):
        notifications.send_webhook("http://127.0.0.1:1/hook", {"a": 1})


# --- send_email: SMTP/SMTP_SSL, starttls, login, ошибки ----------------------

class _FakeSMTP:
    """Записывает вызовы SMTP-клиента для проверок в тестах."""

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.starttls_called = False
        self.login_calls = []
        self.messages = []
        self.quit_called = False
        self.send_error = None

    def starttls(self):
        self.starttls_called = True

    def login(self, user, password):
        self.login_calls.append((user, password))

    def send_message(self, message):
        if self.send_error is not None:
            raise self.send_error
        self.messages.append(message)

    def quit(self):
        self.quit_called = True


@pytest.fixture
def smtp_mock(monkeypatch):
    """Подменяет smtplib.SMTP и smtplib.SMTP_SSL, фиксируя создания."""
    state = {"plain": [], "ssl": [], "send_error": None}

    def make(kind):
        def factory(host, port, timeout=None):
            server = _FakeSMTP(host, port, timeout=timeout)
            server.send_error = state["send_error"]
            state[kind].append(server)
            return server
        return factory

    monkeypatch.setattr(smtplib, "SMTP", make("plain"))
    monkeypatch.setattr(smtplib, "SMTP_SSL", make("ssl"))
    return state


def test_send_email_plain_starttls_login(smtp_mock):
    """Обычный SMTP со starttls и логином: полный сценарий отправки."""
    cfg = make_cfg(
        smtp_host="smtp.example.com", smtp_port=587,
        smtp_user="user", smtp_password="secret",
        smtp_from="nc@example.com", smtp_to="a@x.com, b@y.com",
        smtp_starttls=True, smtp_ssl=False,
    )
    notifications.send_email(cfg, "Тема письма", "Тело письма")

    assert smtp_mock["ssl"] == [], "smtp_ssl=False не создаёт SMTP_SSL"
    assert len(smtp_mock["plain"]) == 1
    server = smtp_mock["plain"][0]
    assert server.host == "smtp.example.com"
    assert server.port == 587
    assert server.timeout == 30
    assert server.starttls_called
    assert server.login_calls == [("user", "secret")]
    assert len(server.messages) == 1
    message = server.messages[0]
    assert message["Subject"] == "Тема письма"
    assert message["From"] == "nc@example.com"
    assert message["To"] == "a@x.com, b@y.com"
    assert server.quit_called


def test_send_email_ssl_no_starttls_no_login(smtp_mock):
    """smtp_ssl=True: используется SMTP_SSL, starttls и login не вызываются."""
    cfg = make_cfg(
        smtp_host="smtp.example.com", smtp_port=465,
        smtp_from="nc@example.com", smtp_to="a@x.com",
        smtp_starttls=True, smtp_ssl=True,
    )
    notifications.send_email(cfg, "Тема", "Тело")

    assert smtp_mock["plain"] == []
    assert len(smtp_mock["ssl"]) == 1
    server = smtp_mock["ssl"][0]
    assert server.port == 465
    assert not server.starttls_called, "starttls не вызывается при SMTP_SSL"
    assert server.login_calls == []
    assert len(server.messages) == 1
    assert server.quit_called


def test_send_email_no_starttls_no_login(smtp_mock):
    """starttls=False и пустой пользователь: только send_message и quit."""
    cfg = make_cfg(
        smtp_host="smtp.example.com", smtp_from="nc@example.com",
        smtp_to="a@x.com", smtp_starttls=False,
    )
    notifications.send_email(cfg, "Тема", "Тело")

    server = smtp_mock["plain"][0]
    assert not server.starttls_called
    assert server.login_calls == []
    assert len(server.messages) == 1
    assert server.quit_called


def test_send_email_quit_error_swallowed(smtp_mock, monkeypatch):
    """Ошибка при quit() глотается: send_email не бросает исключение."""

    def bad_quit(self):
        self.quit_called = True
        raise OSError("соединение уже закрыто")

    monkeypatch.setattr(_FakeSMTP, "quit", bad_quit)
    cfg = make_cfg(
        smtp_host="smtp.example.com", smtp_from="nc@example.com",
        smtp_to="a@x.com",
    )
    notifications.send_email(cfg, "Тема", "Тело")  # не должно бросить
    assert smtp_mock["plain"][0].quit_called


def test_send_email_send_error_propagates_and_quits(smtp_mock):
    """Ошибка send_message пробрасывается наружу, но quit() всё равно зовётся."""
    smtp_mock["send_error"] = smtplib.SMTPException("smtp упал")
    cfg = make_cfg(
        smtp_host="smtp.example.com", smtp_from="nc@example.com",
        smtp_to="a@x.com",
    )
    with pytest.raises(smtplib.SMTPException):
        notifications.send_email(cfg, "Тема", "Тело")
    assert smtp_mock["plain"][0].quit_called


# --- send_telegram: Bot API ---------------------------------------------------

def test_send_telegram_ok(monkeypatch):
    """Успешный ответ Bot API: URL и тело запроса собраны верно."""
    captured = {}

    def fake_urlopen(request, timeout=None):
        captured["request"] = request
        captured["timeout"] = timeout
        return _FakeResponse(status=200, body=b'{"ok": true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    notifications.send_telegram(
        {"telegram_bot_token": "42:TOKEN", "telegram_chat_id": "777"},
        "Привет",
    )
    assert captured["timeout"] == 15
    assert captured["request"].full_url == (
        "https://api.telegram.org/bot42:TOKEN/sendMessage"
    )
    body = captured["request"].data.decode("utf-8")
    assert "chat_id=777" in body
    assert "text=" in body


def test_send_telegram_api_error_with_description(monkeypatch):
    """ok=false с description — RuntimeError с текстом из ответа API."""
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda request, timeout=None: _FakeResponse(
            body=b'{"ok": false, "description": "Bad Request: chat not found"}'
        ),
    )
    with pytest.raises(RuntimeError, match="chat not found"):
        notifications.send_telegram(
            {"telegram_bot_token": "t", "telegram_chat_id": "1"}, "x"
        )


def test_send_telegram_api_error_without_description(monkeypatch):
    """ok=false без description — RuntimeError с сообщением по умолчанию."""
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda request, timeout=None: _FakeResponse(body=b'{"ok": false}'),
    )
    with pytest.raises(RuntimeError, match="неизвестная ошибка"):
        notifications.send_telegram(
            {"telegram_bot_token": "t", "telegram_chat_id": "1"}, "x"
        )


# --- iter_channels: замыкания email и telegram --------------------------------

def test_iter_channels_email_sender_calls_send_email(monkeypatch):
    """Канал email вызывает send_email с (cfg, subject, text)."""
    calls = []
    monkeypatch.setattr(
        notifications, "send_email",
        lambda cfg, subject, text: calls.append((cfg, subject, text)),
    )
    cfg = make_cfg(smtp_host="smtp.example.com", smtp_from="f@x",
                   smtp_to="t@x")
    channels = dict(notifications.iter_channels(cfg))
    assert "email" in channels
    channels["email"]({"id": 1}, "Тема", "Тело")
    assert calls == [(cfg, "Тема", "Тело")]


def test_iter_channels_telegram_sender_calls_send_telegram(monkeypatch):
    """Канал telegram вызывает send_telegram с (cfg, text)."""
    calls = []
    monkeypatch.setattr(
        notifications, "send_telegram",
        lambda cfg, text: calls.append((cfg, text)),
    )
    cfg = make_cfg(telegram_bot_token="t", telegram_chat_id="1")
    channels = dict(notifications.iter_channels(cfg))
    assert "telegram" in channels
    channels["telegram"]({"id": 1}, "Тема", "Текст")
    assert calls == [(cfg, "Текст")]


# --- Сквозная доставка по всем каналам на моках -------------------------------

def test_notify_pending_events_all_channels_mocked(monkeypatch, tmp_path):
    """Одно событие доставляется сразу в три скормоленных мока канала."""
    sent = []
    monkeypatch.setattr(
        notifications, "send_webhook",
        lambda url, payload, timeout=10.0: sent.append(("webhook", url)),
    )
    monkeypatch.setattr(
        notifications, "send_email",
        lambda cfg, subject, text: sent.append(("email", cfg["smtp_host"])),
    )
    monkeypatch.setattr(
        notifications, "send_telegram",
        lambda cfg, text: sent.append(("telegram", cfg["telegram_chat_id"])),
    )

    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "DEVICE_NEW", ip="10.0.0.77", dedup_hours=24)
        conn.commit()
    finally:
        conn.close()

    cfg = make_cfg(
        webhook_url="http://example.com/hook",
        smtp_host="smtp.example.com", smtp_from="f@x", smtp_to="t@x",
        telegram_bot_token="t", telegram_chat_id="1",
    )
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats == {"events": 1, "delivered": 3, "failed": 0}
    assert {name for name, _ in sent} == {"webhook", "email", "telegram"}


# ---------- R27: ретрай частичного сбоя по каналам ----------------------------

def test_fetch_unnotified_events_requires_all_configured_channels(tmp_path):
    """Событие выбирается, пока не доставлено по каждому настроенному каналу."""
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "DEVICE_NEW", ip="10.0.0.78", dedup_hours=24)
        conn.commit()
        event_id = conn.execute("SELECT id FROM events").fetchone()["id"]

        # Нет настроенных каналов — не выбираем ничего.
        assert notifications.fetch_unnotified_events(conn, []) == []
        # Ни одной доставки — событие выбирается.
        assert len(notifications.fetch_unnotified_events(
            conn, ["webhook", "email"])) == 1
        # Один канал из двух доставлен — событие всё ещё нужно для повтора.
        conn.execute(
            "INSERT INTO notification_log (event_id, channel, sent_at) "
            "VALUES (?, 'webhook', ?)",
            (event_id, "2026-01-01T00:00:00+00:00"),
        )
        conn.commit()
        assert len(notifications.fetch_unnotified_events(
            conn, ["webhook", "email"])) == 1
        # Оба канала доставлены — событие больше не выбирается.
        conn.execute(
            "INSERT INTO notification_log (event_id, channel, sent_at) "
            "VALUES (?, 'email', ?)",
            (event_id, "2026-01-01T00:00:00+00:00"),
        )
        conn.commit()
        assert notifications.fetch_unnotified_events(
            conn, ["webhook", "email"]) == []
    finally:
        conn.close()


def test_notify_pending_events_partial_failure_retries_failed_channel(
    monkeypatch, tmp_path
):
    """webhook доставил, email упал: повтор трогает только email (R27)."""
    webhook_calls = []
    monkeypatch.setattr(
        notifications, "send_webhook",
        lambda url, payload, timeout=10.0: webhook_calls.append(url),
    )

    def broken_email(cfg, subject, text):
        raise RuntimeError("smtp недоступен")

    monkeypatch.setattr(notifications, "send_email", broken_email)

    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "DEVICE_NEW", ip="10.0.0.79", dedup_hours=24)
        conn.commit()
    finally:
        conn.close()

    cfg = make_cfg(
        webhook_url="http://example.com/hook",
        smtp_host="smtp.example.com", smtp_from="f@x", smtp_to="t@x",
    )

    # Первый запуск: webhook доставлен, email упал.
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats == {"events": 1, "delivered": 1, "failed": 1}
    assert webhook_calls == ["http://example.com/hook"]

    # Второй запуск: событие снова видно (email не доставлен), но webhook
    # не дублируется — повторяется только упавший канал.
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats == {"events": 1, "delivered": 0, "failed": 1}
    assert webhook_calls == ["http://example.com/hook"]

    # Email починился: событие добирается, снова только по email.
    monkeypatch.setattr(
        notifications, "send_email", lambda cfg, subject, text: None
    )
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats == {"events": 1, "delivered": 1, "failed": 0}
    assert webhook_calls == ["http://example.com/hook"]

    # Все каналы доставлены — событий нет.
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats["events"] == 0
