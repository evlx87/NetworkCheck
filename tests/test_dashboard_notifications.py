#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Покрытие ``/api/notifications*`` — состояние каналов и тест доставки.

Конфигурация изолируется monkeypatch'ем ``notifications.get_settings``,
сеть — monkeypatch'ем ``urlopen``/``smtplib`` (автофикстура блокирует
случайные сетевые вызовы). Рабочий config.toml и реальные каналы не
затрагиваются; временная БД — фикстура conftest ``tmp_db_path``.
"""

import json
import smtplib
import urllib.error
import urllib.request

import pytest

from ncheck.server import notifications


@pytest.fixture(autouse=True)
def _no_real_channels(monkeypatch):
    """Сетевые вызовы в тесте запрещены, кроме явных подмен."""

    def blocked(*args, **kwargs):
        raise AssertionError("Реальный сетевой вызов в тесте")

    monkeypatch.setattr(urllib.request, "urlopen", blocked)
    monkeypatch.setattr(smtplib, "SMTP", blocked)
    monkeypatch.setattr(smtplib, "SMTP_SSL", blocked)


def make_cfg(**overrides):
    """Полный набор настроек уведомлений (изолирован от config.toml)."""
    cfg = {
        "enabled": True,
        "dedup_window_hours": 24.0,
        "event_types": {"IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE"},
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


def _set_cfg(monkeypatch, **overrides):
    monkeypatch.setattr(
        notifications, "get_settings", lambda: make_cfg(**overrides)
    )


class TestNotificationsStatus:
    def test_empty_config_shows_unconfigured(self, api_client, monkeypatch):
        _set_cfg(monkeypatch)
        data = api_client.get("/api/notifications").get_json()
        assert data["enabled"] is True
        names = {c["name"] for c in data["channels"]}
        assert names == {"webhook", "email", "telegram"}
        assert all(c["configured"] is False for c in data["channels"])
        assert data["pending_events"] == 0

    def test_webhook_detail_masked(self, api_client, monkeypatch):
        _set_cfg(
            monkeypatch,
            webhook_url="https://hooks.example.com/abc?token=hidden",
        )
        data = api_client.get("/api/notifications").get_json()
        webhook = next(
            c for c in data["channels"] if c["name"] == "webhook"
        )
        assert webhook["configured"] is True
        assert "hooks.example.com" in webhook["detail"]
        assert "hidden" not in json.dumps(webhook, ensure_ascii=False)

    def test_secrets_never_returned(self, api_client, monkeypatch):
        _set_cfg(
            monkeypatch,
            telegram_bot_token="tok-SECRETTOKEN-9x7",
            telegram_chat_id="42",
            smtp_password="pass-SECRETPASS-4k2",
            smtp_host="smtp.corp",
            smtp_from="alerts@corp",
            smtp_to="netops@corp",
        )
        body = json.dumps(
            api_client.get("/api/notifications").get_json(),
            ensure_ascii=False,
        )
        assert "tok-SECRETTOKEN-9x7" not in body
        assert "pass-SECRETPASS-4k2" not in body
        # Неконфиденциальные детали при этом видны.
        assert "chat 42" in body
        assert "smtp.corp:587" in body

    def test_delivery_stats_from_log(self, api_client, tmp_db_path,
                                     monkeypatch):
        _set_cfg(monkeypatch, webhook_url="https://hooks.example.com/x")
        from ncheck.server import store as store_mod
        conn = store_mod.get_server_connection(tmp_db_path)
        try:
            #notification_log.event_id -> events.id (FK): сначала событие.
            cur = conn.execute(
                "INSERT INTO events (event_type, ip) VALUES (?, ?)",
                ("DEVICE_NEW", "192.0.2.10"),
            )
            conn.execute(
                """
                INSERT INTO notification_log (event_id, channel, sent_at)
                VALUES (?, ?, ?)
                """,
                (cur.lastrowid, "webhook", "2026-12-20T09:00:00+00:00"),
            )
            conn.commit()
        finally:
            conn.close()
        data = api_client.get("/api/notifications").get_json()
        webhook = next(
            c for c in data["channels"] if c["name"] == "webhook"
        )
        assert webhook["delivered"] == 1
        assert webhook["last_sent_at"] == "2026-12-20T09:00:00+00:00"

    def test_viewer_forbidden(self, viewer_client, monkeypatch):
        _set_cfg(monkeypatch)
        assert viewer_client.get("/api/notifications").status_code == 403
        assert viewer_client.post(
            "/api/notifications/test", json={"channel": "webhook"}
        ).status_code == 403

    def test_open_mode_status(self, open_client, monkeypatch):
        """При auth_required = false состояние доступно (старая модель)."""
        _set_cfg(monkeypatch)
        assert open_client.get("/api/notifications").status_code == 200


class TestNotificationsTest:
    def test_unconfigured_channel_409(self, api_client, monkeypatch):
        _set_cfg(monkeypatch)
        response = api_client.post(
            "/api/notifications/test", json={"channel": "webhook"}
        )
        assert response.status_code == 409
        assert "не настроен" in response.get_json()["error"]

    def test_bad_params_400(self, api_client, monkeypatch):
        _set_cfg(monkeypatch)
        assert api_client.post(
            "/api/notifications/test", json={"channel": "sms"}
        ).status_code == 400
        assert api_client.post(
            "/api/notifications/test", data="x", content_type="text/plain"
        ).status_code == 400

    def test_webhook_success_and_audit(self, api_client, monkeypatch):
        _set_cfg(monkeypatch, webhook_url="https://hooks.example.com/x")
        captured = {}

        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return FakeResponse()

        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
        response = api_client.post(
            "/api/notifications/test", json={"channel": "webhook"}
        )
        assert response.status_code == 200
        assert response.get_json()["ok"] is True
        assert captured["url"] == "https://hooks.example.com/x"
        assert captured["body"]["subject"] == "[NetworkCheck] Тестовое уведомление"
        actions = [
            item["action"]
            for item in api_client.get("/api/audit?limit=50").get_json()["items"]
        ]
        assert "notification_test" in actions

    def test_webhook_failure_502_audited(self, api_client, monkeypatch):
        _set_cfg(monkeypatch, webhook_url="https://hooks.example.com/x")

        def boom(req, timeout=None):
            raise urllib.error.URLError("connection refused")

        monkeypatch.setattr(urllib.request, "urlopen", boom)
        response = api_client.post(
            "/api/notifications/test", json={"channel": "webhook"}
        )
        assert response.status_code == 502
        actions = [
            item["action"]
            for item in api_client.get("/api/audit?limit=50").get_json()["items"]
        ]
        assert "notification_test_failed" in actions

    def test_email_success(self, api_client, monkeypatch):
        _set_cfg(
            monkeypatch,
            smtp_host="smtp.test",
            smtp_port=587,
            smtp_from="alerts@test",
            smtp_to="netops@test",
        )

        class FakeSMTP:
            instances = []

            def __init__(self, host, port, timeout=None):
                self.host = host
                self.sent = None
                FakeSMTP.instances.append(self)

            def starttls(self):
                pass

            def login(self, user, password):
                pass

            def send_message(self, message):
                self.sent = message

            def quit(self):
                pass

        monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
        response = api_client.post(
            "/api/notifications/test", json={"channel": "email"}
        )
        assert response.status_code == 200
        assert FakeSMTP.instances
        assert (
            FakeSMTP.instances[0].sent["Subject"]
            == "[NetworkCheck] Тестовое уведомление"
        )
