#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 3.3: запись событий с дедупликацией и доставка уведомлений.

Приёмка плана: «событие из скана доставляется в тестовый webhook;
повторно не дублируется; конфиг валидируется». Webhook-тест поднимает
локальный HTTP-сервер — внешняя сеть не нужна.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


def make_device(ip, macs, status, timestamp):
    return {
        "ip": ip,
        "macs": macs,
        "hostname": "host-" + ip.rsplit(".", 1)[-1],
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "open_ports": [],
        "banners": {},
        "snmp": {},
        "smb": None,
        "conflict": False,
        "online": status in ("occupied", "conflict"),
        "passive_only": False,
        "last_seen": timestamp,
        "status": status,
    }


class _WebhookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self.server.received.append((self.path, body))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *args):
        pass


@pytest.fixture
def webhook_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WebhookHandler)
    server.received = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


# --- Схема: миграция v2 (notification_log) ----------------------------------

def test_notification_log_migration_applied(tmp_path):
    path = str(tmp_path / "m.db")
    applied = db.init_db(path)
    assert applied == list(range(1, db.SCHEMA_VERSION + 1))
    conn = db.get_connection(path)
    try:
        tables = {
            row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "notification_log" in tables
        assert db.current_schema_version(conn) == db.SCHEMA_VERSION
    finally:
        conn.close()


# --- record_event: дедупликация ---------------------------------------------

def test_record_event_dedup_within_window(tmp_path):
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        first = db.record_event(conn, "IP_CONFLICT", ip="10.0.0.5",
                                details="a", dedup_hours=24)
        second = db.record_event(conn, "IP_CONFLICT", ip="10.0.0.5",
                                 details="b", dedup_hours=24)
        assert first is not None
        assert second is None, "повтор в окне дедупликации не пишется"
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM events").fetchone()["n"] == 1

        other_ip = db.record_event(conn, "IP_CONFLICT", ip="10.0.0.6",
                                   dedup_hours=24)
        assert other_ip is not None, "другой IP — отдельное событие"

        no_dedup = db.record_event(conn, "IP_CONFLICT", ip="10.0.0.5",
                                   dedup_hours=0)
        assert no_dedup is not None, "dedup_hours=0 отключает дедупликацию"
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM events").fetchone()["n"] == 3
        conn.commit()
    finally:
        conn.close()


def test_record_event_window_expired_writes_again(tmp_path):
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        old = db.record_event(
            conn, "DEVICE_OFFLINE", ip="10.0.0.7",
            created_at="2020-01-01T00:00:00+00:00", dedup_hours=24,
        )
        fresh = db.record_event(conn, "DEVICE_OFFLINE", ip="10.0.0.7",
                                dedup_hours=24)
        assert old is not None
        assert fresh is not None, "вне окна дедупликация не срабатывает"
        conn.commit()
    finally:
        conn.close()


# --- События жизненного цикла из снимков ------------------------------------

def test_save_snapshot_writes_device_lifecycle_events(tmp_path):
    path = str(tmp_path / "n.db")
    first = {
        "timestamp": "2026-12-20T10:00:00+00:00",
        "subnet": "192.168.0.0/24",
        "total_hosts": 254, "online_count": 1, "offline_count": 0,
        "passive_count": 0,
        "devices": [
            make_device("192.168.0.10", ["AA:BB:CC:00:00:01"],
                        "occupied", "2026-12-20T10:00:00+00:00"),
        ],
    }
    db.save_snapshot_to_db(first, db_path=path, mode="scan")

    conn = db.get_connection(path)
    try:
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM events").fetchone()["n"] == 0, \
            "первый скан не порождает событий жизненного цикла"
    finally:
        conn.close()

    second = {
        "timestamp": "2026-12-20T11:00:00+00:00",
        "subnet": "192.168.0.0/24",
        "total_hosts": 254, "online_count": 1, "offline_count": 1,
        "passive_count": 0,
        "devices": [
            make_device("192.168.0.10", ["AA:BB:CC:00:00:01"],
                        "offline", "2026-12-20T10:00:00+00:00"),
            make_device("192.168.0.20", ["AA:BB:CC:00:00:02"],
                        "occupied", "2026-12-20T11:00:00+00:00"),
        ],
    }
    db.save_snapshot_to_db(second, db_path=path, mode="scan")

    conn = db.get_connection(path)
    try:
        events = {
            row["event_type"]: row["ip"]
            for row in conn.execute(
                "SELECT event_type, ip FROM events ORDER BY id"
            )
        }
        assert events.get("DEVICE_NEW") == "192.168.0.20"
        assert events.get("DEVICE_OFFLINE") == "192.168.0.10"
    finally:
        conn.close()


def test_save_snapshot_dedups_repeated_conflicts(tmp_path):
    path = str(tmp_path / "n.db")
    conflict_snapshot = {
        "timestamp": "2026-12-20T10:00:00+00:00",
        "subnet": "192.168.0.0/24",
        "total_hosts": 254, "online_count": 1, "offline_count": 0,
        "passive_count": 0,
        "devices": [{
            **make_device("192.168.0.30", ["AA:BB:CC:00:00:03"],
                          "occupied", "2026-12-20T10:00:00+00:00"),
            "conflict": True,
        }],
    }
    db.save_snapshot_to_db(conflict_snapshot, db_path=path, mode="scan")
    again = {**conflict_snapshot,
             "timestamp": "2026-12-20T11:00:00+00:00"}
    db.save_snapshot_to_db(again, db_path=path, mode="scan")

    conn = db.get_connection(path)
    try:
        conflicts = conn.execute(
            "SELECT COUNT(*) AS n FROM events WHERE event_type = 'IP_CONFLICT'"
        ).fetchone()["n"]
        assert conflicts == 1, "повторный конфликт в окне дедупликации"
    finally:
        conn.close()


# --- Доставка в webhook ------------------------------------------------------

def test_notify_delivers_to_webhook_once(webhook_server, tmp_path):
    url = f"http://127.0.0.1:{webhook_server.server_address[1]}/hook"
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "IP_CONFLICT", ip="10.0.0.5",
                        details='{"macs": []}', dedup_hours=24)
        conn.commit()
    finally:
        conn.close()

    cfg = make_cfg(webhook_url=url)
    first = notifications.notify_pending_events(path, cfg=cfg)
    assert first["events"] == 1
    assert first["delivered"] == 1
    assert first["failed"] == 0
    assert len(webhook_server.received) == 1

    payload = json.loads(webhook_server.received[0][1].decode("utf-8"))
    assert payload["source"] == "networkcheck"
    assert payload["event"]["event_type"] == "IP_CONFLICT"
    assert payload["event"]["ip"] == "10.0.0.5"
    assert "Конфликт" in payload["subject"]

    # Повторный запуск: событие уже в notification_log — доставки нет.
    second = notifications.notify_pending_events(path, cfg=cfg)
    assert second["events"] == 0
    assert len(webhook_server.received) == 1


def test_notify_skips_unconfigured_event_types(webhook_server, tmp_path):
    url = f"http://127.0.0.1:{webhook_server.server_address[1]}/hook"
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "IP_CONFLICT", ip="10.0.0.5", dedup_hours=24)
        conn.commit()
    finally:
        conn.close()
    cfg = make_cfg(webhook_url=url, event_types={"DEVICE_NEW"})
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats["events"] == 0
    assert webhook_server.received == []


def test_notify_disabled_does_nothing(webhook_server, tmp_path):
    url = f"http://127.0.0.1:{webhook_server.server_address[1]}/hook"
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "DEVICE_NEW", ip="10.0.0.8", dedup_hours=24)
        conn.commit()
    finally:
        conn.close()
    cfg = make_cfg(webhook_url=url, enabled=False)
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats == {"events": 0, "delivered": 0, "failed": 0}
    assert webhook_server.received == []


def test_notify_counts_failed_delivery(tmp_path):
    # Доставка на заведомо закрытый порт падает; событие не логируется как
    # доставленное и будет повторено при следующем запуске.
    path = str(tmp_path / "n.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        db.record_event(conn, "DEVICE_NEW", ip="10.0.0.9", dedup_hours=24)
        conn.commit()
    finally:
        conn.close()
    cfg = make_cfg(webhook_url="http://127.0.0.1:1/closed")
    stats = notifications.notify_pending_events(path, cfg=cfg)
    assert stats["events"] == 1
    assert stats["failed"] == 1
    assert stats["delivered"] == 0
    # Событие осталось недоставленным: повторная попытка снова его видит.
    again = notifications.notify_pending_events(path, cfg=cfg)
    assert again["events"] == 1


# --- Валидация и сборка сообщений -------------------------------------------

def test_validate_config_ok_by_default():
    assert notifications.validate_config(make_cfg()) == []


def test_validate_config_reports_problems():
    errors = notifications.validate_config(
        {"webhook_url": "notaurl"}
    )
    assert any("webhook_url" in error for error in errors)

    errors = notifications.validate_config(
        {"smtp_host": "smtp.example.com", "smtp_from": "", "smtp_to": ""}
    )
    assert any("smtp_from" in error for error in errors)
    assert any("smtp_to" in error for error in errors)

    errors = notifications.validate_config(
        {"telegram_bot_token": "123:abc", "telegram_chat_id": ""}
    )
    assert any("telegram" in error for error in errors)

    errors = notifications.validate_config({"smtp_port": 99999})
    assert any("smtp_port" in error for error in errors)


def test_build_message_contains_ip_and_title():
    event = {
        "created_at": "2026-12-20T10:00:00+00:00",
        "event_type": "DEVICE_NEW",
        "ip": "10.0.0.9",
        "details": "MAC: AA:BB",
        "hostname": "pc-01",
        "friendly_name": "",
    }
    subject, text = notifications.build_message(event)
    assert "Новое устройство" in subject
    assert "10.0.0.9" in text
    assert "pc-01" in text
    assert "MAC: AA:BB" in text


def test_build_message_subnet_busy_readable():
    details = json.dumps({
        "subnet": "192.168.1.0/24", "busy_pct": 92.3,
        "threshold_pct": 85.0, "free": 18, "total": 252,
    })
    event = {
        "event_type": "SUBNET_BUSY",
        "created_at": "2026-12-28T10:00:00+00:00",
        "ip": "192.168.1.0/24",
        "details": details,
    }
    subject, text = notifications.build_message(event)
    assert subject == "Подсеть заполнена"
    assert "Подсеть: 192.168.1.0/24" in text
    assert "Занято 92.3% (порог 85.0%)" in text
    assert "свободно 18 из 252 адресов" in text


def test_build_message_subnet_busy_broken_details_falls_back():
    event = {
        "event_type": "SUBNET_BUSY",
        "created_at": "2026-12-28T10:00:00+00:00",
        "ip": "10.0.0.0/24",
        "details": "{не json",
    }
    subject, text = notifications.build_message(event)
    assert "Подсеть: 10.0.0.0/24" in text
    assert "Детали: {не json" in text


def test_subnet_busy_in_default_event_types():
    assert "SUBNET_BUSY" in notifications.DEFAULT_EVENT_TYPES
    assert "SUBNET_BUSY" in notifications.EVENT_TITLES


def test_iter_channels_only_configured():
    assert notifications.iter_channels(make_cfg()) == []
    channels = [
        name for name, _ in notifications.iter_channels(
            make_cfg(webhook_url="http://example.com/hook")
        )
    ]
    assert channels == ["webhook"]
    channels = [
        name for name, _ in notifications.iter_channels(
            make_cfg(telegram_bot_token="t", telegram_chat_id="42")
        )
    ]
    assert channels == ["telegram"]


def test_get_settings_reads_env(monkeypatch):
    monkeypatch.setenv("NCHECK_NOTIFY_WEBHOOK_URL", "https://example.com/hook")
    monkeypatch.setenv("NCHECK_NOTIFY_ENABLED", "false")
    monkeypatch.setenv("NCHECK_NOTIFY_DEDUP_HOURS", "6")
    # Переменные окружения применяются при загрузке: сбрасываем кэш.
    settings.reset_settings()
    cfg = notifications.get_settings()
    assert cfg["webhook_url"] == "https://example.com/hook"
    assert cfg["enabled"] is False
    assert cfg["dedup_window_hours"] == 6.0
