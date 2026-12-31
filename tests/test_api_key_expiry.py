#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты пункта 4.4: предупреждение об истечении API-ключей.

Покрывают: поле ``expires_in_days`` в списке ключей, порог 7 дней
(``API_KEY_EXPIRY_WARN_DAYS``), события ``API_KEY_EXPIRING`` с
дедупликацией (одно уведомление на ключ в сутки), текст уведомления без
сырого токена, блок ``api_keys`` в /api/overview и баннер дашборда.
"""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from ncheck import settings
from ncheck.server import auth, notifications, store
from ncheck.timeutil import iso_utc, utc_now

TEMPLATE_PATH = (
    Path(__file__).resolve().parent.parent
    / "ncheck" / "web" / "dashboard.html"
)


@pytest.fixture(autouse=True)
def _isolated_settings():
    """Конфиг не зависит от config.toml разработчика."""
    settings.reset_settings()
    yield
    settings.reset_settings()


def _create_key(conn, ttl_days=None, label="", now=None):
    raw_key, expires_at = auth.create_api_key(
        conn, role="viewer", label=label, ttl_days=ttl_days, now=now
    )
    return raw_key, expires_at


def _key_id(conn, label):
    row = conn.execute(
        "SELECT id FROM api_keys WHERE label = ?", (label,)
    ).fetchone()
    return row["id"]


def _expiry_events(conn):
    return [dict(row) for row in conn.execute(
        "SELECT * FROM events WHERE event_type = 'API_KEY_EXPIRING'"
        " ORDER BY id"
    ).fetchall()]


class TestExpiresInDays:
    """Поле expires_in_days в списке ключей (пункт 4.4)."""

    def test_key_without_ttl_has_null_days(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            _create_key(conn, ttl_days=None, label="forever")
            keys = auth.list_api_keys(conn)
        finally:
            conn.close()
        assert keys[0]["expires_in_days"] is None

    def test_key_with_ttl_has_days_left(self, tmp_db_path):
        now = utc_now()
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            _create_key(conn, ttl_days=30, label="monthly",
                        now=iso_utc(now))
            keys = auth.list_api_keys(conn, now=iso_utc(now))
        finally:
            conn.close()
        assert keys[0]["expires_in_days"] == 30

    def test_api_key_days_left_rounding(self):
        now = utc_now()
        # 3 суток 12 часов — 3 полных дня (округление вниз).
        assert auth.api_key_days_left(
            iso_utc(now + timedelta(days=3, hours=12)), now=now) == 3
        # Истёкший ключ — отрицательное значение.
        assert auth.api_key_days_left(
            iso_utc(now - timedelta(days=1)), now=now) == -1
        # Без срока и при битой метке — None.
        assert auth.api_key_days_left(None) is None
        assert auth.api_key_days_left("не-метка") is None


class TestThreshold:
    """Порог 7 дней: какие ключи попадают в список истекающих."""

    def test_list_expiring_boundary(self, tmp_db_path):
        now = utc_now()
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            for days, label in ((7, "edge-7"), (8, "edge-8"), (1, "soon")):
                _create_key(conn, ttl_days=days, label=label,
                            now=iso_utc(now))
            _create_key(conn, ttl_days=None, label="no-ttl",
                        now=iso_utc(now))
            expiring = auth.list_expiring_api_keys(conn, now=now)
        finally:
            conn.close()
        assert {key["label"] for key in expiring} == {"edge-7", "soon"}
        for key in expiring:
            assert 0 <= key["expires_in_days"] <= (
                auth.API_KEY_EXPIRY_WARN_DAYS
            )

    def test_revoked_and_expired_excluded(self, tmp_db_path):
        now = utc_now()
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            _create_key(conn, ttl_days=2, label="revoked",
                        now=iso_utc(now))
            auth.revoke_api_key(conn, _key_id(conn, "revoked"),
                                now=iso_utc(now))
            # Выпущен 10 дней назад на 1 день — уже истёк.
            _create_key(conn, ttl_days=1, label="expired",
                        now=iso_utc(now - timedelta(days=10)))
            _create_key(conn, ttl_days=2, label="active",
                        now=iso_utc(now))
            expiring = auth.list_expiring_api_keys(conn, now=now)
        finally:
            conn.close()
        assert [key["label"] for key in expiring] == ["active"]


class TestExpiryEvents:
    """События API_KEY_EXPIRING: запись, состав, дедупликация."""

    def test_event_recorded_without_raw_token(self, tmp_db_path):
        now = utc_now()
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw_key, _ = _create_key(conn, ttl_days=3, label="ci-bot",
                                     now=iso_utc(now))
            recorded = auth.record_expiring_api_key_events(
                conn=conn, now=now
            )
            assert recorded == 1
            events = _expiry_events(conn)
            assert len(events) == 1
            event = events[0]
            # Служебный идентификатор ключа в ip-поле — для дедупликации.
            assert event["ip"] == f"api-key:{_key_id(conn, 'ci-bot')}"
            details = json.loads(event["details"])
            assert details["label"] == "ci-bot"
            assert details["role"] == "viewer"
            assert details["days_left"] == 3
            assert details["expires_at"]
            # Сырой токен и его хеш в событии отсутствуют.
            assert raw_key not in event["details"]
            assert raw_key not in (event["ip"] or "")
        finally:
            conn.close()

    def test_dedup_one_event_per_key_per_day(self, tmp_db_path):
        now = utc_now()
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            _create_key(conn, ttl_days=3, label="ci-bot",
                        now=iso_utc(now))
            _create_key(conn, ttl_days=5, label="other-bot",
                        now=iso_utc(now))
            # Первый цикл — по событию на ключ.
            assert auth.record_expiring_api_key_events(
                conn=conn, now=now) == 2
            # Повторные циклы в пределах окна дедупликации (24 ч) — тишина.
            for _ in range(3):
                assert auth.record_expiring_api_key_events(
                    conn=conn, now=now) == 0
            assert len(_expiry_events(conn)) == 2
            # После истечения окна дедупликации событие повторяется —
            # одно уведомление на ключ в сутки, но не молчит навсегда.
            conn.execute(
                "UPDATE events SET created_at = ? WHERE event_type ="
                " 'API_KEY_EXPIRING'",
                (iso_utc(now - timedelta(hours=25)),),
            )
            conn.commit()
            assert auth.record_expiring_api_key_events(
                conn=conn, now=now) == 2
            assert len(_expiry_events(conn)) == 4
        finally:
            conn.close()

    def test_key_without_ttl_never_notified(self, tmp_db_path):
        now = utc_now()
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            _create_key(conn, ttl_days=None, label="forever",
                        now=iso_utc(now))
            assert auth.record_expiring_api_key_events(
                conn=conn, now=now) == 0
            assert _expiry_events(conn) == []
        finally:
            conn.close()


class TestNotificationMessage:
    """Текст уведомления: метка и срок, без служебного идентификатора."""

    def test_build_message_contains_label_and_days(self):
        assert "API_KEY_EXPIRING" in notifications.DEFAULT_EVENT_TYPES
        assert "API_KEY_EXPIRING" in notifications.EVENT_TITLES
        event = {
            "event_type": "API_KEY_EXPIRING",
            "created_at": "2026-12-31T00:00:00+00:00",
            "ip": "api-key:1",
            "details": json.dumps({
                "key_id": 1, "label": "ci-bot", "role": "viewer",
                "expires_at": "2027-01-05T00:00:00+00:00",
                "days_left": 5,
            }, ensure_ascii=False),
            "hostname": "", "friendly_name": "",
        }
        title, text = notifications.build_message(event)
        assert title == "Истекает API-ключ"
        assert "ci-bot" in text
        assert "2027-01-05T00:00:00+00:00" in text
        assert "5" in text
        # Служебный идентификатор наружу не отдаём.
        assert "api-key:1" not in text

    def test_build_message_without_label_falls_back_to_id(self):
        event = {
            "event_type": "API_KEY_EXPIRING",
            "created_at": "2026-12-31T00:00:00+00:00",
            "ip": "api-key:7",
            "details": json.dumps({"key_id": 7, "label": "",
                                   "days_left": 2}, ensure_ascii=False),
            "hostname": "", "friendly_name": "",
        }
        _title, text = notifications.build_message(event)
        assert "ключ #7" in text


class TestApiSurface:
    """API: expires_in_days в списке ключей и api_keys в /api/overview."""

    def test_keys_list_has_expires_in_days(self, api_client):
        created = api_client.post(
            "/api/admin/v1/keys",
            json={"role": "viewer", "label": "ttl-key", "ttl_days": 3},
        )
        assert created.status_code == 201
        listed = api_client.get("/api/admin/v1/keys").get_json()
        assert listed["ok"] is True
        ttl_row = next(
            key for key in listed["keys"] if key["label"] == "ttl-key"
        )
        assert ttl_row["expires_in_days"] is not None
        assert 0 <= ttl_row["expires_in_days"] <= 3
        # Ключи фикстуры без TTL — expires_in_days null.
        no_ttl_row = next(
            key for key in listed["keys"] if key["label"] == "test-admin"
        )
        assert no_ttl_row["expires_in_days"] is None
        # Хеш и сырой токен в списке по-прежнему отсутствуют.
        assert "key_hash" not in ttl_row

    def test_overview_counts_expiring_keys(self, api_client):
        api_client.post(
            "/api/admin/v1/keys",
            json={"role": "viewer", "label": "soon-key", "ttl_days": 2},
        )
        overview = api_client.get("/api/overview").get_json()
        assert overview["api_keys"]["warn_days"] == (
            auth.API_KEY_EXPIRY_WARN_DAYS
        )
        # Ключ фикстуры test-viewer без TTL не попадает в счётчик.
        assert overview["api_keys"]["expiring_soon"] >= 1


class TestDashboardBanner:
    """Баннер «N ключей истекают в ближайшие 7 дней» в шаблоне."""

    def test_dashboard_has_api_keys_banner(self):
        text = TEMPLATE_PATH.read_text(encoding="utf-8")
        assert 'id="api-keys-banner"' in text
        assert "renderApiKeysBanner" in text
        assert "expiring_soon" in text
        # Бейдж события API_KEY_EXPIRING — часть EVENT_TYPES дашборда.
        assert "API_KEY_EXPIRING" in text
