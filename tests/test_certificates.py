#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты направления 2, п. 2.3: TLS-сертификаты в карточке устройства.

Покрывают: db.cert_days_left (порог, истёкший, мусор), апсерт и чтение
device_certificates (ключ (device_id, port), first_seen/last_seen, SAN),
миграцию схемы до актуальной версии с сохранением данных, событие
CERT_EXPIRING в save_snapshot_to_db (порог certificates.warn_days,
дедупликация, offline-записи не обрабатываются), сертификаты в карточке
(store.device_detail и /api/devices/<id>) и дефолты уведомлений.
"""

import json
import sqlite3
from datetime import timedelta

import pytest

from ncheck import db, settings
from ncheck.config import STATUS_OFFLINE, STATUS_OCCUPIED
from ncheck.server import notifications, store
from ncheck.timeutil import iso_utc, utc_now

MAC_A = "AA:BB:CC:DD:EE:FF"
IP_A = "10.0.0.5"
IP_B = "10.0.0.6"


def _ts():
    return iso_utc(utc_now())


def _not_after(days):
    """Метка в формате grab_tls_info («%Y-%m-%d %H:%M:%S», UTC)."""
    return (utc_now() + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def _dev(ip, tls=None, status=STATUS_OCCUPIED, mac=MAC_A):
    return {
        "ip": ip,
        "macs": [mac],
        "status": status,
        "hostname": "h-" + ip.rsplit(".", 1)[-1],
        "open_ports": [],
        "banners": {"tls": tls} if tls else {},
        "last_seen": _ts(),
    }


def _cert(days, issuer="Internal CA", san=("printer.lan",)):
    return {
        "subject": "printer.lan",
        "issuer": issuer,
        "san": list(san),
        "not_after": _not_after(days),
    }


def _snapshot(devices, ts=None):
    online = sum(1 for d in devices if d["status"] == STATUS_OCCUPIED)
    return {
        "timestamp": ts or _ts(),
        "subnet": "10.0.0.0/24",
        "devices": devices,
        "total_hosts": len(devices),
        "online_count": online,
        "offline_count": len(devices) - online,
    }


def _events(conn, event_type="CERT_EXPIRING"):
    rows = conn.execute(
        "SELECT id, device_id, ip, details, created_at FROM events"
        " WHERE event_type = ? ORDER BY id",
        (event_type,),
    ).fetchall()
    return [dict(row) for row in rows]


def _device_id(conn, ip):
    row = conn.execute(
        "SELECT id FROM devices WHERE current_ip = ?", (ip,)
    ).fetchone()
    assert row is not None, f"устройство {ip} не найдено в реестре"
    return row["id"]


# ---------- cert_days_left ---------------------------------------------------
class TestCertDaysLeft:
    def test_empty_and_garbage_are_none(self):
        assert db.cert_days_left("") is None
        assert db.cert_days_left(None) is None
        assert db.cert_days_left("не сертификат") is None

    def test_future_and_past_calendar_days(self):
        now = utc_now()
        future = (now + timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
        past = (now - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S")
        assert db.cert_days_left(future, now=now) == 10
        assert db.cert_days_left(past, now=now) == -3

    def test_iso_with_offset_is_parsed(self):
        now = utc_now()
        stamped = iso_utc(now + timedelta(days=2))
        assert db.cert_days_left(stamped, now=now) == 2


# ---------- Миграция схемы ----------------------------------------------------
class TestCertificatesSchema:
    def test_fresh_db_has_certificates_table(self, tmp_db_path):
        applied = db.init_db(tmp_db_path)
        assert applied == list(range(1, db.SCHEMA_VERSION + 1))
        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name='device_certificates'"
            ).fetchone()
            assert row is not None
            assert any(sql == db.TLS_CERTIFICATES_SCHEMA
                       for _ver, sql in db.MIGRATIONS)
        finally:
            conn.close()

    def test_v3_db_upgrades_keeping_data(self, tmp_db_path):
        # База «старого» формата: все миграции кроме последней,
        # user_version = SCHEMA_VERSION - 1, живые данные.
        conn = sqlite3.connect(tmp_db_path)
        try:
            for _version, sql in db.MIGRATIONS[:db.SCHEMA_VERSION - 1]:
                conn.executescript(sql)
            conn.execute(
                "INSERT INTO devices (uid, current_ip, hostname)"
                " VALUES ('mac:AA:BB:CC:DD:EE:FF', ?, 'old-host')",
                (IP_A,),
            )
            conn.execute(
                f"PRAGMA user_version = {db.SCHEMA_VERSION - 1}"
            )
            conn.commit()
        finally:
            conn.close()

        applied = db.init_db(tmp_db_path)
        assert applied == [db.SCHEMA_VERSION]

        conn = db.get_connection(tmp_db_path)
        try:
            assert db.current_schema_version(conn) == db.SCHEMA_VERSION
            row = conn.execute(
                "SELECT hostname FROM devices WHERE current_ip = ?", (IP_A,)
            ).fetchone()
            assert row["hostname"] == "old-host"
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM device_certificates"
            ).fetchone()["n"]
            assert count == 0
        finally:
            conn.close()


# ---------- Апсерт и чтение ---------------------------------------------------
class TestUpsertAndQuery:
    def test_upsert_updates_in_place_and_keeps_first_seen(self, tmp_db_path):
        db.init_db(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = db.upsert_device(
                conn, ip=IP_A, macs=[MAC_A], status=STATUS_OCCUPIED,
                timestamp=_ts(),
            )
            first_ts = iso_utc(utc_now() - timedelta(hours=2))
            later_ts = _ts()
            db.upsert_device_certificate(
                conn, device_id, IP_A, 443, _cert(30), timestamp=first_ts,
            )
            db.upsert_device_certificate(
                conn, device_id, IP_B, 443, _cert(90, issuer="Another CA"),
                timestamp=later_ts,
            )
            rows = db.query_device_certificates(conn, device_id=device_id)
            assert len(rows) == 1  # ключ (device_id, port): строка одна
            row = rows[0]
            assert row["ip"] == IP_B  # IP обновлён при смене адреса
            assert row["port"] == 443
            assert row["issuer"] == "Another CA"
            assert row["first_seen"] == first_ts
            assert row["last_seen"] == later_ts
            assert row["san"] == ["printer.lan"]
            assert row["days_left"] == 90
        finally:
            conn.close()

    def test_string_san_is_normalized(self, tmp_db_path):
        db.init_db(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = db.upsert_device(
                conn, ip=IP_A, macs=[MAC_A], status=STATUS_OCCUPIED,
                timestamp=_ts(),
            )
            info = _cert(10)
            info["san"] = "single.lan"  # некорректный тип — нормализуем
            db.upsert_device_certificate(conn, device_id, IP_A, 8443, info)
            rows = db.query_device_certificates(conn, device_id=device_id)
            assert rows[0]["san"] == ["single.lan"]
        finally:
            conn.close()


# ---------- Событие CERT_EXPIRING в снимке ------------------------------------
class TestSnapshotEvents:
    def test_expiring_cert_persisted_and_event_recorded(self, tmp_db_path):
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, tls={443: _cert(5)})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
            rows = db.query_device_certificates(conn, device_id=device_id)
            assert len(rows) == 1
            assert rows[0]["port"] == 443
            assert rows[0]["issuer"] == "Internal CA"
            events = _events(conn)
            assert len(events) == 1
            details = json.loads(events[0]["details"])
            assert details["port"] == 443
            assert details["issuer"] == "Internal CA"
            assert details["days_left"] == 5
            assert events[0]["ip"] == IP_A
            assert events[0]["device_id"] == device_id
        finally:
            conn.close()

    def test_far_future_cert_creates_no_event(self, tmp_db_path):
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, tls={443: _cert(200)})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
            # Данные сохранены, но оповещения нет: срок далеко.
            assert len(db.query_device_certificates(
                conn, device_id=device_id)) == 1
            assert _events(conn) == []
        finally:
            conn.close()

    def test_expired_cert_event_has_negative_days(self, tmp_db_path):
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, tls={443: _cert(-1)})]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            events = _events(conn)
            assert len(events) == 1
            assert json.loads(events[0]["details"])["days_left"] == -1
        finally:
            conn.close()

    def test_repeat_scan_deduplicated_then_realerts_after_window(
        self, tmp_db_path
    ):
        snap = _snapshot([_dev(IP_A, tls={443: _cert(5)})])
        first_ts = iso_utc(utc_now() - timedelta(days=2))
        snap["timestamp"] = first_ts
        db.save_snapshot_to_db(snap, db_path=tmp_db_path)
        # Повторный скан в пределах окна дедупликации (24 ч) — без события.
        second_ts = iso_utc(utc_now() - timedelta(days=2, hours=-12))
        snap2 = _snapshot([_dev(IP_A, tls={443: _cert(5)})], ts=second_ts)
        db.save_snapshot_to_db(snap2, db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            assert len(_events(conn)) == 1
        finally:
            conn.close()
        # Скан позже окна — состояние актуализируется новым событием.
        third_ts = iso_utc(utc_now() + timedelta(hours=1))
        snap3 = _snapshot([_dev(IP_A, tls={443: _cert(5)})], ts=third_ts)
        db.save_snapshot_to_db(snap3, db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            assert len(_events(conn)) == 2
        finally:
            conn.close()

    def test_offline_registry_entry_is_ignored(self, tmp_db_path):
        # Offline-запись из реестра несёт устаревшие баннеры: не сохраняем
        # и не оповещаем.
        db.save_snapshot_to_db(
            _snapshot([_dev(IP_A, tls={443: _cert(5)},
                           status=STATUS_OFFLINE)]),
            db_path=tmp_db_path,
        )
        conn = db.get_connection(tmp_db_path)
        try:
            assert _events(conn) == []
            rows = conn.execute(
                "SELECT COUNT(*) AS n FROM device_certificates"
            ).fetchone()
            assert rows["n"] == 0
        finally:
            conn.close()

    def test_warn_days_from_config(self, tmp_db_path, monkeypatch):
        cfg = tmp_db_path + ".config.toml"
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write("[certificates]\nwarn_days = 3\n")
        monkeypatch.setenv("NCHECK_CONFIG", cfg)
        settings.reset_settings()
        try:
            db.save_snapshot_to_db(
                _snapshot([
                    _dev(IP_A, tls={443: _cert(5)}),   # вне порога 3 дней
                    _dev(IP_B, tls={443: _cert(2)},
                         mac="BB:CC:DD:EE:FF:00"),    # в пороге
                ]),
                db_path=tmp_db_path,
            )
            conn = db.get_connection(tmp_db_path)
            try:
                events = _events(conn)
                assert len(events) == 1
                assert events[0]["ip"] == IP_B
                # Порог влияет только на оповещение: данные сохранены оба.
                total = conn.execute(
                    "SELECT COUNT(*) AS n FROM device_certificates"
                ).fetchone()["n"]
                assert total == 2
            finally:
                conn.close()
        finally:
            monkeypatch.delenv("NCHECK_CONFIG", raising=False)
            settings.reset_settings()


# ---------- Карточка устройства и API -----------------------------------------
@pytest.fixture
def seeded_card(tmp_db_path):
    """Устройство с истекающим сертификатом; возвращает (path, device_id).

    Схема инициализируется через ``store.init_server_db`` (клиентские +
    серверные миграции): ``store.device_detail`` читает таблицы обоих
    контуров (events, event_states).
    """
    store.init_server_db(tmp_db_path)
    db.save_snapshot_to_db(
        _snapshot([_dev(IP_A, tls={443: _cert(5), 8443: _cert(60)})]),
        db_path=tmp_db_path,
    )
    conn = db.get_connection(tmp_db_path)
    try:
        device_id = _device_id(conn, IP_A)
    finally:
        conn.close()
    return tmp_db_path, device_id


class TestCardAndApi:
    def test_store_card_contains_certificates(self, seeded_card):
        path, device_id = seeded_card
        conn = db.get_connection(path)
        try:
            detail = store.device_detail(conn, device_id)
        finally:
            conn.close()
        assert detail is not None
        certs = detail["certificates"]
        assert len(certs) == 2
        by_port = {c["port"]: c for c in certs}
        assert by_port[443]["days_left"] == 5
        assert by_port[8443]["days_left"] == 60
        assert by_port[443]["issuer"] == "Internal CA"
        assert by_port[443]["san"] == ["printer.lan"]

    def test_api_card_contains_certificates(self, api_client, seeded_card):
        _path, device_id = seeded_card
        resp = api_client.get(f"/api/devices/{device_id}")
        assert resp.status_code == 200
        data = resp.get_json()
        certs = data["certificates"]
        assert len(certs) == 2
        ports = {c["port"] for c in certs}
        assert ports == {443, 8443}

    def test_card_without_certs_has_empty_list(self, api_client,
                                               tmp_db_path):
        db.save_snapshot_to_db(_snapshot([_dev(IP_A)]), db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = _device_id(conn, IP_A)
        finally:
            conn.close()
        resp = api_client.get(f"/api/devices/{device_id}")
        assert resp.status_code == 200
        assert resp.get_json()["certificates"] == []


# ---------- Дефолты уведомлений ------------------------------------------------
class TestNotificationDefaults:
    def test_cert_expiring_is_a_default_notified_type(self):
        assert "CERT_EXPIRING" in notifications.DEFAULT_EVENT_TYPES
        assert notifications.EVENT_TITLES["CERT_EXPIRING"]
        defaults = settings.DEFAULT_CONFIG["notifications"]["events"]
        assert "CERT_EXPIRING" in defaults

    def test_warn_days_default(self):
        assert settings.DEFAULT_CONFIG["certificates"]["warn_days"] == 30
