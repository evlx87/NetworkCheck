#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Точечные тесты покрытия целевых строк ncheck/db.py.

Покрывают: SQL-треассинг на DEBUG (строки 35, 460), ранние выходы
_maybe_record_subnet_busy (781, 784–785), ветку «все сертификаты» и битый
SAN в query_device_certificates (1156, 1165–1166), некорректный
certificates.warn_days и неразбираемый timestamp в save_snapshot_to_db
(1198–1208), пропуск некорректных TLS-баннеров (1358, 1361–1362),
повторный raise sqlite3.Error с записью в журнал (1412–1415) и
предупреждение о «медленной» миграции времён (1714). Все БД — временные
(tmp_path); сеть и реальные подпроцессы не используются.
"""

import logging
import sqlite3
from datetime import timedelta

import pytest

from ncheck import db, settings
from ncheck.config import STATUS_OCCUPIED
from ncheck.timeutil import iso_utc, utc_now

IP_A = "10.9.0.5"
IP_B = "10.9.0.6"
MAC_A = "AA:BB:CC:DD:EE:01"
MAC_B = "BB:CC:DD:EE:FF:00"


def _ts():
    """Текущее время UTC в формате ISO 8601."""
    return iso_utc(utc_now())


def _event_count(conn):
    """Число строк в таблице events."""
    return conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]


class TestSqlTrace:
    """Строки 35 и 460: DEBUG-треассинг SQL-запросов."""

    def test_trace_callback_emits_sql_statements(self, tmp_db_path, caplog):
        caplog.set_level(logging.DEBUG, logger="ncheck.db")
        conn = db.get_connection(tmp_db_path)
        try:
            conn.execute("SELECT 1")
        finally:
            conn.close()
        statements = [record.getMessage() for record in caplog.records
                      if "SQL:" in record.getMessage()]
        assert statements, "колбэк трассировки не сработал"
        assert any("SELECT 1" in message for message in statements)


class TestSubnetBusyEarlyReturns:
    """Строки 781 и 784–785: ранние выходы _maybe_record_subnet_busy."""

    def test_empty_subnet_returns_without_events(self, tmp_db_path):
        db.init_db(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            assert db._maybe_record_subnet_busy(conn, "", _ts(), 24) is None
            assert _event_count(conn) == 0
        finally:
            conn.close()

    def test_non_numeric_threshold_is_ignored(self, tmp_db_path, monkeypatch):
        real_get = settings.get

        def fake_get(dotted, default=None):
            if dotted == "free_ips.notify_threshold":
                return "abc"  # нечисловое значение -> float() бросает
            return real_get(dotted, default)

        monkeypatch.setattr(settings, "get", fake_get)
        db.init_db(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            assert db._maybe_record_subnet_busy(
                conn, "10.9.0.0/24", _ts(), 24) is None
            assert _event_count(conn) == 0
        finally:
            conn.close()


class TestQueryDeviceCertificates:
    """Строки 1156 и 1165–1166: все строки таблицы и битый SAN."""

    def test_all_rows_branch_and_broken_san(self, tmp_db_path):
        db.init_db(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            dev_a = db.upsert_device(conn, ip=IP_A, macs=[MAC_A],
                                     status=STATUS_OCCUPIED, timestamp=_ts())
            dev_b = db.upsert_device(conn, ip=IP_B, macs=[MAC_B],
                                     status=STATUS_OCCUPIED, timestamp=_ts())
            info = {"subject": "host.lan", "issuer": "Internal CA",
                    "san": ["host.lan"], "not_after": ""}
            db.upsert_device_certificate(conn, dev_a, IP_A, 443, info)
            db.upsert_device_certificate(conn, dev_b, IP_B, 8443, info)
            conn.commit()

            rows = db.query_device_certificates(conn)  # device_id=None
            assert len(rows) == 2
            assert {row["port"] for row in rows} == {443, 8443}

            # Битый SAN: json.loads падает -> сан становится пустым списком.
            conn.execute(
                "UPDATE device_certificates SET san = 'не json{'"
                " WHERE port = 443"
            )
            conn.commit()
            rows = db.query_device_certificates(conn, device_id=dev_a)
            assert rows[0]["san"] == []
        finally:
            conn.close()


class TestSaveSnapshotEdgeCases:
    """Строки 1198–1208, 1358 и 1361–1362, 1412–1415."""

    @staticmethod
    def _snapshot(devices, ts=None, subnet=""):
        """Минимальный валидный снимок сети."""
        return {
            "timestamp": ts or _ts(),
            "subnet": subnet,
            "devices": devices,
            "total_hosts": len(devices),
            "online_count": sum(1 for dev in devices
                                if dev.get("status") == STATUS_OCCUPIED),
            "offline_count": 0,
        }

    def test_invalid_warn_days_falls_back_to_thirty(self, tmp_db_path,
                                                    monkeypatch, caplog):
        real_get = settings.get

        def fake_get(dotted, default=None):
            if dotted == "certificates.warn_days":
                return "abc"
            return real_get(dotted, default)

        monkeypatch.setattr(settings, "get", fake_get)
        caplog.set_level(logging.WARNING, logger="ncheck.db")
        run_id = db.save_snapshot_to_db(
            self._snapshot([{"ip": IP_A, "macs": [MAC_A],
                             "status": STATUS_OCCUPIED, "hostname": "h"}]),
            db_path=tmp_db_path,
        )
        assert run_id is not None
        assert any("некорректное значение" in record.getMessage()
                   for record in caplog.records)
        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM scan_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            assert row["n"] == 1
        finally:
            conn.close()

    def test_unparseable_timestamp_still_saves(self, tmp_db_path):
        run_id = db.save_snapshot_to_db(
            self._snapshot([], ts="это не дата"), db_path=tmp_db_path)
        assert run_id is not None
        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT started_at FROM scan_runs WHERE id = ?", (run_id,)
            ).fetchone()
            assert row["started_at"] == "это не дата"
        finally:
            conn.close()

    def test_tls_banners_skip_broken_entries(self, tmp_db_path):
        far_future = (utc_now() + timedelta(days=200)).strftime(
            "%Y-%m-%d %H:%M:%S")
        tls = {
            "443": "не словарь",  # не dict -> пропуск (строка 1358)
            "abc": {"not_after": far_future},  # порт не целое -> пропуск
            "8443": {"subject": "s", "issuer": "ca", "san": [],
                     "not_after": far_future},
        }
        dev = {"ip": IP_A, "macs": [MAC_A], "status": STATUS_OCCUPIED,
               "hostname": "h", "banners": {"tls": tls}}
        db.save_snapshot_to_db(self._snapshot([dev]), db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            ports = [row["port"] for row in conn.execute(
                "SELECT port FROM device_certificates ORDER BY port")]
            assert ports == [8443]
            # Срок действия далёкий -> событие CERT_EXPIRING не пишется.
            assert _event_count(conn) == 0
        finally:
            conn.close()

    def test_sqlite_error_is_logged_and_reraised(self, tmp_db_path,
                                                 monkeypatch, caplog):
        class BrokenConn:
            """Заглушка соединения: любой execute падает, close есть."""

            def execute(self, *args, **kwargs):
                raise sqlite3.DatabaseError("boom")

            def close(self):
                pass

        monkeypatch.setattr(db, "init_db", lambda db_path=None: [])
        monkeypatch.setattr(db, "get_connection",
                            lambda db_path=None: BrokenConn())
        caplog.set_level(logging.ERROR, logger="ncheck.db")
        with pytest.raises(sqlite3.DatabaseError):
            db.save_snapshot_to_db(self._snapshot([]), db_path=tmp_db_path)
        assert any("сбой сохранения снимка в БД" in record.getMessage()
                   for record in caplog.records)


class TestSlowTimeMigration:
    """Строка 1714: предупреждение о длительной миграции времён."""

    def test_slow_migration_logs_warning(self, tmp_db_path, monkeypatch,
                                         caplog):
        db.init_db(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            conn.execute(
                "INSERT INTO devices (uid, current_ip, hostname,"
                " first_seen, last_seen)"
                " VALUES ('cov:slow', ?, 'slow-host',"
                " '2024-01-01 10:00:00', '2024-01-02 10:00:00')",
                ("10.9.0.99",),
            )
            conn.commit()
        finally:
            conn.close()

        ticks = {"count": 0}

        def fake_monotonic():
            ticks["count"] += 1
            # Первый вызов — старт (0.0), второй — конец (1.0 с > 0.5 с).
            return 0.0 if ticks["count"] == 1 else 1.0

        monkeypatch.setattr(db.time, "monotonic", fake_monotonic)
        caplog.set_level(logging.WARNING, logger="ncheck.db")
        counts = db.migrate_timestamps_to_utc(tmp_db_path)
        assert counts["total"] >= 1
        assert any("миграция времени заняла" in record.getMessage()
                   for record in caplog.records)
        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT last_seen FROM devices WHERE uid = 'cov:slow'"
            ).fetchone()
            assert row["last_seen"].endswith("+00:00")
        finally:
            conn.close()
