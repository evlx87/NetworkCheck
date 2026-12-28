#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты направления 2, п. 2.1: история изменений полей устройств.

Покрывают: чистую функцию detect_device_changes (hostname/MAC/IP/порты,
молчание об одинаковых снимках), материализацию в save_snapshot_to_db,
миграцию схемы (user_version 2 → 3), чтение query_device_changes и
контракт /api/device-changes + change_log в карточке устройства.
"""

import sqlite3

import pytest

from ncheck import db
from ncheck.config import STATUS_CONFLICT, STATUS_OFFLINE, STATUS_OCCUPIED

TS1 = "2026-12-20T09:00:00+00:00"
TS2 = "2026-12-20T10:00:00+00:00"


def _dev(ip, *, macs=(), status=STATUS_OCCUPIED, hostname="",
         friendly_name="", os_name="", ports=(), last_seen=TS1):
    return {
        "ip": ip,
        "macs": list(macs),
        "status": status,
        "hostname": hostname,
        "friendly_name": friendly_name,
        "os": os_name,
        "open_ports": [{"port": p} for p in ports],
        "last_seen": last_seen,
    }


def _snapshot(devices, *, ts=TS1, subnet="192.168.1.0/24"):
    online = sum(1 for d in devices
                 if d["status"] in (STATUS_OCCUPIED, STATUS_CONFLICT))
    return {
        "timestamp": ts,
        "subnet": subnet,
        "devices": devices,
        "total_hosts": 254,
        "online_count": online,
        "offline_count": len(devices) - online,
    }


# ---------- detect_device_changes (чистая функция) --------------------------
class TestDetectDeviceChanges:
    def test_no_previous_snapshot_means_no_changes(self):
        assert db.detect_device_changes(None, _snapshot([_dev("10.0.0.5")])) == []
        assert db.detect_device_changes(_snapshot([]), None) == []

    def test_identical_snapshots_produce_no_changes(self):
        snap = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               hostname="host-a", ports=(80, 443))])
        assert db.detect_device_changes(snap, snap) == []

    def test_hostname_change_detected(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               hostname="old-name")])
        curr = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               hostname="new-name")])
        changes = db.detect_device_changes(prev, curr)
        assert changes == [{"ip": "10.0.0.5", "field": "hostname",
                            "old": "old-name", "new": "new-name"}]

    def test_mac_change_detected(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"])])
        curr = _snapshot([_dev("10.0.0.5", macs=["11:22:33:44:55:66"])])
        changes = db.detect_device_changes(prev, curr)
        assert any(c["field"] == "macs" for c in changes)

    def test_ip_change_detected_via_shared_mac(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               hostname="srv")])
        curr = _snapshot([_dev("10.0.0.9", macs=["AA:BB:CC:DD:EE:FF"],
                               hostname="srv")])
        changes = db.detect_device_changes(prev, curr)
        ip_changes = [c for c in changes if c["field"] == "ip"]
        assert ip_changes == [{"ip": "10.0.0.9", "field": "ip",
                               "old": "10.0.0.5", "new": "10.0.0.9"}]
        # hostname совпадает — лишних строк нет
        assert not [c for c in changes if c["field"] == "hostname"]

    def test_ports_change_detected(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               ports=(80,))])
        curr = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               ports=(80, 443))])
        changes = db.detect_device_changes(prev, curr)
        assert changes == [{"ip": "10.0.0.5", "field": "ports",
                            "old": "80", "new": "80, 443"}]

    def test_both_empty_values_are_silent(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"])])
        curr = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"])])
        assert db.detect_device_changes(prev, curr) == []

    def test_new_device_without_history_is_not_a_change(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"])])
        curr = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"]),
                          _dev("10.0.0.7", macs=["11:22:33:44:55:66"])])
        assert db.detect_device_changes(prev, curr) == []

    def test_offline_status_change_detected(self):
        prev = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               status=STATUS_OCCUPIED)])
        curr = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               status=STATUS_OFFLINE)])
        changes = db.detect_device_changes(prev, curr)
        assert {"ip": "10.0.0.5", "field": "status",
                "old": STATUS_OCCUPIED, "new": STATUS_OFFLINE} in changes


# ---------- Миграция схемы ---------------------------------------------------
class TestDeviceChangesSchema:
    def test_fresh_db_has_device_changes_table(self, tmp_db_path):
        applied = db.init_db(tmp_db_path)
        assert applied  # база создавалась с нуля
        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name='device_changes'"
            ).fetchone()
            assert row is not None
            assert db.SCHEMA_VERSION >= 3
        finally:
            conn.close()

    def test_old_db_upgrades_to_current(self, tmp_db_path):
        # База «старого» формата: миграции 1–2 применены, user_version = 2.
        conn = sqlite3.connect(tmp_db_path)
        conn.executescript(db.MIGRATIONS[0][1])
        conn.executescript(db.MIGRATIONS[1][1])
        conn.execute("PRAGMA user_version = 2")
        conn.commit()
        conn.close()

        applied = db.init_db(tmp_db_path)
        # Все миграции старше 2 применяются до актуальной версии.
        assert applied == list(range(3, db.SCHEMA_VERSION + 1))

        conn = db.get_connection(tmp_db_path)
        try:
            row = conn.execute("PRAGMA user_version").fetchone()
            assert row[0] == db.SCHEMA_VERSION
            count = conn.execute(
                "SELECT COUNT(*) FROM device_changes"
            ).fetchone()[0]
            assert count == 0
            cert_count = conn.execute(
                "SELECT COUNT(*) FROM device_certificates"
            ).fetchone()[0]
            assert cert_count == 0
        finally:
            conn.close()


# ---------- Материализация в save_snapshot_to_db -----------------------------
class TestSaveSnapshotMaterializesChanges:
    def test_second_scan_records_field_changes(self, tmp_db_path):
        snap1 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="old-name")], ts=TS1)
        snap2 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="new-name")], ts=TS2)
        db.save_snapshot_to_db(snap1, db_path=tmp_db_path)
        run2 = db.save_snapshot_to_db(snap2, db_path=tmp_db_path)

        conn = db.get_connection(tmp_db_path)
        try:
            rows = conn.execute(
                "SELECT device_id, run_id, ip, field, old_value, new_value,"
                " changed_at FROM device_changes"
            ).fetchall()
        finally:
            conn.close()
        assert len(rows) == 1
        row = dict(zip(
            ("device_id", "run_id", "ip", "field", "old_value", "new_value",
             "changed_at"), rows[0]))
        assert row["field"] == "hostname"
        assert row["old_value"] == "old-name"
        assert row["new_value"] == "new-name"
        assert row["ip"] == "10.0.0.5"
        assert row["run_id"] == run2
        assert row["changed_at"] == TS2
        # Устройство привязано к записи реестра.
        assert row["device_id"] is not None

    def test_first_scan_records_nothing(self, tmp_db_path):
        snap = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"])])
        db.save_snapshot_to_db(snap, db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM device_changes"
            ).fetchone()[0] == 0
        finally:
            conn.close()

    def test_identical_second_scan_records_nothing(self, tmp_db_path):
        snap = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                               hostname="host-a", ports=(80,))])
        db.save_snapshot_to_db(snap, db_path=tmp_db_path)
        snap2 = dict(snap, timestamp=TS2)
        db.save_snapshot_to_db(snap2, db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM device_changes"
            ).fetchone()[0] == 0
        finally:
            conn.close()

    def test_ip_change_rows_reference_current_device(self, tmp_db_path):
        snap1 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="srv")], ts=TS1)
        snap2 = _snapshot([_dev("10.0.0.9", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="srv")], ts=TS2)
        db.save_snapshot_to_db(snap1, db_path=tmp_db_path)
        db.save_snapshot_to_db(snap2, db_path=tmp_db_path)

        conn = db.get_connection(tmp_db_path)
        try:
            rows = [dict(r) for r in conn.execute(
                "SELECT dc.device_id, dc.field, dc.old_value, dc.new_value,"
                " d.current_ip FROM device_changes dc"
                " LEFT JOIN devices d ON d.id = dc.device_id"
            ).fetchall()]
        finally:
            conn.close()
        ip_rows = [r for r in rows if r["field"] == "ip"]
        assert len(ip_rows) == 1
        assert ip_rows[0]["old_value"] == "10.0.0.5"
        assert ip_rows[0]["new_value"] == "10.0.0.9"
        # device_id указывает на то же устройство реестра (его current_ip).
        assert ip_rows[0]["device_id"] is not None
        assert ip_rows[0]["current_ip"] == "10.0.0.9"


# ---------- query_device_changes ---------------------------------------------
class TestQueryDeviceChanges:
    @pytest.fixture
    def seeded(self, tmp_db_path):
        snap1 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="old", os_name="Linux")], ts=TS1)
        snap2 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="new", os_name="Linux",
                                ports=(22,))], ts=TS2)
        db.save_snapshot_to_db(snap1, db_path=tmp_db_path)
        db.save_snapshot_to_db(snap2, db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = conn.execute(
                "SELECT id FROM devices WHERE current_ip = '10.0.0.5'"
            ).fetchone()["id"]
        finally:
            conn.close()
        return tmp_db_path, device_id

    def test_returns_items_and_total(self, seeded):
        path, _device_id = seeded
        conn = db.get_connection(path)
        try:
            items, total = db.query_device_changes(conn)
        finally:
            conn.close()
        assert total == 2  # hostname + ports
        assert len(items) == 2
        fields = {item["field"] for item in items}
        assert fields == {"hostname", "ports"}
        # Имя устройства подтянуто из реестра.
        assert all("device_hostname" in item for item in items)

    def test_filter_by_device_id(self, seeded):
        path, device_id = seeded
        conn = db.get_connection(path)
        try:
            items, total = db.query_device_changes(conn, device_id=device_id)
            assert total == 2
            assert all(item["device_id"] == device_id for item in items)
            _items, missing = db.query_device_changes(conn, device_id=999999)
            assert missing == 0
        finally:
            conn.close()

    def test_filter_by_field_and_pagination(self, seeded):
        path, _device_id = seeded
        conn = db.get_connection(path)
        try:
            items, total = db.query_device_changes(conn, field="hostname")
            assert total == 1
            assert items[0]["field"] == "hostname"
            items, total = db.query_device_changes(conn, limit=1, offset=1)
            assert total == 2
            assert len(items) == 1
        finally:
            conn.close()


# ---------- API /api/device-changes и карточка устройства ---------------------
class TestDeviceChangesApi:
    def _seed(self, tmp_db_path):
        snap1 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="old")], ts=TS1)
        snap2 = _snapshot([_dev("10.0.0.5", macs=["AA:BB:CC:DD:EE:FF"],
                                hostname="new")], ts=TS2)
        db.save_snapshot_to_db(snap1, db_path=tmp_db_path)
        db.save_snapshot_to_db(snap2, db_path=tmp_db_path)

    def test_contract_and_filters(self, api_client, tmp_db_path):
        self._seed(tmp_db_path)
        resp = api_client.get("/api/device-changes")
        assert resp.status_code == 200
        data = resp.get_json()
        assert {"items", "total", "limit", "offset"} <= set(data)
        assert data["total"] == 1
        item = data["items"][0]
        assert item["field"] == "hostname"
        assert item["old_value"] == "old"
        assert item["new_value"] == "new"

        conn = db.get_connection(tmp_db_path)
        try:
            device_id = conn.execute(
                "SELECT id FROM devices WHERE current_ip = '10.0.0.5'"
            ).fetchone()["id"]
        finally:
            conn.close()

        resp = api_client.get(f"/api/device-changes?device_id={device_id}")
        assert resp.status_code == 200
        assert resp.get_json()["total"] == 1

        resp = api_client.get("/api/device-changes?device_id=424242")
        assert resp.get_json()["total"] == 0

    def test_invalid_device_id_is_400(self, api_client):
        resp = api_client.get("/api/device-changes?device_id=abc")
        assert resp.status_code == 400
        assert resp.get_json()["ok"] is False

    def test_viewer_can_read(self, viewer_client, tmp_db_path):
        self._seed(tmp_db_path)
        resp = viewer_client.get("/api/device-changes")
        assert resp.status_code == 200
        assert resp.get_json()["total"] == 1

    def test_device_detail_includes_change_log(self, api_client, tmp_db_path):
        self._seed(tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            device_id = conn.execute(
                "SELECT id FROM devices WHERE current_ip = '10.0.0.5'"
            ).fetchone()["id"]
        finally:
            conn.close()
        resp = api_client.get(f"/api/devices/{device_id}")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "change_log" in data and "change_total" in data
        assert data["change_total"] == 1
        assert data["change_log"][0]["field"] == "hostname"
