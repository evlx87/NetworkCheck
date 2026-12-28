#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты направления 2, п. 2.2: метрики доступности устройств.

Покрывают: db.device_availability (окно, процент online, точки графика,
пустой случай, статус conflict), store.query_devices (колонки
availability_pct/availability_scans, фильтр «проблемные», сортировка,
невалидные параметры), store.device_detail (availability в карточке) и
контракты /api/devices, /api/devices/<id> и /api/export/devices.
"""

from datetime import timedelta

import pytest

from ncheck import db
from ncheck.config import STATUS_CONFLICT, STATUS_OFFLINE, STATUS_OCCUPIED
from ncheck.server import store
from ncheck.timeutil import iso_utc, utc_now

MAC_A = "AA:BB:CC:DD:EE:FF"
MAC_B = "BB:CC:DD:EE:FF:00"
MAC_C = "CC:DD:EE:FF:00:11"


def _ts(days_ago):
    return iso_utc(utc_now() - timedelta(days=days_ago))


def _dev(ip, status, mac=MAC_A):
    return {
        "ip": ip,
        "macs": [mac],
        "status": status,
        "hostname": "h-" + ip.rsplit(".", 1)[-1],
        "open_ports": [],
        "last_seen": _ts(0),
    }


def _snapshot(devices, days_ago):
    online = sum(1 for d in devices
                 if d["status"] in (STATUS_OCCUPIED, STATUS_CONFLICT))
    return {
        "timestamp": _ts(days_ago),
        "subnet": "10.0.0.0/24",
        "devices": devices,
        "total_hosts": len(devices),
        "online_count": online,
        "offline_count": len(devices) - online,
    }


@pytest.fixture
def seeded(tmp_db_path):
    """Три устройства со сканами и одно без сканов.

    A (10.0.0.5): 4 online + 2 offline за 5 дней → 66.7%, плюс скан
    вне окна (40 дней). B (10.0.0.6): всегда online → 100%. C (10.0.0.7):
    conflict + occupied → 100% (conflict считается «в сети»). D (10.0.0.9):
    есть в реестре, но никогда не сканировался → метрики нет.
    """
    store.init_server_db(tmp_db_path)
    statuses = [STATUS_OFFLINE, STATUS_OFFLINE, STATUS_OCCUPIED,
                STATUS_OCCUPIED, STATUS_OCCUPIED, STATUS_OCCUPIED]
    for index, status in enumerate(statuses):  # от старых к новым
        db.save_snapshot_to_db(
            _snapshot([_dev("10.0.0.5", status)], 5 - index),
            db_path=tmp_db_path,
        )
    for index in range(3):
        db.save_snapshot_to_db(
            _snapshot([_dev("10.0.0.6", STATUS_OCCUPIED, mac=MAC_B)], index),
            db_path=tmp_db_path,
        )
    db.save_snapshot_to_db(
        _snapshot([_dev("10.0.0.7", STATUS_CONFLICT, mac=MAC_C)], 1),
        db_path=tmp_db_path,
    )
    db.save_snapshot_to_db(
        _snapshot([_dev("10.0.0.7", STATUS_OCCUPIED, mac=MAC_C)], 0),
        db_path=tmp_db_path,
    )
    db.save_snapshot_to_db(
        _snapshot([_dev("10.0.0.5", STATUS_OFFLINE)], 40),
        db_path=tmp_db_path,
    )
    conn = db.get_connection(tmp_db_path)
    try:
        conn.execute(
            "INSERT INTO devices (uid, current_ip, status)"
            " VALUES ('registry-only', '10.0.0.9', 'offline')"
        )
        conn.commit()
        ids = {row["ip"]: row["id"] for row in conn.execute(
            "SELECT id, current_ip AS ip FROM devices"
        ).fetchall()}
    finally:
        conn.close()
    return tmp_db_path, ids


# ---------- db.device_availability ------------------------------------------
class TestDeviceAvailability:
    def test_window_and_pct(self, seeded):
        path, ids = seeded
        conn = db.get_connection(path)
        try:
            av = db.device_availability(conn, ids["10.0.0.5"])
        finally:
            conn.close()
        assert av["window_days"] == db.AVAILABILITY_DEFAULT_DAYS == 30
        assert av["scans_total"] == 6
        assert av["scans_online"] == 4
        assert av["online_pct"] == 66.7
        assert av["points_truncated"] is False
        # Точки — по возрастанию времени: два старых offline первыми.
        assert [p["online"] for p in av["points"]] == [
            False, False, True, True, True, True
        ]
        # Последний online-скан — самый свежий среди online-точек.
        online_points = [p for p in av["points"] if p["online"]]
        assert av["last_online"] == max(p["at"] for p in online_points)

    def test_wider_window_includes_old_scan(self, seeded):
        path, ids = seeded
        conn = db.get_connection(path)
        try:
            av = db.device_availability(conn, ids["10.0.0.5"], days=60)
        finally:
            conn.close()
        assert av["scans_total"] == 7
        assert av["scans_online"] == 4
        assert av["online_pct"] == 57.1

    def test_conflict_counts_as_online(self, seeded):
        path, ids = seeded
        conn = db.get_connection(path)
        try:
            av = db.device_availability(conn, ids["10.0.0.7"])
        finally:
            conn.close()
        assert av["scans_total"] == 2
        assert av["online_pct"] == 100.0

    def test_no_scans_means_no_metrics(self, seeded):
        path, ids = seeded
        conn = db.get_connection(path)
        try:
            av = db.device_availability(conn, ids["10.0.0.9"])
        finally:
            conn.close()
        assert av["scans_total"] == 0
        assert av["scans_online"] == 0
        assert av["online_pct"] is None
        assert av["last_online"] is None
        assert av["points"] == []
        assert av["points_truncated"] is False

    def test_invalid_days_clamped(self, seeded):
        path, ids = seeded
        conn = db.get_connection(path)
        try:
            assert db._availability_cutoff(0)[1] == 1
            assert db._availability_cutoff("x")[1] == 30
            assert db._availability_cutoff(10000)[1] == db.AVAILABILITY_MAX_DAYS
        finally:
            conn.close()


# ---------- store.query_devices: колонки/фильтр/сортировка ------------------
class TestQueryDevicesAvailability:
    def test_availability_columns(self, seeded):
        path, _ids = seeded
        conn = db.get_connection(path)
        try:
            items, _total = store.query_devices(conn)
        finally:
            conn.close()
        by_ip = {item["ip"]: item for item in items}
        assert by_ip["10.0.0.5"]["availability_pct"] == 66.7
        assert by_ip["10.0.0.5"]["availability_scans"] == 6
        assert by_ip["10.0.0.6"]["availability_pct"] == 100.0
        assert by_ip["10.0.0.7"]["availability_pct"] == 100.0
        # Устройство без сканов: метрики нет, но строка на месте.
        assert by_ip["10.0.0.9"]["availability_pct"] is None
        assert by_ip["10.0.0.9"]["availability_scans"] is None

    def test_problem_filter(self, seeded):
        path, _ids = seeded
        conn = db.get_connection(path)
        try:
            items, total = store.query_devices(conn, availability_below=90)
            assert total == 1
            assert items[0]["ip"] == "10.0.0.5"
            # Порог ниже худшей доступности — пустая выборка.
            _items, total = store.query_devices(conn, availability_below=50)
            assert total == 0
            # Порог 100: все устройства со сканами ниже 100 — только A;
            # B и C с 100.0 не проходят (строго меньше).
            _items, total = store.query_devices(conn, availability_below=100)
            assert total == 1
        finally:
            conn.close()

    def test_sort_by_availability(self, seeded):
        path, _ids = seeded
        conn = db.get_connection(path)
        try:
            items, _total = store.query_devices(conn, sort="availability")
            assert items[0]["ip"] == "10.0.0.5"
            items, _total = store.query_devices(conn, sort="-availability")
            assert items[0]["availability_pct"] == 100.0
            assert items[-2]["ip"] == "10.0.0.5"  # 66.7 — ниже 100.0
        finally:
            conn.close()

    def test_invalid_availability_params(self, seeded):
        path, _ids = seeded
        conn = db.get_connection(path)
        try:
            with pytest.raises(ValueError):
                store.query_devices(conn, availability_below="abc")
            with pytest.raises(ValueError):
                store.query_devices(conn, availability_below="101")
            with pytest.raises(ValueError):
                store.query_devices(conn, availability_days="0")
            with pytest.raises(ValueError):
                store.query_devices(conn, availability_days="366")
            with pytest.raises(ValueError):
                store.query_devices(conn, availability_days="x")
        finally:
            conn.close()


# ---------- store.device_detail: availability в карточке ---------------------
class TestDeviceDetailAvailability:
    def test_card_has_availability(self, seeded):
        path, ids = seeded
        conn = db.get_connection(path)
        try:
            detail = store.device_detail(conn, ids["10.0.0.5"])
        finally:
            conn.close()
        assert detail is not None
        av = detail["availability"]
        assert av["scans_total"] == 6
        assert av["online_pct"] == 66.7
        assert len(av["points"]) == 6


# ---------- API /api/devices, карточка и экспорт -----------------------------
class TestAvailabilityApi:
    def test_devices_contract(self, api_client, seeded):
        resp = api_client.get("/api/devices")
        assert resp.status_code == 200
        data = resp.get_json()
        assert {"items", "total", "limit", "offset"} <= set(data)
        by_ip = {item["ip"]: item for item in data["items"]}
        assert by_ip["10.0.0.5"]["availability_pct"] == 66.7

    def test_problem_filter_and_validation(self, api_client, seeded):
        resp = api_client.get("/api/devices?availability_below=90")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["total"] == 1
        assert data["items"][0]["ip"] == "10.0.0.5"

        assert api_client.get(
            "/api/devices?availability_below=abc").status_code == 400
        assert api_client.get(
            "/api/devices?availability_days=0").status_code == 400
        assert api_client.get(
            "/api/devices?availability_days=400").status_code == 400

    def test_viewer_can_read(self, viewer_client, seeded):
        resp = viewer_client.get("/api/devices?availability_below=90")
        assert resp.status_code == 200

    def test_device_card_availability(self, api_client, seeded):
        _path, ids = seeded
        resp = api_client.get(f"/api/devices/{ids['10.0.0.5']}")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["availability"]["scans_total"] == 6
        assert data["availability"]["online_pct"] == 66.7
        assert len(data["availability"]["points"]) == 6

    def test_export_respects_filter(self, api_client, seeded):
        resp = api_client.get(
            "/api/export/devices?availability_below=90&format=csv")
        assert resp.status_code == 200
        body = resp.data.decode("utf-8")
        assert "10.0.0.5" in body
        assert "10.0.0.6" not in body
