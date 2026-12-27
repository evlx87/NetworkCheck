#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Покрытие ``/api/scans/compare`` — сравнение двух сканов.

Снимки сохраняются через ``db.save_snapshot_to_db`` во временную БД
(фикстура conftest ``tmp_db_path``); рабочая база не затрагивается.
Проверяются: новые и исчезнувшие устройства, изменения полей (включая
наборы MAC без учёта порядка), отсутствующий скан (404), валидация
параметров (400) и доступность роли viewer.
"""

import pytest

from ncheck import db


def _snapshot(ts, devices):
    """Снимок скана для save_snapshot_to_db."""
    return {
        "timestamp": ts,
        "subnet": "192.168.0.0/24",
        "devices": devices,
        "online_count": sum(
            1 for d in devices if d["status"] in ("occupied", "conflict")
        ),
        "offline_count": sum(
            1 for d in devices if d["status"] == "offline"
        ),
        "passive_count": 0,
        "total_hosts": 254,
    }


def _device(ip, *, mac="", hostname="", status="occupied", os_name="",
            manufacturer=""):
    return {
        "ip": ip,
        "macs": [mac] if mac else [],
        "hostname": hostname,
        "friendly_name": "",
        "manufacturer": manufacturer,
        "device_type": "",
        "model": "",
        "os": os_name,
        "confidence": None,
        "status": status,
        "conflict": False,
        "online": status in ("occupied", "conflict"),
        "last_seen": "",
    }


@pytest.fixture
def two_scans(tmp_db_path):
    """Два последовательных скана; возвращает (run_a, run_b).

    Скан A: .10 (pc-01, MAC …01), .11 (pc-02, MAC …02).
    Скан B: .10 (другой MAC и имя, ОС Ubuntu), .12 (новый, offline);
    .11 исчез.
    """
    run_a = db.save_snapshot_to_db(
        _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01"),
            _device("192.168.0.11", mac="AA:BB:CC:00:00:02",
                    hostname="pc-02"),
        ]),
        db_path=tmp_db_path,
    )
    run_b = db.save_snapshot_to_db(
        _snapshot("2026-12-21T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:99",
                    hostname="pc-01-new", os_name="Ubuntu"),
            _device("192.168.0.12", mac="AA:BB:CC:00:00:03",
                    hostname="printer-01", status="offline"),
        ]),
        db_path=tmp_db_path,
    )
    return run_a, run_b


class TestScansCompareApi:
    def test_added_removed_changed(self, api_client, two_scans):
        run_a, run_b = two_scans
        response = api_client.get(f"/api/scans/compare?a={run_a}&b={run_b}")
        assert response.status_code == 200
        data = response.get_json()
        assert [d["ip"] for d in data["added"]] == ["192.168.0.12"]
        assert [d["ip"] for d in data["removed"]] == ["192.168.0.11"]
        assert len(data["changed"]) == 1
        change = data["changed"][0]
        assert change["ip"] == "192.168.0.10"
        fields = {f["field"]: f for f in change["changes"]}
        assert fields["hostname"]["from"] == "pc-01"
        assert fields["hostname"]["to"] == "pc-01-new"
        assert fields["macs"]["from"] == ["AA:BB:CC:00:00:01"]
        assert fields["macs"]["to"] == ["AA:BB:CC:00:00:99"]
        assert fields["os"]["to"] == "Ubuntu"
        # Сводки обоих сканов присутствуют.
        assert data["run_a"]["id"] == run_a
        assert data["run_b"]["id"] == run_b

    def test_status_change_only(self, api_client, tmp_db_path):
        run_a = db.save_snapshot_to_db(
            _snapshot("2026-12-20T09:00:00+00:00", [
                _device("10.0.0.5", mac="AA:BB:CC:00:00:0A", hostname="h"),
            ]),
            db_path=tmp_db_path,
        )
        run_b = db.save_snapshot_to_db(
            _snapshot("2026-12-20T10:00:00+00:00", [
                _device("10.0.0.5", mac="AA:BB:CC:00:00:0A", hostname="h",
                        status="offline"),
            ]),
            db_path=tmp_db_path,
        )
        data = api_client.get(
            f"/api/scans/compare?a={run_a}&b={run_b}"
        ).get_json()
        assert not data["added"] and not data["removed"]
        assert len(data["changed"]) == 1
        changes = data["changed"][0]["changes"]
        assert len(changes) == 1
        assert changes[0]["field"] == "status"

    def test_same_scan_has_no_diff(self, api_client, two_scans):
        run_a, _run_b = two_scans
        data = api_client.get(
            f"/api/scans/compare?a={run_a}&b={run_a}"
        ).get_json()
        assert not data["added"] and not data["removed"]
        assert not data["changed"]

    def test_missing_scan_404(self, api_client, two_scans):
        run_a, _run_b = two_scans
        response = api_client.get(f"/api/scans/compare?a={run_a}&b=999999")
        assert response.status_code == 404

    def test_bad_params_400(self, api_client):
        assert api_client.get("/api/scans/compare?a=x&b=1").status_code == 400
        assert api_client.get("/api/scans/compare?a=1").status_code == 400
        assert api_client.get("/api/scans/compare").status_code == 400

    def test_viewer_role_allowed(self, viewer_client, two_scans):
        """Сравнение — чтение: доступна и роли viewer."""
        run_a, run_b = two_scans
        response = viewer_client.get(
            f"/api/scans/compare?a={run_a}&b={run_b}"
        )
        assert response.status_code == 200
