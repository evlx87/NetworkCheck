#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты тренда занятости подсетей (направление 1, п. 1.1).

Ядро — таблица ``subnet_monthly_stats`` (миграция v10, ``ncheck/db.py``),
роллап и ``list_subnet_trend`` (``ncheck/retention.py``), листы/секции
тренда в отчётах Excel и PDF (``ncheck/reports.py``), API ``GET
/api/subnet-trend`` (``ncheck/server/app.py``). БД — настоящие SQLite во
``tmp_path`` (по образцу tests/test_retention.py).
"""

import io
import sqlite3

import pytest
from openpyxl import Workbook, load_workbook

from ncheck import db, reports, retention


def _add_device(conn, device_id, ip, status="occupied"):
    conn.execute(
        "INSERT OR IGNORE INTO devices (id, uid, current_ip, status,"
        " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
        (device_id, f"uid-{device_id}", ip, status,
         "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
    )


def _add_scan(conn, started, subnet, devices):
    """Скан с наблюдениями ``[(device_id, ip, status), …]``; id запуска."""
    for device_id, ip, _status in devices:
        _add_device(conn, device_id, ip)
    conn.execute(
        "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
        " total_hosts, online_count, offline_count, conflict_count,"
        " duration_sec) VALUES (?, ?, ?, 'scan', ?, 0, 0, 0, 1.0)",
        (started, started, subnet, len(devices)),
    )
    run_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    for device_id, ip, status in devices:
        conn.execute(
            "INSERT INTO scan_devices (run_id, device_id, ip, status,"
            " raw_json) VALUES (?, ?, ?, ?, '{}')",
            (run_id, device_id, ip, status),
        )
    conn.commit()
    return run_id


def _trend_rows(conn):
    return [dict(row) for row in conn.execute(
        "SELECT * FROM subnet_monthly_stats ORDER BY month, subnet")]


def _fill_two_months(conn):
    """Октябрь: две подсети; ноябрь: только 10.0.0.0/24."""
    _add_scan(conn, "2026-10-05T10:00:00+00:00", "10.0.0.0/24",
              [(1, "10.0.0.1", "occupied"),
               (2, "10.0.0.2", "occupied"),
               (3, "10.0.0.3", "offline")])
    _add_scan(conn, "2026-10-20T10:00:00+00:00", "192.168.1.0/24",
              [(4, "192.168.1.1", "occupied"),
               (5, "192.168.1.2", "conflict")])
    _add_scan(conn, "2026-11-05T10:00:00+00:00", "10.0.0.0/24",
              [(1, "10.0.0.1", "offline")])


@pytest.fixture
def real_db(tmp_path, monkeypatch):
    """Настоящая БД со свежей схемой; storage.database — во tmp_path."""
    path = tmp_path / "ncheck.db"
    monkeypatch.setattr(db, "get_db_path", lambda arg=None: path)
    db.init_db(path)
    return path


# ================= СХЕМА И РОЛЛАП =================

def test_migration_v10_creates_table(real_db):
    assert db.SCHEMA_VERSION == 10
    conn = db.get_connection(real_db)
    try:
        names = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert "subnet_monthly_stats" in names
    finally:
        conn.close()


def test_rollup_fills_subnet_trend(real_db):
    conn = db.get_connection(real_db)
    try:
        _fill_two_months(conn)
        result = retention.rollup_monthly(conn)
        assert result["months"] == 2

        rows = {(row["month"], row["subnet"]): row
                for row in _trend_rows(conn)}
        assert set(rows) == {
            ("2026-10", "10.0.0.0/24"),
            ("2026-10", "192.168.1.0/24"),
            ("2026-11", "10.0.0.0/24"),
        }
        oct_main = rows[("2026-10", "10.0.0.0/24")]
        assert oct_main["scans_total"] == 1
        assert oct_main["observations_total"] == 3
        assert oct_main["observations_online"] == 2
        assert oct_main["busy_pct"] == 66.7
        oct_second = rows[("2026-10", "192.168.1.0/24")]
        # conflict считается онлайн-статусом (db.ONLINE_STATUSES).
        assert oct_second["observations_online"] == 2
        assert oct_second["busy_pct"] == 100.0
        nov_main = rows[("2026-11", "10.0.0.0/24")]
        assert nov_main["observations_online"] == 0
        assert nov_main["busy_pct"] == 0.0
        assert all(row["computed_at"] for row in rows.values())

        # Идемпотентность: повторный роллап не дублирует строки.
        retention.rollup_monthly(conn)
        assert len(_trend_rows(conn)) == 3
    finally:
        conn.close()


def test_trend_survives_scan_devices_compaction(real_db):
    """Агрегат переживает сжатие scan_devices (как monthly_stats)."""
    conn = db.get_connection(real_db)
    try:
        _fill_two_months(conn)
        retention.rollup_monthly(conn)
        conn.execute("DELETE FROM scan_devices")
        conn.commit()
        items = retention.list_subnet_trend(conn)
        assert len(items) == 3
        assert {item["month"] for item in items} == {"2026-10", "2026-11"}
    finally:
        conn.close()


# ================= ФИЛЬТРЫ list_subnet_trend =================

def test_list_subnet_trend_filters(real_db):
    conn = db.get_connection(real_db)
    try:
        _fill_two_months(conn)
        retention.rollup_monthly(conn)

        # Окно последних N месяцев.
        assert len(retention.list_subnet_trend(conn, months=1)) == 1
        assert retention.list_subnet_trend(conn, months=1)[0]["month"] \
            == "2026-11"
        # Точный фильтр подсети.
        assert len(retention.list_subnet_trend(
            conn, subnet="10.0.0.0/24")) == 2
        # Границы месяцев.
        assert len(retention.list_subnet_trend(
            conn, from_month="2026-11")) == 1
        assert len(retention.list_subnet_trend(
            conn, to_month="2026-10")) == 2
        # Комбинация окна и фильтра.
        assert retention.list_subnet_trend(
            conn, months=1, subnet="10.0.0.0/24") == [
            retention.list_subnet_trend(conn, months=1)[0],
        ]
    finally:
        conn.close()


def test_list_subnet_trend_invalid_args(real_db):
    conn = db.get_connection(real_db)
    try:
        with pytest.raises(ValueError):
            retention.list_subnet_trend(conn, months=0)
        with pytest.raises(ValueError):
            retention.list_subnet_trend(conn, months="abc")
        with pytest.raises(ValueError):
            retention.list_subnet_trend(conn, from_month="2026-13")
        with pytest.raises(ValueError):
            retention.list_subnet_trend(conn, to_month="ноябрь")
    finally:
        conn.close()


def test_list_subnet_trend_missing_table():
    """База без таблицы v10 — пустой список, без исключения."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        assert retention.list_subnet_trend(conn) == []
        assert retention.list_subnet_trend(conn, months=3) == []
    finally:
        conn.close()


# ================= ОТЧЁТЫ =================

TREND_ROWS = [
    {"month": "2026-10", "subnet": "10.0.0.0/24", "scans_total": 1,
     "observations_total": 3, "observations_online": 2, "busy_pct": 66.7,
     "computed_at": "2026-11-01T00:00:00+00:00"},
    {"month": "2026-10", "subnet": "192.168.1.0/24", "scans_total": 1,
     "observations_total": 2, "observations_online": 2, "busy_pct": 100.0,
     "computed_at": "2026-11-01T00:00:00+00:00"},
    {"month": "2026-11", "subnet": "10.0.0.0/24", "scans_total": 1,
     "observations_total": 1, "observations_online": 0, "busy_pct": 0.0,
     "computed_at": "2026-12-01T00:00:00+00:00"},
]


def _device(ip, status="occupied"):
    return {
        "ip": ip,
        "macs": [],
        "hostname": "",
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "status": status,
        "conflict": False,
        "online": status in ("occupied", "conflict"),
        "last_seen": "",
    }


def _snapshot(ts="2026-12-20T09:00:00+00:00"):
    return {
        "timestamp": ts,
        "subnet": "10.0.0.0/24",
        "devices": [_device("10.0.0.10")],
        "online_count": 1,
        "offline_count": 0,
        "passive_count": 0,
        "total_hosts": 254,
    }


def test_excel_trend_sheet():
    wb = Workbook()
    wb.remove(wb.active)
    reports.write_subnet_trend_sheet(wb, TREND_ROWS)
    assert wb.sheetnames == ["Тренд подсетей"]
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    ws = load_workbook(buf)["Тренд подсетей"]
    rows = [[cell.value for cell in row] for row in ws.iter_rows()]
    assert rows[0] == ["Месяц", "10.0.0.0/24", "192.168.1.0/24"]
    assert rows[1][0] == "2026-10"
    assert rows[1][1] == "66.7%"
    assert rows[1][2] == "100.0%"
    assert rows[2][1] == "0.0%"
    # Нет данных за месяц — прочерк.
    assert rows[2][2] == "—"


def test_excel_trend_sheet_empty():
    wb = Workbook()
    wb.remove(wb.active)
    reports.write_subnet_trend_sheet(wb, [])
    ws = wb["Тренд подсетей"]
    assert ws["A1"].value == "Нет данных трендов занятости подсетей."


def test_excel_builder_with_trend_sheet():
    body = reports.build_excel_report_bytes(
        _snapshot(), subnet_trend=TREND_ROWS)
    assert body[:2] == b"PK"
    wb = load_workbook(io.BytesIO(body))
    assert "Тренд подсетей" in wb.sheetnames
    # Без тренда лист не создаётся (обратная совместимость).
    wb2 = load_workbook(io.BytesIO(
        reports.build_excel_report_bytes(_snapshot())))
    assert "Тренд подсетей" not in wb2.sheetnames


def test_pdf_builder_with_trend():
    body = reports.build_pdf_report_bytes(
        _snapshot(), known_count=1, subnet_trend=TREND_ROWS)
    assert body[:5] == b"%PDF-"
    assert len(body) > 2000
    # Пустой тренд не ломает отчёт.
    body2 = reports.build_pdf_report_bytes(
        _snapshot(), subnet_trend=[])
    assert body2[:5] == b"%PDF-"


# ================= API =================

class TestSubnetTrendApi:
    def test_endpoint_returns_trend(self, api_client, tmp_db_path):
        conn = db.get_connection(tmp_db_path)
        try:
            _add_scan(conn, "2026-10-05T10:00:00+00:00", "10.0.0.0/24",
                      [(1, "10.0.0.1", "occupied"),
                       (2, "10.0.0.2", "offline")])
            retention.rollup_monthly(conn)
        finally:
            conn.close()
        response = api_client.get("/api/subnet-trend")
        assert response.status_code == 200
        data = response.get_json()
        assert data["count"] == 1
        row = data["items"][0]
        assert row["month"] == "2026-10"
        assert row["subnet"] == "10.0.0.0/24"
        assert row["busy_pct"] == 50.0

    def test_endpoint_filters_and_errors(self, api_client, tmp_db_path):
        conn = db.get_connection(tmp_db_path)
        try:
            _fill_two_months(conn)
            retention.rollup_monthly(conn)
        finally:
            conn.close()
        # Фильтр подсети.
        data = api_client.get(
            "/api/subnet-trend?subnet=192.168.1.0/24").get_json()
        assert data["count"] == 1
        assert data["items"][0]["subnet"] == "192.168.1.0/24"
        # Окно месяцев.
        data = api_client.get("/api/subnet-trend?months=1").get_json()
        assert data["count"] == 1
        assert data["items"][0]["month"] == "2026-11"
        # Ошибки валидации — 400.
        assert api_client.get("/api/subnet-trend?months=0").status_code \
            == 400
        assert api_client.get(
            "/api/subnet-trend?from_month=2026-13").status_code == 400

    def test_reports_download_includes_trend(self, api_client, tmp_db_path):
        run_id = db.save_snapshot_to_db(
            _snapshot("2026-10-05T10:00:00+00:00"), db_path=tmp_db_path)
        conn = db.get_connection(tmp_db_path)
        try:
            retention.rollup_monthly(conn)
        finally:
            conn.close()
        response = api_client.get(
            f"/api/reports/download?scan_id={run_id}&format=xlsx")
        assert response.status_code == 200
        assert response.data[:2] == b"PK"
        wb = load_workbook(io.BytesIO(response.data))
        assert "Тренд подсетей" in wb.sheetnames
