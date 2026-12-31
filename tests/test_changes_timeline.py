#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты таймлайна изменений сети (направление 1, п. 1.2).

Ядро — объединённая лента ``store.query_changes`` (события типов
изменения, пополевиные изменения ``device_changes`` и новые регистрации
агентов), API ``GET /api/changes`` (``ncheck/server/app.py``) и лист/
секция «Изменения сети» в отчётах Excel и PDF (``ncheck/reports.py``).
БД — настоящие SQLite во ``tmp_path`` (по образцу tests/test_subnet_trend.py).
"""

import io
from pathlib import Path

import pytest
from openpyxl import Workbook, load_workbook

from ncheck import db, reports
from ncheck.server import store

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT = ROOT / "ncheck" / "web" / "dashboard.html"


def _add_device(conn, device_id, ip, hostname=""):
    conn.execute(
        "INSERT OR IGNORE INTO devices (id, uid, current_ip, status,"
        " hostname, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (device_id, f"uid-{device_id}", ip, "occupied", hostname,
         "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
    )


def _add_event(conn, event_type, ts, device_id=None, ip=None, details=""):
    cur = conn.execute(
        "INSERT INTO events (created_at, event_type, device_id, ip, details)"
        " VALUES (?, ?, ?, ?, ?)",
        (ts, event_type, device_id, ip, details),
    )
    conn.commit()
    return cur.lastrowid


def _add_field_change(conn, device_id, ip, field, old, new, ts):
    conn.execute(
        "INSERT INTO device_changes (device_id, run_id, ip, field,"
        " old_value, new_value, changed_at) VALUES (?, NULL, ?, ?, ?, ?, ?)",
        (device_id, ip, field, old, new, ts),
    )
    conn.commit()


def _add_agent(conn, agent_id, hostname, ts, last_ip=""):
    conn.execute(
        "INSERT INTO agents (agent_id, token_hash, hostname, created_at,"
        " last_ip, agent_version) VALUES (?, ?, ?, ?, ?, '')",
        (agent_id, f"hash-{agent_id}", hostname, ts, last_ip),
    )
    conn.commit()


@pytest.fixture
def server_db(tmp_db_path):
    """Настоящая серверная БД (клиентская + серверная схемы) и соединение."""
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        yield conn
    finally:
        conn.close()


# ================= ЛЕНТА ИЗМЕНЕНИЙ =================

def test_query_changes_unions_sources(server_db):
    _add_device(server_db, 1, "10.0.0.1", hostname="pc-1")
    _add_event(server_db, "DEVICE_NEW", "2026-10-01T10:00:00+00:00",
               device_id=1, ip="10.0.0.1", details='{"hostname": "pc-1"}')
    _add_field_change(server_db, 1, "10.0.0.1", "hostname", "old", "new",
                      "2026-10-02T10:00:00+00:00")
    _add_agent(server_db, "agt_1", "agent-host", "2026-10-03T10:00:00+00:00",
               last_ip="10.0.0.5")
    items, total = store.query_changes(server_db)
    assert total == 3
    assert len(items) == 3
    # Свежие записи — первыми.
    assert [i["kind"] for i in items] == [
        "agent_registration", "field_change", "event",
    ]
    top = items[0]
    assert top["event_type"] == "AGENT_REGISTERED"
    assert top["hostname"] == "agent-host"
    assert top["ip"] == "10.0.0.5"
    mid = items[1]
    assert mid["event_type"] == "FIELD_CHANGE"
    assert mid["old_value"] == "old"
    assert mid["new_value"] == "new"
    assert mid["hostname"] == "pc-1"  # присоединено из devices
    old = items[2]
    assert old["event_type"] == "DEVICE_NEW"
    assert old["details"] == '{"hostname": "pc-1"}'


def test_query_changes_ignores_non_change_events(server_db):
    # События-алерты (не инвентарные изменения) в хронику не попадают.
    _add_event(server_db, "API_KEY_EXPIRING", "2026-10-01T10:00:00+00:00",
               ip="api-key:1", details="{}")
    _add_event(server_db, "SUBNET_BUSY", "2026-10-01T11:00:00+00:00")
    items, total = store.query_changes(server_db)
    assert total == 0
    assert items == []


def test_query_changes_filters(server_db):
    _add_device(server_db, 1, "10.0.0.1")
    _add_device(server_db, 2, "10.0.0.2")
    _add_event(server_db, "DEVICE_NEW", "2026-10-01T10:00:00+00:00",
               device_id=1, ip="10.0.0.1")
    _add_event(server_db, "DEVICE_OFFLINE", "2026-10-02T10:00:00+00:00",
               device_id=2, ip="10.0.0.2")
    _add_field_change(server_db, 1, "10.0.0.1", "ip", "10.0.0.9", "10.0.0.1",
                      "2026-10-03T10:00:00+00:00")
    # По типу.
    items, total = store.query_changes(server_db, event_type="FIELD_CHANGE")
    assert total == 1
    assert items[0]["kind"] == "field_change"
    # По id устройства.
    items, total = store.query_changes(server_db, device="1")
    assert total == 2
    # По IP.
    items, total = store.query_changes(server_db, device="10.0.0.2")
    assert total == 1
    assert items[0]["ip"] == "10.0.0.2"
    # По периоду.
    items, total = store.query_changes(
        server_db, ts_from="2026-10-02T00:00:00+00:00",
        ts_to="2026-10-02T23:59:59+00:00")
    assert total == 1
    assert items[0]["event_type"] == "DEVICE_OFFLINE"


def test_query_changes_pagination(server_db):
    for i in range(5):
        _add_event(server_db, "DEVICE_NEW", f"2026-10-0{i + 1}T10:00:00+00:00",
                   ip=f"10.0.0.{i + 1}")
    items, total = store.query_changes(server_db, limit=2, offset=2)
    assert total == 5
    assert len(items) == 2
    # Свежие сверху: offset=2 → 10.0.0.3 и 10.0.0.2.
    assert [i["ip"] for i in items] == ["10.0.0.3", "10.0.0.2"]
    items_all, total_all = store.query_changes(server_db, limit=None)
    assert total_all == 5
    assert len(items_all) == 5


# ================= API =================

class TestChangesApi:
    def test_endpoint_returns_feed(self, api_client, tmp_db_path):
        conn = store.get_server_connection(tmp_db_path)
        try:
            _add_device(conn, 1, "10.0.0.1")
            _add_event(conn, "DEVICE_NEW", "2026-10-01T10:00:00+00:00",
                       device_id=1, ip="10.0.0.1")
        finally:
            conn.close()
        response = api_client.get("/api/changes")
        assert response.status_code == 200
        data = response.get_json()
        assert data["total"] == 1
        item = data["items"][0]
        assert item["kind"] == "event"
        assert item["event_type"] == "DEVICE_NEW"
        assert item["ip"] == "10.0.0.1"

    def test_endpoint_filters_and_errors(self, api_client, tmp_db_path):
        conn = store.get_server_connection(tmp_db_path)
        try:
            _add_device(conn, 1, "10.0.0.1")
            _add_event(conn, "DEVICE_NEW", "2026-10-01T10:00:00+00:00",
                       device_id=1, ip="10.0.0.1")
            _add_event(conn, "DEVICE_OFFLINE", "2026-10-05T10:00:00+00:00",
                       device_id=1, ip="10.0.0.1")
        finally:
            conn.close()
        data = api_client.get(
            "/api/changes?event_type=DEVICE_OFFLINE").get_json()
        assert data["total"] == 1
        assert data["items"][0]["event_type"] == "DEVICE_OFFLINE"
        # Дата без времени: ``to`` включает весь день.
        data = api_client.get("/api/changes?to=2026-10-01").get_json()
        assert data["total"] == 1
        assert data["items"][0]["event_type"] == "DEVICE_NEW"
        # Ошибки валидации — 400.
        assert api_client.get(
            "/api/changes?from=not-a-date").status_code == 400
        assert api_client.get("/api/changes?limit=0").status_code == 400


# ================= ОТЧЁТЫ =================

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


CHANGES = [
    {"kind": "event", "source_id": 1, "ts": "2026-10-01T10:00:00+00:00",
     "device_id": 1, "ip": "10.0.0.1", "event_type": "DEVICE_NEW",
     "field": "", "old_value": "", "new_value": "",
     "details": '{"hostname": "pc-1"}', "hostname": "pc-1",
     "friendly_name": ""},
    {"kind": "field_change", "source_id": 2, "ts": "2026-10-02T10:00:00+00:00",
     "device_id": 1, "ip": "10.0.0.1", "event_type": "FIELD_CHANGE",
     "field": "hostname", "old_value": "old", "new_value": "pc-1",
     "details": "", "hostname": "", "friendly_name": ""},
]


def test_excel_changes_sheet():
    wb = Workbook()
    wb.remove(wb.active)
    reports.write_changes_sheet(wb, CHANGES)
    ws = wb["Изменения сети"]
    rows = [[cell.value for cell in row] for row in ws.iter_rows()]
    assert rows[0] == ["Время", "Тип", "Устройство", "IP", "Что изменилось"]
    assert rows[1][1] == "DEVICE_NEW"
    assert rows[2][4] == "hostname: old → pc-1"


def test_excel_changes_sheet_empty():
    wb = Workbook()
    wb.remove(wb.active)
    reports.write_changes_sheet(wb, [])
    ws = wb["Изменения сети"]
    assert ws["A2"].value == "Нет данных."


def test_excel_changes_sheet_truncation_note():
    wb = Workbook()
    wb.remove(wb.active)
    many = [dict(CHANGES[0], source_id=i) for i in range(reports.MAX_CHANGES_ROWS + 5)]
    reports.write_changes_sheet(wb, many, total=len(many))
    ws = wb["Изменения сети"]
    values = [row[0].value for row in ws.iter_rows()]
    assert any(str(v).startswith("…показаны первые") for v in values if v)


def test_excel_builder_with_changes_sheet():
    body = reports.build_excel_report_bytes(_snapshot(), changes=CHANGES)
    assert body[:2] == b"PK"
    wb = load_workbook(io.BytesIO(body))
    assert "Изменения сети" in wb.sheetnames


def test_pdf_builder_with_changes():
    body = reports.build_pdf_report_bytes(_snapshot(), changes=CHANGES)
    assert body[:5] == b"%PDF-"
    # Пустая лента не ломает отчёт.
    body2 = reports.build_pdf_report_bytes(_snapshot(), changes=[])
    assert body2[:5] == b"%PDF-"


class TestChangesReportApi:
    def test_reports_download_includes_changes(self, api_client, tmp_db_path):
        run_id = db.save_snapshot_to_db(
            _snapshot("2026-10-05T10:00:00+00:00"), db_path=tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            _add_device(conn, 1, "10.0.0.1")
            _add_event(conn, "DEVICE_NEW", "2026-10-04T10:00:00+00:00",
                       device_id=1, ip="10.0.0.1")
        finally:
            conn.close()
        response = api_client.get(
            f"/api/reports/download?scan_id={run_id}&format=xlsx")
        assert response.status_code == 200
        assert response.data[:2] == b"PK"
        wb = load_workbook(io.BytesIO(response.data))
        assert "Изменения сети" in wb.sheetnames
        # changes_days=0 отключает секцию.
        response = api_client.get(
            f"/api/reports/download?scan_id={run_id}&format=xlsx"
            "&changes_days=0")
        assert response.status_code == 200
        wb = load_workbook(io.BytesIO(response.data))
        assert "Изменения сети" not in wb.sheetnames


# ================= ДАШБОРД =================

def test_dashboard_tab_present():
    """Артефакт содержит вкладку «Хроника изменений», опрос /api/changes."""
    text = ARTIFACT.read_text(encoding="utf-8")
    assert 'data-tab="changes"' in text
    assert 'id="tab-changes"' in text
    assert 'id="change-type"' in text
    assert "/api/changes" in text
    assert "renderChanges" in text
