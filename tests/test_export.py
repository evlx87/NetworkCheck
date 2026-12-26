#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 3.4: выгрузка устройств/активов и событий из API.

Приёмка: «выгрузка совпадает с фильтром; тесты на content-type/имя файла».
"""

import io
import json

from openpyxl import load_workbook

from ncheck import db


XLSX_MIMETYPE = (
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)


def _seed_device(conn, ip, *, status="occupied", hostname="", mac=None,
                 asset=None):
    profile = {
        "hostname": hostname,
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
    }
    macs = [mac] if mac else []
    device_id = db.upsert_device(
        conn, ip=ip, macs=macs, profile=profile, status=status,
        timestamp="2026-12-20T09:00:00+00:00",
    )
    if asset:
        conn.execute(
            """
            INSERT INTO assets (
                device_id, inventory_number, location, responsible_person,
                updated_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                device_id,
                asset.get("inventory_number", ""),
                asset.get("location", ""),
                asset.get("responsible_person", ""),
                "2026-12-20T09:00:00+00:00",
            ),
        )
    conn.commit()
    return device_id


def _seed_event(conn, *, event_type, ip="192.168.0.10",
                created_at="2026-12-20T09:00:00+00:00"):
    conn.execute(
        """
        INSERT INTO events (created_at, event_type, device_id, ip, details)
        VALUES (?, ?, NULL, ?, '')
        """,
        (created_at, event_type, ip),
    )
    conn.commit()


# --- Форматы и заголовки -----------------------------------------------------

def test_export_devices_json_contract(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.0.1", status="occupied",
                     mac="AA:00:00:00:00:01")
        _seed_device(conn, "192.168.0.2", status="offline",
                     mac="AA:00:00:00:00:02")
    finally:
        conn.close()
    resp = api_client.get("/api/export/devices?format=json&status=occupied")
    assert resp.status_code == 200
    assert resp.mimetype == "application/json"
    assert resp.headers["Content-Type"].startswith("application/json")
    disposition = resp.headers["Content-Disposition"]
    assert "attachment" in disposition
    assert disposition.startswith('attachment; filename="devices-')
    assert disposition.endswith('.json"')
    payload = json.loads(resp.get_data(as_text=True))
    assert payload["total"] == 1
    assert payload["items"][0]["IP-адрес"] == "192.168.0.1"
    assert "Инвентарный номер" in payload["columns"]


def test_export_devices_csv_with_bom(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.0.1", hostname="pc-1",
                     mac="AA:00:00:00:00:01")
        _seed_device(conn, "192.168.0.2", hostname="pc-2",
                     mac="AA:00:00:00:00:02")
    finally:
        conn.close()
    resp = api_client.get("/api/export/devices?format=csv")
    assert resp.status_code == 200
    assert resp.mimetype.startswith("text/csv")
    assert resp.headers["Content-Disposition"].endswith('.csv"')
    body = resp.get_data()
    assert body.startswith(b"\xef\xbb\xbf"), "CSV должен быть с BOM для Excel"
    text = body.decode("utf-8-sig")
    lines = text.strip().splitlines()
    assert lines[0].startswith("ID,IP-адрес,MAC-адрес")
    assert "pc-1" in text and "pc-2" in text
    assert len(lines) == 3, "заголовок + 2 устройства"


def test_export_devices_xlsx(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.0.1", hostname="pc-1",
                     mac="AA:00:00:00:00:01")
        _seed_device(conn, "192.168.0.2", hostname="pc-2",
                     mac="AA:00:00:00:00:02")
        _seed_device(conn, "192.168.0.3", hostname="pc-3",
                     mac="AA:00:00:00:00:03")
    finally:
        conn.close()
    resp = api_client.get("/api/export/devices?format=xlsx")
    assert resp.status_code == 200
    assert resp.mimetype == XLSX_MIMETYPE
    assert resp.headers["Content-Disposition"].endswith('.xlsx"')
    workbook = load_workbook(io.BytesIO(resp.get_data()))
    sheet = workbook.active
    assert sheet.max_row == 4, "заголовок + 3 устройства"
    assert sheet.cell(row=1, column=2).value == "IP-адрес"
    ips = {sheet.cell(row=r, column=2).value for r in range(2, 5)}
    assert ips == {"192.168.0.1", "192.168.0.2", "192.168.0.3"}


# --- Фильтры совпадают с API -------------------------------------------------

def test_export_respects_q_and_sort(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "10.0.0.3", hostname="web-alpha",
                     mac="BB:00:00:00:00:03")
        _seed_device(conn, "10.0.0.1", hostname="web-beta",
                     mac="BB:00:00:00:00:01")
        _seed_device(conn, "10.0.0.2", hostname="db-gamma",
                     mac="BB:00:00:00:00:02")
    finally:
        conn.close()
    resp = api_client.get("/api/export/devices?format=json&q=web&sort=ip")
    payload = json.loads(resp.get_data(as_text=True))
    assert payload["total"] == 2
    assert [item["IP-адрес"] for item in payload["items"]] == [
        "10.0.0.1", "10.0.0.3"
    ]


def test_export_includes_asset_fields(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(
            conn, "10.0.0.9", mac="CC:00:00:00:00:09",
            asset={
                "inventory_number": "INV-42",
                "location": "Москва, ул. Лесная, 1",
                "responsible_person": "Иванов И.И.",
            },
        )
    finally:
        conn.close()
    payload = json.loads(
        api_client.get("/api/export/devices?format=json").get_data(as_text=True)
    )
    item = payload["items"][0]
    assert item["Инвентарный номер"] == "INV-42"
    assert item["Расположение"] == "Москва, ул. Лесная, 1"
    assert item["Ответственный"] == "Иванов И.И."


def test_export_invalid_format_400(api_client):
    resp = api_client.get("/api/export/devices?format=pdf")
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False


def test_export_invalid_sort_400(api_client):
    resp = api_client.get("/api/export/devices?format=csv&sort=nonexistent")
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False


def test_export_empty_result_still_valid(api_client):
    resp = api_client.get("/api/export/devices?format=csv")
    assert resp.status_code == 200
    text = resp.get_data().decode("utf-8-sig")
    assert text.strip().splitlines()[0].startswith("ID,IP-адрес")
    payload = json.loads(
        api_client.get("/api/export/devices?format=json").get_data(as_text=True)
    )
    assert payload["total"] == 0
    assert payload["items"] == []


# --- Экспорт событий ---------------------------------------------------------

def test_export_events_filter_and_format(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_event(conn, event_type="IP_CONFLICT", ip="10.0.0.5")
        _seed_event(conn, event_type="DEVICE_NEW", ip="10.0.0.6")
        _seed_event(conn, event_type="IP_CONFLICT", ip="10.0.0.7")
    finally:
        conn.close()
    payload = json.loads(
        api_client.get(
            "/api/export/events?format=json&event_type=IP_CONFLICT"
        ).get_data(as_text=True)
    )
    assert payload["total"] == 2
    assert all(item["Тип"] == "IP_CONFLICT" for item in payload["items"])

    resp = api_client.get(
        "/api/export/events?format=xlsx&event_type=DEVICE_NEW"
    )
    workbook = load_workbook(io.BytesIO(resp.get_data()))
    sheet = workbook.active
    assert sheet.max_row == 2, "заголовок + 1 событие"
    assert sheet.cell(row=2, column=3).value == "DEVICE_NEW"


def test_export_unknown_kind_404(api_client):
    resp = api_client.get("/api/export/unknown?format=csv")
    assert resp.status_code == 404
