#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Покрытие ``/api/reports/download`` — отчёты по скану (html/xlsx/json/pdf).

Снимки сохраняются через ``db.save_snapshot_to_db`` во временную БД
(фикстура conftest ``tmp_db_path``); bytes-строители ``reports``
проверяются и напрямую. Реальный порт не поднимается.
"""

import io
import json

import pytest
from openpyxl import load_workbook

from ncheck import db, reports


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


def _device(ip, *, mac="", hostname="", status="occupied"):
    return {
        "ip": ip,
        "macs": [mac] if mac else [],
        "hostname": hostname,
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


@pytest.fixture
def two_scans(tmp_db_path):
    """A: .10 (pc-01). B: .10 переименован + новый .11."""
    run_a = db.save_snapshot_to_db(
        _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01"),
        ]),
        db_path=tmp_db_path,
    )
    run_b = db.save_snapshot_to_db(
        _snapshot("2026-12-21T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01-renamed"),
            _device("192.168.0.11", mac="AA:BB:CC:00:00:02",
                    hostname="tv-01"),
        ]),
        db_path=tmp_db_path,
    )
    return run_a, run_b


class TestReportsDownloadApi:
    def test_html_report_embeds_payload(self, api_client, two_scans):
        _run_a, run_b = two_scans
        response = api_client.get(
            f"/api/reports/download?scan_id={run_b}&format=html"
        )
        assert response.status_code == 200
        assert response.mimetype == "text/html"
        disposition = response.headers.get("Content-Disposition", "")
        assert "attachment" in disposition
        assert f"report-scan-{run_b}-" in disposition
        body = response.data
        assert b"NCHECK_EMBEDDED = {" in body
        assert b"/*__EMBEDDED_DATA__*/ null" not in body
        assert b"</html>" in body

    def test_xlsx_report_is_zip(self, api_client, two_scans):
        _run_a, run_b = two_scans
        response = api_client.get(
            f"/api/reports/download?scan_id={run_b}&format=xlsx"
        )
        assert response.status_code == 200
        assert "spreadsheetml" in response.headers.get("Content-Type", "")
        assert response.data[:2] == b"PK"

    def test_json_report_with_changes(self, api_client, two_scans):
        _run_a, run_b = two_scans
        response = api_client.get(
            f"/api/reports/download?scan_id={run_b}&format=json"
        )
        assert response.status_code == 200
        data = json.loads(response.data.decode("utf-8"))
        assert data["timestamp"].startswith("2026-12-21")
        assert data["summary"]["online"] >= 1
        ips = {d["ip"] for d in data["devices"]}
        assert ips == {"192.168.0.10", "192.168.0.11"}
        # Сравнение с предыдущим сканом: переименование и новое устройство.
        assert data["changes"]

    def test_pdf_report_is_pdf(self, api_client, two_scans):
        _run_a, run_b = two_scans
        response = api_client.get(
            f"/api/reports/download?scan_id={run_b}&format=pdf"
        )
        assert response.status_code == 200
        assert response.mimetype == "application/pdf"
        assert response.data[:5] == b"%PDF-"
        disposition = response.headers.get("Content-Disposition", "")
        assert f"report-scan-{run_b}-" in disposition
        assert ".pdf" in disposition

    def test_first_scan_without_previous(self, api_client, two_scans):
        run_a, _run_b = two_scans
        data = json.loads(api_client.get(
            f"/api/reports/download?scan_id={run_a}&format=json"
        ).data.decode("utf-8"))
        assert data["changes"] == []

    def test_missing_scan_404(self, api_client):
        response = api_client.get(
            "/api/reports/download?scan_id=999999&format=html"
        )
        assert response.status_code == 404

    def test_bad_params_400(self, api_client, two_scans):
        run_a, _run_b = two_scans
        assert api_client.get(
            f"/api/reports/download?scan_id={run_a}&format=docx"
        ).status_code == 400
        assert api_client.get(
            f"/api/reports/download?scan_id={run_a}"
        ).status_code == 400
        assert api_client.get(
            "/api/reports/download?scan_id=abc&format=json"
        ).status_code == 400
        assert api_client.get(
            "/api/reports/download?format=json"
        ).status_code == 400

    def test_viewer_forbidden(self, viewer_client, two_scans):
        run_a, _run_b = two_scans
        assert viewer_client.get(
            f"/api/reports/download?scan_id={run_a}&format=json"
        ).status_code == 403

    def test_audit_records_generation(self, api_client, two_scans):
        _run_a, run_b = two_scans
        api_client.get(
            f"/api/reports/download?scan_id={run_b}&format=json"
        )
        actions = [
            item["action"]
            for item in api_client.get("/api/audit?limit=50").get_json()["items"]
        ]
        assert "report_json_scan" in actions


class TestReportBytesBuilders:
    """Bytes-строители reports дают те же артефакты, что и файловые."""

    def test_excel_builder_roundtrip(self):
        snapshot = _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01"),
        ])
        body = reports.build_excel_report_bytes(snapshot)
        assert body[:2] == b"PK"
        wb = load_workbook(io.BytesIO(body))
        assert wb.sheetnames  # листы созданы

    def test_json_builder_shape(self):
        snapshot = _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01"),
        ])
        data = json.loads(reports.build_json_report_bytes(snapshot))
        assert data["timestamp"] == "2026-12-20T09:00:00+00:00"
        assert data["summary"]["online"] == 1
        assert data["changes"] == []

    def test_html_builder_marker_replaced(self):
        snapshot = _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01"),
        ])
        text = reports.build_html_report_bytes(snapshot).decode("utf-8")
        assert "NCHECK_EMBEDDED = {" in text
        assert "/*__EMBEDDED_DATA__*/ null" not in text

    def test_pdf_builder_bytes(self):
        snapshot = _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01"),
        ])
        body = reports.build_pdf_report_bytes(snapshot, known_count=1)
        assert body[:5] == b"%PDF-"
        assert len(body) > 2000
        # Сравнение с предыдущим сканом также даёт валидный PDF.
        prev = _snapshot("2026-12-19T09:00:00+00:00", [])
        body2 = reports.build_pdf_report_bytes(snapshot, previous=prev)
        assert body2[:5] == b"%PDF-"
