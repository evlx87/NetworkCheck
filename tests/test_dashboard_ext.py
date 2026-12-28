#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты развития дашборда: /api/stats, карточка устройства, ack/resolve.

Изолированы: временная БД через фикстуры conftest (tmp_db_path/api_client),
рабочая ``ncheck.db`` не затрагивается.
"""

from pathlib import Path

from ncheck import db, reports
from ncheck.server import store

TEMPLATE_PATH = (
    Path(__file__).resolve().parent.parent
    / "ncheck" / "web" / "dashboard.html"
)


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


def _device(ip, *, mac, hostname="", os_name="", manufacturer="",
            device_type="", status="occupied"):
    return {
        "ip": ip,
        "macs": [mac] if mac else [],
        "hostname": hostname,
        "friendly_name": "",
        "manufacturer": manufacturer,
        "device_type": device_type,
        "model": "",
        "os": os_name,
        "confidence": None,
        "status": status,
        "conflict": False,
        "online": status in ("occupied", "conflict"),
        "last_seen": "",
    }


def test_stats_contract(api_client, tmp_db_path):
    db.save_snapshot_to_db(
        _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01", os_name="Ubuntu",
                    manufacturer="Dell", device_type="computer"),
        ]),
        db_path=tmp_db_path,
    )
    db.save_snapshot_to_db(
        _snapshot("2026-12-21T09:00:00+00:00", [
            _device("192.168.0.11", mac="AA:BB:CC:00:00:02",
                    hostname="pc-02", os_name="Windows",
                    manufacturer="HP", device_type="laptop"),
        ]),
        db_path=tmp_db_path,
    )
    resp = api_client.get("/api/stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert {"generated_at", "timeline", "devices", "agents", "events"} <= set(data)
    # Два скана — две точки динамики в хронологическом порядке.
    assert len(data["timeline"]) == 2
    assert data["timeline"][0]["started_at"] < data["timeline"][1]["started_at"]
    names = {row["name"] for row in data["devices"]["by_os"]}
    assert "Ubuntu" in names and "Windows" in names
    vendors = {row["name"] for row in data["devices"]["by_manufacturer"]}
    assert vendors == {"Dell", "HP"}
    # Снимки порождают события жизненного цикла; open-итог неотрицателен.
    assert data["events"]["open"] >= 0
    assert data["events"]["acked"] == 0
    assert len(data["events"]["daily"]) == 14


def test_stats_reader_role(api_client, viewer_client):
    # Аналитика — чтение: доступна и роли viewer.
    assert api_client.get("/api/stats").status_code == 200
    assert viewer_client.get("/api/stats").status_code == 200


def test_device_detail_history_and_changes(api_client, tmp_db_path):
    mac = "AA:BB:CC:00:00:01"
    db.save_snapshot_to_db(
        _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac=mac, hostname="pc-01"),
        ]),
        db_path=tmp_db_path,
    )
    # Тот же MAC, другой IP — устройство то же, IP сменился.
    db.save_snapshot_to_db(
        _snapshot("2026-12-21T09:00:00+00:00", [
            _device("192.168.0.99", mac=mac, hostname="pc-01"),
        ]),
        db_path=tmp_db_path,
    )
    conn = store.get_server_connection(tmp_db_path)
    try:
        row = conn.execute(
            "SELECT id FROM devices WHERE primary_mac = ?", (mac,)
        ).fetchone()
        assert row is not None
        device_id = row["id"]
    finally:
        conn.close()

    resp = api_client.get(f"/api/devices/{device_id}")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["device"]["id"] == device_id
    assert data["appearances"] == 2
    assert len(data["history"]) == 2
    # История в обратном хронологическом порядке: свежий скан первый.
    assert data["history"][0]["ip"] == "192.168.0.99"
    fields = {change["field"] for change in data["changes"]}
    assert "ip" in fields
    # Событий по устройству от сканов нет (DEVICE_NEW пишется без device_id
    # только при смене IP у известного устройства — здесь одно появление на IP).
    assert isinstance(data["events"], list)


def test_device_detail_single_scan_and_404(api_client, tmp_db_path):
    db.save_snapshot_to_db(
        _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01", hostname="pc-01"),
        ]),
        db_path=tmp_db_path,
    )
    conn = store.get_server_connection(tmp_db_path)
    try:
        device_id = conn.execute("SELECT id FROM devices").fetchone()["id"]
    finally:
        conn.close()
    data = api_client.get(f"/api/devices/{device_id}").get_json()
    assert data["appearances"] == 1
    assert data["changes"] == []
    assert api_client.get("/api/devices/999999").status_code == 404


def _first_event_id(tmp_db_path):
    conn = store.get_server_connection(tmp_db_path)
    try:
        row = conn.execute(
            "SELECT id FROM events ORDER BY id LIMIT 1"
        ).fetchone()
        return row["id"] if row else None
    finally:
        conn.close()


def test_event_state_workflow(api_client, viewer_client, tmp_db_path):
    db.save_snapshot_to_db(
        _snapshot("2026-12-20T09:00:00+00:00", [
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01", hostname="pc-01"),
        ]),
        db_path=tmp_db_path,
    )
    db.save_snapshot_to_db(
        _snapshot("2026-12-21T09:00:00+00:00", [
            _device("192.168.0.11", mac="AA:BB:CC:00:00:02", hostname="pc-02"),
            _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                    hostname="pc-01", status="offline"),
        ]),
        db_path=tmp_db_path,
    )
    event_id = _first_event_id(tmp_db_path)
    assert event_id is not None

    # Принять событие: роль admin (>= operator).
    resp = api_client.post(
        f"/api/events/{event_id}/state", json={"state": "ack"}
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["state"] == "ack" and body["event_id"] == event_id

    # Событие теперь в фильтре ack и не в open.
    acked = api_client.get("/api/events?state=ack").get_json()
    assert any(item["id"] == event_id and item["ack_state"] == "ack"
               for item in acked["items"])
    open_page = api_client.get("/api/events?state=open").get_json()
    assert all(item["id"] != event_id for item in open_page["items"])

    # Viewer не может менять состояние.
    resp = viewer_client.post(
        f"/api/events/{event_id}/state", json={"state": "resolved"}
    )
    assert resp.status_code == 403

    # Неверное состояние и несуществующее событие.
    assert api_client.post(
        f"/api/events/{event_id}/state", json={"state": "bogus"}
    ).status_code == 400
    assert api_client.post(
        "/api/events/999999/state", json={"state": "ack"}
    ).status_code == 404

    # Возврат в открытые.
    resp = api_client.post(
        f"/api/events/{event_id}/state", json={"state": "open"}
    )
    assert resp.status_code == 200
    assert resp.get_json()["state"] == "open"

    # Статистика отражает состояния.
    stats = api_client.get("/api/stats").get_json()
    assert stats["events"]["open"] >= 1


def test_event_state_open_mode(open_client, tmp_db_path):
    store.init_server_db(tmp_db_path)
    # В режиме без аутентификации POST разрешён (старая модель).
    conn = store.get_server_connection(tmp_db_path)
    try:
        event_id = db.record_event(conn, "IP_CONFLICT", ip="192.168.0.50")
        conn.commit()
    finally:
        conn.close()
    resp = open_client.post(
        f"/api/events/{event_id}/state", json={"state": "ack"}
    )
    assert resp.status_code == 200
    assert resp.get_json()["actor"] == "local"


def test_dashboard_payload_stats_shape():
    snapshot = _snapshot("2026-12-20T12:00:00+00:00", [
        _device("10.0.0.5", mac="AA:BB:CC:00:00:42", hostname="pc-01",
                os_name="Ubuntu", manufacturer="Lenovo"),
    ])
    payload = reports.build_dashboard_payload(snapshot, [])
    stats = payload["stats"]
    assert {"generated_at", "timeline", "devices", "agents", "events"} <= set(stats)
    assert len(stats["timeline"]) == 1
    assert stats["devices"]["by_status"]
    assert stats["agents"]["by_os"] == []


def test_dashboard_audit_tab_and_export_controls():
    """Вкладка «Аудит» и кнопки экспорта — часть живого шаблона дашборда.

    Экспорт и аудит уже есть в API (этапы 3.4 и 4.1); тест фиксирует,
    что UI их использует: кнопка вкладки audit, секция tab-audit и
    кнопки выгрузки CSV/XLSX/JSON для активов и событий.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'data-tab="audit"' in text
    assert 'id="tab-audit"' in text
    assert 'id="audit-body"' in text
    # По 3 кнопки на исходных вкладках + по 3 во вкладке «Отчёты».
    assert text.count('data-export="devices"') == 6
    assert text.count('data-export="events"') == 6
    assert "'/api/audit?'" in text
    assert "'/api/export/'" in text
def test_dashboard_tokens_tab():
    """Вкладка «Токены регистрации» — часть живого шаблона дашборда.

    Токены регистрации выпускает CLI (``ncheck-server token``); тест
    фиксирует, что UI использует новый ``/api/tokens``: кнопка вкладки,
    секция tab-tokens с формой выпуска и таблицей, вызовы API и скрытие
    в статическом снимке.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'data-tab="tokens"' in text
    assert 'id="tab-tokens"' in text
    assert 'id="tokens-body"' in text
    assert 'id="token-create-btn"' in text
    assert "'/api/tokens'" in text
    assert "deleteJSON('/api/tokens/' + tokenId)" in text
    # Порядок вкладок в switchTab зафиксирован явно.
    assert ("['devices', 'scans', 'events', 'agents', 'tokens', "
            "'notifications', 'reports', 'freeips', 'stats', 'audit']") in text
    # В статическом снимке вкладка скрывается вместе с вкладкой аудита.
    static_part = text.split("function initStaticMode")[1]
    assert '[data-tab="tokens"]' in static_part
def test_dashboard_scan_compare_controls():
    """Сравнение сканов — часть живого шаблона дашборда.

    Тест фиксирует, что вкладка «История сканов» использует новый
    ``/api/scans/compare``: селекты A/B, кнопка и рендер результатов.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'id="compare-a"' in text
    assert 'id="compare-b"' in text
    assert 'id="compare-btn"' in text
    assert 'id="compare-box"' in text
    assert "'/api/scans/compare?'" in text
    assert "populateCompareSelects" in text
def test_dashboard_notifications_tab():
    """Вкладка «Уведомления» — часть живого шаблона дашборда.

    Тест фиксирует, что UI использует ``/api/notifications`` и
    ``/api/notifications/test``: кнопка вкладки, секция, таблица каналов
    и скрытие в статическом снимке.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'data-tab="notifications"' in text
    assert 'id="tab-notifications"' in text
    assert 'id="notifications-body"' in text
    assert 'id="notif-summary"' in text
    assert "'/api/notifications'" in text
    assert "'/api/notifications/test'" in text
    static_part = text.split("function initStaticMode")[1]
    assert '[data-tab="notifications"]' in static_part
def test_dashboard_refresh_interval_control():
    """Селектор интервала автообновления — часть шаблона дашборда.

    Жёсткий 30-секундный интервал заменён на настраиваемый: значение
    хранится в localStorage, таймер перепланируется без перезагрузки.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'id="refresh-interval"' in text
    assert "ncheck_refresh_interval_ms" in text
    assert "scheduleRefresh" in text
    assert "setInterval(() => loadAll(true), 30000)" not in text
def test_dashboard_reports_tab():
    """Вкладка «Отчёты» — часть живого шаблона дашборда.

    Тест фиксирует использование ``/api/reports/download``: кнопка
    вкладки, секция, селектор сканов и четыре формата отчёта; быстрый
    выгрузки текущей базы переиспользуют data-export кнопки.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'data-tab="reports"' in text
    assert 'id="tab-reports"' in text
    assert 'id="report-scan"' in text
    assert "'/api/reports/download?'" in text
    assert text.count('data-report-format=') == 4
    static_part = text.split("function initStaticMode")[1]
    assert '[data-tab="reports"]' in static_part
def test_dashboard_freeips_tab():
    """Вкладка «Свободные IP» — часть живого шаблона дашборда (направление 1).

    Тест фиксирует контракт UI: кнопка вкладки, секция со сводкой,
    свободными блоками и подозрительными адресами, вызов ``/api/free-ips``
    и кнопки выгрузки CSV/XLSX/JSON.
    """
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'data-tab="freeips"' in text
    assert 'id="tab-freeips"' in text
    assert 'id="freeips-body"' in text
    assert 'id="freeips-blocks-body"' in text
    assert 'id="freeips-suspects-body"' in text
    assert "'/api/free-ips'" in text
    assert 'renderFreeIps' in text
    assert text.count('data-export="free-ips"') == 3
    # Порядок вкладок в switchTab зафиксирован явно.
    assert ("['devices', 'scans', 'events', 'agents', 'tokens', "
            "'notifications', 'reports', 'freeips', 'stats', 'audit']") in text
