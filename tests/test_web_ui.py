#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 3.2: вкладка «События/алерты» (API) и единый источник UI.

Живой дашборд и статический снимок reports.py строятся из одного файла
``ncheck/web/dashboard.html``: снимок отличается только встроенным
payload'ом ``window.NCHECK_EMBEDDED``.
"""

from pathlib import Path

from ncheck import db, reports


TEMPLATE_PATH = (
    Path(__file__).resolve().parent.parent
    / "ncheck" / "web" / "dashboard.html"
)


def _seed_event(conn, *, event_type, ip="192.168.0.10", device_id=None,
                details="", created_at="2026-12-20T09:00:00+00:00"):
    conn.execute(
        """
        INSERT INTO events (created_at, event_type, device_id, ip, details)
        VALUES (?, ?, ?, ?, ?)
        """,
        (created_at, event_type, device_id, ip, details),
    )
    conn.commit()


def _seed_device_with_name(conn, ip="192.168.0.10", hostname="pc-01",
                           friendly_name="ПК №1",
                           mac="AA:BB:CC:00:00:42"):
    profile = {
        "hostname": hostname,
        "friendly_name": friendly_name,
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
    }
    device_id = db.upsert_device(
        conn, ip=ip, macs=[mac], profile=profile, status="occupied",
        timestamp="2026-12-20T09:00:00+00:00",
    )
    conn.commit()
    return device_id


# --- Контракт /api/events ----------------------------------------------------

def test_events_empty_contract(api_client):
    resp = api_client.get("/api/events")
    assert resp.status_code == 200
    data = resp.get_json()
    assert set(data) == {"items", "total", "limit", "offset"}
    assert data["items"] == []
    assert data["total"] == 0


def test_events_pagination_and_type_filter(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        for i in range(4):
            _seed_event(
                conn, event_type="IP_CONFLICT",
                ip=f"192.168.0.{i + 1}",
                created_at=f"2026-12-20T0{i + 1}:00:00+00:00",
            )
        _seed_event(conn, event_type="DEVICE_NEW", ip="192.168.0.9")
    finally:
        conn.close()
    first = api_client.get("/api/events?limit=2&offset=0").get_json()
    assert first["total"] == 5
    assert len(first["items"]) == 2
    assert first["items"][0]["id"] > first["items"][1]["id"], "новые сверху"
    third = api_client.get("/api/events?limit=2&offset=4").get_json()
    assert len(third["items"]) == 1
    conflicts = api_client.get("/api/events?event_type=IP_CONFLICT").get_json()
    assert conflicts["total"] == 4
    assert all(e["event_type"] == "IP_CONFLICT" for e in conflicts["items"])


def test_events_join_device_names(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        device_id = _seed_device_with_name(conn)
        _seed_event(conn, event_type="DEVICE_OFFLINE",
                    device_id=device_id, details="не отвечает")
    finally:
        conn.close()
    data = api_client.get("/api/events").get_json()
    assert data["total"] == 1
    event = data["items"][0]
    assert event["hostname"] == "pc-01"
    assert event["friendly_name"] == "ПК №1"
    assert event["device_id"] == device_id


def test_events_invalid_limit_returns_400(api_client):
    resp = api_client.get("/api/events?limit=abc")
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False


# --- Единый источник UI -------------------------------------------------------

def test_dashboard_file_has_tabs_and_embed_marker():
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    for tab_id in ("tab-devices", "tab-scans", "tab-events", "tab-agents"):
        assert f'id="{tab_id}"' in text, tab_id
    # Живой сервер отдаёт файл как есть: маркер payload'ов не подставлен.
    assert "/*__EMBEDDED_DATA__*/ null" in text


def test_dashboard_csp_nonce_without_unsafe_inline(api_client):
    """Этап 4.3: живой дашборд отдаёт CSP с nonce, без 'unsafe-inline'."""
    response = api_client.get("/")
    assert response.status_code == 200
    csp = response.headers["Content-Security-Policy"]
    assert "unsafe-inline" not in csp
    assert "script-src 'self' 'nonce-" in csp
    assert "style-src 'self' 'nonce-" in csp
    html = response.get_data(as_text=True)
    # placeholder заменён; nonce в <style> и трёх <script>
    assert "__CSP_NONCE__" not in html
    assert html.count('nonce="') == 4


def test_api_csp_has_no_nonce(anon_client):
    """Этап 4.3: у API-ответов CSP без nonce и без 'unsafe-inline'."""
    response = anon_client.get("/api/health")
    csp = response.headers["Content-Security-Policy"]
    assert "nonce-" not in csp
    assert "unsafe-inline" not in csp


def test_live_server_serves_unified_dashboard(api_client):
    resp = api_client.get("/")
    assert resp.status_code == 200
    assert resp.mimetype == "text/html"
    text = resp.get_data(as_text=True)
    assert 'data-tab="events"' in text
    # Живой сервер отдаёт шаблон как есть: payload не подставлен.
    assert "/*__EMBEDDED_DATA__*/ null" in text


def test_dashboard_theme_and_new_export_controls(api_client):
    """Тема, PDF-отчёт и экспорт сравнения — часть живого дашборда."""
    response = api_client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    # Переключатель темы, сохранение выбора и светлая палитра.
    assert 'id="theme-btn"' in html
    assert "ncheck_theme" in html
    assert 'html[data-theme="light"]' in html
    assert "--chart-online:" in html
    light_part = html.split('html[data-theme="light"]', 1)[1]
    assert "--chart-online:" in light_part
    assert "--badge-ok-text:" in light_part
    # Кнопки PDF и выгрузки сравнения.
    assert 'data-report-format="pdf"' in html
    assert 'data-compare-export="csv"' in html
    assert 'data-compare-export="xlsx"' in html
    assert 'data-compare-export="json"' in html


def test_static_snapshot_uses_same_template(tmp_path):
    snapshot = {
        "timestamp": "2026-12-20T12:00:00+00:00",
        "subnet": "192.168.0.0/24",
        "devices": [{
            "ip": "192.168.0.10", "status": "occupied",
            "macs": ["AA:BB:CC:00:00:42"], "hostname": "pc-01",
            "friendly_name": "", "manufacturer": "", "device_type": "",
            "model": "", "os": "", "confidence": None,
            "open_ports": [], "banners": {}, "snmp": {}, "smb": None,
            "conflict": False, "online": True, "passive_only": False,
            "last_seen": "2026-12-20T12:00:00+00:00",
        }],
        "online_count": 1, "offline_count": 0,
        "passive_count": 0, "total_hosts": 254,
    }
    output = tmp_path / "snapshot.html"
    reports.write_html_dashboard(snapshot, [], str(output), known_count=1)
    text = output.read_text(encoding="utf-8")
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    # Тот же шаблон, что и у живого UI: вкладки и стили совпадают.
    assert 'data-tab="events"' in text
    assert "/*__EMBEDDED_DATA__*/ null" not in text
    assert "window.NCHECK_EMBEDDED = {" in text
    # Отличие от шаблона — только подставленный payload.
    without_payload = text.replace(
        'window.NCHECK_EMBEDDED = ' + _payload_json(text) + ';',
        'window.NCHECK_EMBEDDED = /*__EMBEDDED_DATA__*/ null;', 1,
    )
    assert without_payload == template


def _payload_json(html_text):
    """Вырезает JSON payload из строки window.NCHECK_EMBEDDED = ...;</script>."""
    marker = "window.NCHECK_EMBEDDED = "
    start = html_text.index(marker) + len(marker)
    end = html_text.index(";</script>", start)
    return html_text[start:end]


def test_build_dashboard_payload_shape():
    snapshot = {
        "timestamp": "2026-12-20T12:00:00+00:00",
        "subnet": "10.0.0.0/24",
        "devices": [],
        "online_count": 0, "offline_count": 0,
        "passive_count": 0, "total_hosts": 254,
    }
    payload = reports.build_dashboard_payload(snapshot, [], known_count=0)
    assert set(payload) == {
        "time", "version", "overview",
        "devices", "agents", "scans", "events", "stats",
    }
    for tab in ("devices", "agents", "scans", "events"):
        assert set(payload[tab]) == {"items", "total"}, tab
    assert payload["overview"]["devices"]["total"] == 0
    assert payload["scans"]["total"] == 1  # текущий снимок попал в историю
