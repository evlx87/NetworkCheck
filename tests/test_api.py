#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты API-контракта этапа 3.1: пагинация, фильтры, сортировка, валидация.

Риск R14. Тесты изолированы: временная БД через фикстуры ``tmp_db_path`` /
``api_client`` (см. ``conftest.py``), рабочая ``ncheck.db`` не затрагивается.
Новые тесты намеренно в pytest-стиле (без ``unittest.TestCase``).
"""

import secrets
from datetime import timedelta

from ncheck import db
from ncheck.server import store
from ncheck.timeutil import iso_utc, utc_now


def _seed_device(conn, ip, *, status="occupied", hostname="", mac=None,
                 ts="2026-12-20T09:00:00+00:00"):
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
        conn, ip=ip, macs=macs, profile=profile, status=status, timestamp=ts
    )
    # upsert_device — строительный блок и коммит не делает (транзакцию
    # закрывает вызывающий код): коммитим явно, иначе conn.close() откатит
    # незаметнённые изменения и API их не увидит.
    conn.commit()
    return device_id


def _seed_agent(conn, *, hostname, last_seen=None):
    """Прямая вставка агента с заданным last_seen (для статусов online/offline)."""
    conn.execute(
        """
        INSERT INTO agents (
            agent_id, token_hash, hostname, created_at, last_seen,
            last_ip, latest_inventory_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "agt_" + secrets.token_hex(6),
            "th_" + secrets.token_hex(8),
            hostname,
            "2026-12-20T08:00:00+00:00",
            last_seen,
            "192.168.0.5",
            "{}",
        ),
    )
    conn.commit()


def _seed_scan(conn, *, subnet="192.168.0.0/24",
               started="2026-12-20T09:00:00+00:00"):
    conn.execute(
        """
        INSERT INTO scan_runs (
            started_at, finished_at, subnet, mode, total_hosts,
            online_count, offline_count, conflict_count, duration_sec
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (started, started, subnet, "scan", 254, 10, 244, 0, 12.5),
    )
    conn.commit()


# --- Контракт и пагинация -------------------------------------------------

def test_empty_db_returns_contract(api_client):
    resp = api_client.get("/api/devices")
    assert resp.status_code == 200
    data = resp.get_json()
    assert set(data) == {"items", "total", "limit", "offset"}
    assert data["items"] == []
    assert data["total"] == 0


def test_devices_default_pagination(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        for i in range(1, 6):
            _seed_device(conn, f"192.168.0.{i}", hostname=f"pc{i}",
                         mac=f"AA:BB:CC:00:00:{i:02X}")
    finally:
        conn.close()
    data = api_client.get("/api/devices").get_json()
    assert data["total"] == 5
    assert len(data["items"]) == 5
    assert data["limit"] == store.DEFAULT_PAGE_LIMIT
    assert data["offset"] == 0


def test_devices_limit_offset_window(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        for i in range(1, 6):
            _seed_device(conn, f"10.0.0.{i}", mac=f"AA:BB:CC:11:00:{i:02X}")
    finally:
        conn.close()
    first = api_client.get("/api/devices?limit=2&offset=0").get_json()
    second = api_client.get("/api/devices?limit=2&offset=2").get_json()
    third = api_client.get("/api/devices?limit=2&offset=4").get_json()
    assert first["total"] == second["total"] == third["total"] == 5
    assert len(first["items"]) == 2
    assert len(second["items"]) == 2
    assert len(third["items"]) == 1
    first_ips = {d["ip"] for d in first["items"]}
    second_ips = {d["ip"] for d in second["items"]}
    assert not (first_ips & second_ips), "окна пагинации не должны пересекаться"


def test_devices_limit_clamped_to_max(api_client):
    data = api_client.get("/api/devices?limit=999999").get_json()
    assert data["limit"] == store.MAX_PAGE_LIMIT


# --- Фильтры --------------------------------------------------------------

def test_devices_status_filter(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.1.1", status="occupied",
                     mac="AA:00:00:00:00:01")
        _seed_device(conn, "192.168.1.2", status="offline",
                     mac="AA:00:00:00:00:02")
        _seed_device(conn, "192.168.1.3", status="conflict",
                     mac="AA:00:00:00:00:03")
    finally:
        conn.close()
    data = api_client.get("/api/devices?status=occupied").get_json()
    assert data["total"] == 1
    assert [d["ip"] for d in data["items"]] == ["192.168.1.1"]
    assert api_client.get("/api/devices").get_json()["total"] == 3


def test_devices_q_filter(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.2.1", hostname="web-server-01",
                     mac="BB:00:00:00:00:01")
        _seed_device(conn, "192.168.2.2", hostname="db-server",
                     mac="BB:00:00:00:00:02")
    finally:
        conn.close()
    by_name = api_client.get("/api/devices?q=web").get_json()
    assert by_name["total"] == 1
    assert by_name["items"][0]["hostname"] == "web-server-01"
    by_ip = api_client.get("/api/devices?q=192.168.2.2").get_json()
    assert by_ip["total"] == 1
    assert by_ip["items"][0]["ip"] == "192.168.2.2"


def test_agents_status_filter(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        now = utc_now()
        _seed_agent(conn, hostname="fresh-agent", last_seen=iso_utc(now))
        _seed_agent(conn, hostname="stale-agent",
                    last_seen=iso_utc(now - timedelta(hours=2)))
        _seed_agent(conn, hostname="never-seen", last_seen=None)
    finally:
        conn.close()
    online = api_client.get("/api/agents?status=online").get_json()
    assert online["total"] == 1
    assert online["items"][0]["hostname"] == "fresh-agent"
    assert api_client.get("/api/agents?status=offline").get_json()["total"] == 1
    assert api_client.get("/api/agents?status=pending").get_json()["total"] == 1
    assert api_client.get("/api/agents").get_json()["total"] == 3


# --- Сортировка -----------------------------------------------------------

def test_devices_sort_asc_and_desc(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "10.1.0.3", mac="CC:00:00:00:00:03")
        _seed_device(conn, "10.1.0.1", mac="CC:00:00:00:00:01")
        _seed_device(conn, "10.1.0.2", mac="CC:00:00:00:00:02")
    finally:
        conn.close()
    asc = api_client.get("/api/devices?sort=ip").get_json()
    desc = api_client.get("/api/devices?sort=-ip").get_json()
    assert [d["ip"] for d in asc["items"]] == [
        "10.1.0.1", "10.1.0.2", "10.1.0.3"
    ]
    assert [d["ip"] for d in desc["items"]] == [
        "10.1.0.3", "10.1.0.2", "10.1.0.1"
    ]


def test_devices_sort_invalid_field_400(api_client):
    resp = api_client.get("/api/devices?sort=nonexistent")
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False


# --- Валидация параметров -------------------------------------------------

def test_invalid_limit_returns_400(api_client):
    for bad in ("abc", "0", "-5", "1.5"):
        resp = api_client.get(f"/api/devices?limit={bad}")
        assert resp.status_code == 400, bad
        assert resp.get_json()["ok"] is False


def test_invalid_offset_returns_400(api_client):
    assert api_client.get("/api/devices?offset=-1").status_code == 400
    assert api_client.get("/api/devices?offset=abc").status_code == 400


# --- Сканы и общий контракт ---------------------------------------------

def test_scans_pagination(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        for i in range(3):
            _seed_scan(conn, subnet=f"10.{i}.0.0/24",
                       started=f"2026-12-2{i + 1}T09:00:00+00:00")
    finally:
        conn.close()
    first = api_client.get("/api/scans?limit=2&offset=0").get_json()
    assert first["total"] == 3
    assert len(first["items"]) == 2
    assert first["items"][0]["id"] > first["items"][1]["id"], "новые сверху"
    second = api_client.get("/api/scans?limit=2&offset=2").get_json()
    assert len(second["items"]) == 1


def test_unified_contract_all_endpoints(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.9.1", mac="DD:00:00:00:00:01")
        _seed_agent(conn, hostname="contract-agent", last_seen=iso_utc(utc_now()))
        _seed_scan(conn)
    finally:
        conn.close()
    for url in ("/api/devices", "/api/agents", "/api/scans"):
        data = api_client.get(url).get_json()
        assert set(data) == {"items", "total", "limit", "offset"}, url
        assert isinstance(data["items"], list), url
        assert isinstance(data["total"], int), url


def test_security_headers_present_on_api(api_client):
    resp = api_client.get("/api/devices")
    assert resp.headers.get("Content-Security-Policy")
    assert resp.headers.get("Cache-Control") == "no-store"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    # Пункт 4.3: Permissions-Policy запрещает всё, что дашборду не нужно.
    assert resp.headers.get("Permissions-Policy") == (
        "geolocation=(), camera=(), microphone=(), interest-cohort=()"
    )
    # HSTS по plaintext HTTP не отправляется.
    assert "Strict-Transport-Security" not in resp.headers


def test_hsts_sent_only_over_tls(api_client):
    resp = api_client.get("/api/devices", base_url="https://localhost")
    assert resp.headers.get("Strict-Transport-Security") == (
        "max-age=31536000; includeSubDomains"
    )

# --- Документация API (направление 5, п. 5.2) ------------------------------

def test_openapi_docs_not_exposed(anon_client):
    """Сервер — Flask, а не FastAPI: дефолтных /docs, /redoc и
    /openapi.json нет, схема API не публикуется (решение п. 5.2).
    Пути вне /api/* проходят мимо аутентификации и должны давать 404."""
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert anon_client.get(path).status_code == 404, path


def test_openapi_docs_not_exposed_without_auth(open_client):
    """То же при ``auth_required = false`` (старая модель): ни один
    режим не открывает схему API; /api/docs в этом режиме тоже 404."""
    for path in ("/docs", "/redoc", "/openapi.json", "/api/docs"):
        assert open_client.get(path).status_code == 404, path
