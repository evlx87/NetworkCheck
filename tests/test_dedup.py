#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты предложений дедупликации (план развития, п. 2.8).

Юнит-тесты ``ncheck/dedup.py``: пересечение портов, общий hostname,
совпадение SSH host key/MAC, транзитивные группы, ложные срабатывания
(один общий порт, совпадение IP, пустые hostname) и мусор в полях.
Интеграционный тест ``GET /api/dedup-suggestions``: контракт
``{items,total,limit,offset}``, роль viewer+, пагинация и валидация —
как в ``tests/test_api.py`` (фикстуры ``tmp_db_path``/``api_client``).
"""

import json

from ncheck import db, dedup
from ncheck.server import store

FP_A = "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
FP_B = "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
MAC_A = "AA:BB:CC:DD:EE:01"
MAC_B = "AA:BB:CC:DD:EE:02"
MAC_C = "AA:BB:CC:DD:EE:03"
MAC_D = "AA:BB:CC:DD:EE:04"


def _rec(id, hostname="", macs=(), ip="", ports=(), ssh_keys=()):
    """Запись реестра в минимальном виде для юнит-тестов."""
    return {
        "id": id,
        "hostname": hostname,
        "macs": list(macs),
        "ip": ip,
        "ports": list(ports),
        "ssh_keys": list(ssh_keys),
    }


# --- Юнит-тесты модуля -------------------------------------------------------

def test_no_devices_returns_empty():
    assert dedup.find_dedup_suggestions([]) == []
    assert dedup.find_dedup_suggestions(None) == []


def test_single_device_returns_empty():
    devices = [_rec(1, "host-a", [MAC_A], "10.0.0.5", [22, 80], [FP_A])]
    assert dedup.find_dedup_suggestions(devices) == []


def test_distinct_devices_no_suggestions():
    devices = [
        _rec(1, "host-a", [MAC_A], "10.0.0.5", [22, 80], [FP_A]),
        _rec(2, "host-b", [MAC_B], "10.0.0.6", [443, 3306], [FP_B]),
    ]
    assert dedup.find_dedup_suggestions(devices) == []


def test_ssh_key_match_is_high_confidence():
    # DHCP: один и тот же хост получил разные IP — предложение есть,
    # отпечаток SSH host key совпал.
    devices = [
        _rec(1, "srv-1", [MAC_A], "10.0.0.5", [22], [FP_A]),
        _rec(2, "srv-1-dhcp", [MAC_B], "10.0.0.99", [22], [FP_A]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    suggestion = suggestions[0]
    assert suggestion["device_ids"] == [1, 2]
    assert suggestion["confidence"] == "high"
    assert suggestion["signals"] == ["ssh_key_match"]
    assert any("SSH host key" in reason
               for reason in suggestion["reasons"])


def test_shared_ip_alone_is_not_a_signal():
    # Один IP может соответствовать разным записям: совпадение IP само
    # по себе предложения не создаёт.
    devices = [
        _rec(1, "host-a", [MAC_A], "10.0.0.5", [22], [FP_A]),
        _rec(2, "host-b", [MAC_B], "10.0.0.5", [443], [FP_B]),
    ]
    assert dedup.find_dedup_suggestions(devices) == []


def test_common_hostname_is_medium_confidence():
    devices = [
        _rec(1, "web-server", [MAC_A], "10.0.0.5", [80], [FP_A]),
        _rec(2, "web-server", [MAC_B], "10.0.0.6", [443], [FP_B]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    assert suggestions[0]["confidence"] == "medium"
    assert suggestions[0]["signals"] == ["hostname_match"]
    assert any("hostname" in reason for reason in suggestions[0]["reasons"])


def test_hostname_normalization_case_and_trailing_dot():
    devices = [
        _rec(1, "Web-Server.", [MAC_A], "10.0.0.5"),
        _rec(2, "web-server", [MAC_B], "10.0.0.6"),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    assert suggestions[0]["signals"] == ["hostname_match"]


def test_hostname_and_ports_overlap_is_high_confidence():
    devices = [
        _rec(1, "node-1", [MAC_A], "10.0.0.5", [22, 80, 443]),
        _rec(2, "node-1", [MAC_B], "10.0.0.7", [80, 443, 8080]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    suggestion = suggestions[0]
    assert suggestion["confidence"] == "high"
    assert set(suggestion["signals"]) == {"hostname_match", "port_overlap"}


def test_port_overlap_only_is_medium_confidence():
    devices = [
        _rec(1, "host-a", [MAC_A], "10.0.0.5", [22, 80, 443]),
        _rec(2, "host-b", [MAC_B], "10.0.0.6", [22, 443, 9090]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    suggestion = suggestions[0]
    assert suggestion["confidence"] == "medium"
    assert suggestion["signals"] == ["port_overlap"]
    assert any("порты" in reason for reason in suggestion["reasons"])


def test_single_common_port_is_not_a_suggestion():
    # Ложное срабатывание не даём: два разных веб-сервера с единственным
    # общим портом 80 — не предложение дедупликации.
    devices = [
        _rec(1, "www-1", [MAC_A], "10.0.0.5", [80, 443], [FP_A]),
        _rec(2, "www-2", [MAC_B], "10.0.0.6", [80, 8080], [FP_B]),
    ]
    assert dedup.find_dedup_suggestions(devices) == []


def test_mac_match_is_high_confidence():
    # Общий не-primary MAC (второй сетевой интерфейс) — high.
    devices = [
        _rec(1, "host-a", [MAC_A, MAC_B], "10.0.0.5"),
        _rec(2, "host-b", [MAC_B], "10.0.0.6"),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    assert suggestions[0]["confidence"] == "high"
    assert suggestions[0]["signals"] == ["mac_match"]


def test_mac_match_ignores_separator_and_case():
    devices = [
        _rec(1, "host-a", ["aa:bb:cc:dd:ee:01"]),
        _rec(2, "host-b", ["AA-BB-CC-DD-EE-01"]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    assert suggestions[0]["signals"] == ["mac_match"]


def test_transitive_grouping_single_suggestion():
    # A–B по ssh-key, A–C по hostname: одна группа {A,B,C},
    # уверенность — максимальная из пар (high).
    devices = [
        _rec(1, "node-x", [MAC_A], "10.0.0.5", [22], [FP_A]),
        _rec(2, "node-y", [MAC_B], "10.0.0.6", [22], [FP_A]),
        _rec(3, "node-x", [MAC_C], "10.0.0.7", [80]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    suggestion = suggestions[0]
    assert suggestion["device_ids"] == [1, 2, 3]
    assert suggestion["confidence"] == "high"
    assert set(suggestion["signals"]) == {"ssh_key_match", "hostname_match"}


def test_groups_sorted_high_before_medium():
    devices = [
        _rec(1, "medium-a", [MAC_A], "10.0.0.1"),
        _rec(2, "medium-a", [MAC_B], "10.0.0.2"),
        _rec(3, "high-a", [MAC_C], "10.0.0.3", [22], [FP_A]),
        _rec(4, "high-b", [MAC_D], "10.0.0.4", [22], [FP_A]),
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 2
    assert suggestions[0]["confidence"] == "high"
    assert suggestions[0]["device_ids"] == [3, 4]
    assert suggestions[1]["confidence"] == "medium"
    assert suggestions[1]["device_ids"] == [1, 2]


def test_empty_hostnames_are_not_a_signal():
    devices = [
        _rec(1, "", [MAC_A], "10.0.0.5"),
        _rec(2, "", [MAC_B], "10.0.0.6"),
    ]
    assert dedup.find_dedup_suggestions(devices) == []


def test_broken_fields_are_ignored():
    # Мусор в полях не должен ронять модуль и создавать предложения.
    devices = [
        {"id": 1, "hostname": None, "macs": "мусор", "ip": None,
         "ports": ["abc", None, {"port": 80}, 99999, -1],
         "ssh_keys": ["", None, {"fingerprint": ""}]},
        {"id": 2, "hostname": "  ", "macs": [], "ip": "",
         "ports": [], "ssh_keys": []},
        None,
        {"hostname": "без id"},
    ]
    assert dedup.find_dedup_suggestions(devices) == []


def test_ports_accept_open_ports_key_and_dict_items():
    devices = [
        {"id": 1, "open_ports": [{"port": 22}, {"port": "80"}]},
        {"id": 2, "open_ports": [{"port": "22"}, {"port": 80}]},
    ]
    suggestions = dedup.find_dedup_suggestions(devices)
    assert len(suggestions) == 1
    assert suggestions[0]["signals"] == ["port_overlap"]


def test_devices_brief_contains_identity_fields():
    devices = [
        _rec(1, "Host-A", [MAC_A], "10.0.0.5", [22], [FP_A]),
        _rec(2, "Host-A", [MAC_B], "10.0.0.6", [22], [FP_A]),
    ]
    suggestion = dedup.find_dedup_suggestions(devices)[0]
    briefs = {item["id"]: item for item in suggestion["devices"]}
    assert briefs[1]["hostname"] == "Host-A"
    assert briefs[1]["ip"] == "10.0.0.5"
    assert briefs[1]["mac"] == MAC_A


# --- Хранилище: записи реестра и пагинация -----------------------------------

def _seed_device(conn, ip, *, hostname="", mac=None, ports=(), ssh=None,
                 ts="2026-12-20T09:00:00+00:00"):
    """Устройство реестра: upsert_device + порты + ssh host keys."""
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
        conn, ip=ip, macs=macs, profile=profile, status="occupied",
        timestamp=ts,
    )
    if ports:
        conn.execute(
            "INSERT INTO device_ports (device_id, open_ports) VALUES (?, ?)"
            " ON CONFLICT(device_id) DO UPDATE SET"
            " open_ports = excluded.open_ports",
            (device_id,
             json.dumps([{"port": p, "service": ""} for p in ports])),
        )
    for port, fingerprint in (ssh or {}).items():
        db.upsert_device_ssh_key(
            conn, device_id, ip, port,
            {"fingerprint": fingerprint, "key_type": "ssh-ed25519"},
            timestamp=ts,
        )
    conn.commit()
    return device_id


def test_registry_records_collect_ports_and_ssh_keys(tmp_db_path):
    db.init_db(tmp_db_path)
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "10.0.0.5", hostname="srv-1", mac=MAC_A,
                     ports=[22, 80], ssh={22: FP_A})
        registry = store.dedup_registry_records(conn)
        assert len(registry) == 1
        record = registry[0]
        assert record["hostname"] == "srv-1"
        assert record["macs"] == [MAC_A]
        assert record["ports"] == [22, 80]
        assert record["ssh_keys"] == [FP_A]
    finally:
        conn.close()


def test_query_dedup_suggestions_pagination(tmp_db_path):
    db.init_db(tmp_db_path)
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "10.0.0.5", hostname="srv-1", mac=MAC_A,
                     ssh={22: FP_A})
        _seed_device(conn, "10.0.0.6", hostname="srv-1", mac=MAC_B,
                     ssh={22: FP_A})
        _seed_device(conn, "10.0.0.7", hostname="db-1", mac=MAC_C,
                     ports=[443, 8080, 8443])
        _seed_device(conn, "10.0.0.8", hostname="db-2", mac=MAC_D,
                     ports=[8080, 8443, 9090])
        items, total = store.query_dedup_suggestions(conn)
        assert total == 2
        assert [item["confidence"] for item in items] == ["high", "medium"]
        page, total2 = store.query_dedup_suggestions(conn, limit=1, offset=1)
        assert total2 == 2
        assert len(page) == 1
        assert page[0]["confidence"] == "medium"
        # limit=None — все предложения без пагинации.
        page, total3 = store.query_dedup_suggestions(conn, limit=None,
                                                     offset=1)
        assert total3 == 2
        assert len(page) == 1
    finally:
        conn.close()


# --- Интеграционный тест эндпоинта --------------------------------------------

def test_dedup_endpoint_empty_db_contract(api_client):
    resp = api_client.get("/api/dedup-suggestions")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body == {"items": [], "total": 0,
                    "limit": 100, "offset": 0}


def test_dedup_endpoint_requires_auth(anon_client):
    resp = anon_client.get("/api/dedup-suggestions")
    assert resp.status_code == 401


def test_dedup_endpoint_viewer_role_allowed(viewer_client):
    resp = viewer_client.get("/api/dedup-suggestions")
    assert resp.status_code == 200
    body = resp.get_json()
    assert set(body) == {"items", "total", "limit", "offset"}


def test_dedup_endpoint_returns_suggestions(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "10.0.0.5", hostname="srv-1", mac=MAC_A,
                     ports=[22, 80], ssh={22: FP_A})
        _seed_device(conn, "10.0.0.99", hostname="srv-1-dhcp", mac=MAC_B,
                     ports=[22, 80], ssh={22: FP_A})
        _seed_device(conn, "10.0.0.6", hostname="other", mac=MAC_C,
                     ports=[443], ssh={22: FP_B})
    finally:
        conn.close()

    resp = api_client.get("/api/dedup-suggestions")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["total"] == 1
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["confidence"] == "high"
    assert "ssh_key_match" in item["signals"]
    assert len(item["device_ids"]) == 2
    ips = {device["ip"] for device in item["devices"]}
    assert ips == {"10.0.0.5", "10.0.0.99"}  # DHCP: разные IP


def test_dedup_endpoint_pagination_and_validation(api_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _seed_device(conn, "10.0.0.5", hostname="a-1", mac=MAC_A,
                     ports=[22, 80], ssh={22: FP_A})
        _seed_device(conn, "10.0.0.6", hostname="a-1", mac=MAC_B,
                     ports=[22, 80], ssh={22: FP_A})
        _seed_device(conn, "10.0.0.7", hostname="b-1", mac=MAC_C,
                     ports=[443, 8080, 8443])
        _seed_device(conn, "10.0.0.8", hostname="b-2", mac=MAC_D,
                     ports=[8080, 8443, 9090])
    finally:
        conn.close()

    resp = api_client.get("/api/dedup-suggestions?limit=1&offset=0")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["total"] == 2
    assert body["limit"] == 1
    assert body["offset"] == 0
    assert len(body["items"]) == 1
    assert body["items"][0]["confidence"] == "high"

    resp = api_client.get("/api/dedup-suggestions?limit=1&offset=1")
    body = resp.get_json()
    assert body["items"][0]["confidence"] == "medium"

    resp = api_client.get("/api/dedup-suggestions?limit=0")
    assert resp.status_code == 400
    resp = api_client.get("/api/dedup-suggestions?offset=-1")
    assert resp.status_code == 400
