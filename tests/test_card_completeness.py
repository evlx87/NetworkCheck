#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты индикатора полноты карточки (план развития, п. 2.7).

Юнит-тесты модуля ``ncheck/completeness.py`` (без БД) и контракты API:
``completeness`` в списке/карточке устройств и отчёт «пробелы
обогащения» ``/api/enrichment-gaps``.
"""

import pytest

from ncheck import completeness


# --- Юнит: is_filled / device_completeness / network_gaps ---


@pytest.mark.parametrize("value,expected", [
    (None, False), ("", False), ("  ", False), ("[]", False),
    ("{}", False), ("null", False), ([], False), ({}, False),
    (False, False), (0, False),
    ("x", True), (" host ", True), ([1], True), ({1}, True),
    (True, True), (5, True), (0.5, True),
])
def test_is_filled(value, expected):
    assert completeness.is_filled(value) is expected


def test_field_specs_consistent():
    assert completeness.CARD_FIELD_COUNT == 12
    assert len(set(key for key, _, _ in completeness.CARD_FIELDS)) == 12
    for _key, _label, source in completeness.CARD_FIELDS:
        assert source in completeness.SOURCE_LABELS


def test_device_completeness_all_empty():
    comp = completeness.device_completeness({})
    assert comp["filled"] == 0
    assert comp["total"] == 12
    assert len(comp["missing"]) == 12
    assert len(comp["missing_labels"]) == 12
    assert not any(comp["fields"].values())


def test_device_completeness_partial():
    comp = completeness.device_completeness({
        "mac": "AA:BB:CC:DD:EE:FF",
        "ip": "192.168.1.1",
        "hostname": "host-1",
        "open_ports": [{"port": 80}],
    })
    assert comp["filled"] == 4
    assert set(comp["missing"]) == (
        set(completeness.FIELD_LABELS) - {"mac", "ip", "hostname", "open_ports"}
    )


def test_device_completeness_missing_labels():
    comp = completeness.device_completeness({"ip": "10.0.0.1"})
    # Пробелы идут в порядке CARD_FIELDS: первым — MAC-адрес.
    assert comp["missing_labels"][0] == completeness.FIELD_LABELS["mac"]
    assert "IP-адрес" not in comp["missing_labels"]


def _device(device_id, ip, filled_keys=()):
    values = {key: "x" for key in filled_keys}
    values["ip"] = ip
    return {
        "id": device_id,
        "ip": ip,
        "hostname": "x" if "hostname" in filled_keys else "",
        "friendly_name": "",
        "completeness": completeness.device_completeness(values),
    }


def test_network_gaps_empty():
    report = completeness.network_gaps([])
    assert report["devices_total"] == 0
    assert report["avg_filled"] == 0.0
    assert report["worst"] == []
    assert len(report["fields"]) == 12
    assert all(
        field["filled"] == 0 and field["pct"] == 0.0
        for field in report["fields"]
    )


def test_network_gaps_counts_and_avg():
    devices = [
        _device(1, "10.0.0.1", ("mac", "hostname")),
        _device(2, "10.0.0.2", ("mac", "os")),
    ]
    report = completeness.network_gaps(devices)
    assert report["devices_total"] == 2
    by_key = {field["key"]: field for field in report["fields"]}
    assert by_key["mac"]["filled"] == 2
    assert by_key["mac"]["pct"] == 100.0
    assert by_key["os"]["filled"] == 1
    assert by_key["os"]["pct"] == 50.0
    # Устройство 1: mac+ip+hostname = 3; устройство 2: mac+ip+os = 3.
    assert report["avg_filled"] == 3.0


def test_network_gaps_worst_sorted():
    devices = [
        _device(1, "10.0.0.9", ("mac", "hostname", "os", "model")),
        _device(2, "10.0.0.1"),
        _device(3, "10.0.0.2", ("mac",)),
    ]
    report = completeness.network_gaps(devices)
    worst = report["worst"]
    assert [item["id"] for item in worst] == [2, 3, 1]
    assert worst[0]["filled"] == 1
    filleds = [item["filled"] for item in worst]
    assert filleds == sorted(filleds)


def test_network_gaps_worst_limit():
    devices = [_device(index, f"10.0.{index}.1") for index in range(30)]
    report = completeness.network_gaps(devices, worst_limit=5)
    assert len(report["worst"]) == 5


def test_network_gaps_field_contract():
    report = completeness.network_gaps([_device(1, "10.0.0.1")])
    for field in report["fields"]:
        assert set(field) == {
            "key", "label", "source", "source_label",
            "filled", "total", "pct",
        }


# --- Контракты API (БД из фикстур conftest) ---


def _seed_device(conn, ip, mac=None, **fields):
    """Минимальное устройство в реестре для тестов."""
    uid = f"mac:{mac}" if mac else f"ip:{ip}"
    conn.execute(
        "INSERT INTO devices (uid, primary_mac, current_ip, hostname,"
        " friendly_name, manufacturer, device_type, model, os,"
        " first_seen, last_seen, status)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            uid, mac, ip,
            fields.get("hostname", ""), fields.get("friendly_name", ""),
            fields.get("manufacturer", ""), fields.get("device_type", ""),
            fields.get("model", ""), fields.get("os", ""),
            "2026-12-31T00:00:00+00:00", "2026-12-31T00:00:00+00:00",
            fields.get("status", "occupied"),
        ),
    )
    conn.commit()
    return conn.execute(
        "SELECT id FROM devices WHERE uid = ?", (uid,)
    ).fetchone()["id"]


def _connection(tmp_db_path):
    from ncheck.server import store
    return store.get_server_connection(tmp_db_path)


def test_device_detail_has_completeness(api_client, tmp_db_path, api_keys):
    conn = _connection(tmp_db_path)
    try:
        device_id = _seed_device(
            conn, "192.168.77.10", mac="DE:AD:BE:EF:00:01",
            hostname="test-host",
        )
    finally:
        conn.close()
    data = api_client.get(f"/api/devices/{device_id}").get_json()
    comp = data["completeness"]
    assert comp["total"] == 12
    # Заполнены mac, ip, hostname; ssh/cert/agent — нет.
    assert comp["filled"] >= 3
    assert comp["fields"]["mac"] is True
    assert comp["fields"]["hostname"] is True
    assert comp["fields"]["ssh_keys"] is False
    assert comp["fields"]["certificate"] is False
    assert comp["fields"]["agent_inventory"] is False


def test_devices_list_items_have_completeness(api_client, tmp_db_path,
                                              api_keys):
    conn = _connection(tmp_db_path)
    try:
        _seed_device(conn, "192.168.77.11", mac="DE:AD:BE:EF:00:02")
    finally:
        conn.close()
    data = api_client.get("/api/devices").get_json()
    assert data["total"] >= 1
    for item in data["items"]:
        assert "completeness" in item
        assert item["completeness"]["total"] == 12


def test_enrichment_gaps_contract(api_client, tmp_db_path, api_keys):
    conn = _connection(tmp_db_path)
    try:
        _seed_device(
            conn, "192.168.77.20", mac="DE:AD:BE:EF:00:10",
            hostname="gap-host",
        )
    finally:
        conn.close()
    data = api_client.get("/api/enrichment-gaps").get_json()
    assert set(data) == {"devices_total", "fields", "avg_filled", "worst"}
    assert data["devices_total"] >= 1
    assert len(data["fields"]) == 12
    for field in data["fields"]:
        assert field["total"] == data["devices_total"]
        assert 0.0 <= field["pct"] <= 100.0
    mac_field = next(f for f in data["fields"] if f["key"] == "mac")
    assert mac_field["filled"] >= 1
    filleds = [item["filled"] for item in data["worst"]]
    assert filleds == sorted(filleds)


def test_enrichment_gaps_status_filter(api_client, tmp_db_path, api_keys):
    conn = _connection(tmp_db_path)
    try:
        _seed_device(
            conn, "192.168.77.30", mac="DE:AD:BE:EF:00:20",
            status="occupied",
        )
        _seed_device(
            conn, "192.168.77.31", mac="DE:AD:BE:EF:00:21",
            status="offline",
        )
    finally:
        conn.close()
    data = api_client.get("/api/enrichment-gaps?status=offline").get_json()
    assert data["devices_total"] >= 1
    # Вworst только offline-устройство: occupied-фильтр исключает.
    assert all(
        item["ip"] != "192.168.77.30" for item in data["worst"]
    )
    assert any(item["ip"] == "192.168.77.31" for item in data["worst"])


def test_agent_inventory_counts_as_filled(api_client, tmp_db_path,
                                          api_keys):
    conn = _connection(tmp_db_path)
    try:
        device_id = _seed_device(
            conn, "192.168.77.40", mac="DE:AD:BE:EF:00:30",
        )
        conn.execute(
            "INSERT INTO agents (agent_id, token_hash, hostname, device_id,"
            " created_at, latest_inventory_json)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            ("agt_test40", "hash40", "agent-host", device_id,
             "2026-12-31T00:00:00+00:00", '{"listening_ports": []}'),
        )
        other_id = _seed_device(
            conn, "192.168.77.41", mac="DE:AD:BE:EF:00:31",
        )
        conn.execute(
            "INSERT INTO agents (agent_id, token_hash, hostname, device_id,"
            " created_at, latest_inventory_json)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            ("agt_test41", "hash41", "empty-agent", other_id,
             "2026-12-31T00:00:00+00:00", "{}"),
        )
        conn.commit()
    finally:
        conn.close()
    filled = api_client.get(f"/api/devices/{device_id}").get_json()
    empty = api_client.get(f"/api/devices/{other_id}").get_json()
    assert filled["completeness"]["fields"]["agent_inventory"] is True
    assert empty["completeness"]["fields"]["agent_inventory"] is False
