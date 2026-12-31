#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ступень 1 развития дашборда: открытые порты в базе, API и дашборде.

Покрывает: миграцию v5 (таблица device_ports), флаг ports_scanned в
снимке сканера, сохранение портов без затирания фоновым сканом, фильтры
has_ports/port (store и /api/devices), карточку устройства (порты +
история по сканам), сравнение сканов (порты), выгрузку активов
(колонка «Открытые порты»), CLI (serve/scheduler --enable-ports и
server.auto_scan_ports) и настройку из переменной окружения.
"""

from ipaddress import IPv6Network

import pytest

from ncheck import db, settings
from ncheck import scanner as scanner_mod
from ncheck.server import cli, store

PREFIX_V6 = IPv6Network("2001:db8:99::/64")
TS = "2026-01-01T00:00:00"
TS2 = "2026-01-02T00:00:00"


def _device(ip, ports, mac_suffix, status="occupied"):
    """Устройство снимка: минимум полей для upsert_device и отчётов."""
    return {
        "ip": ip,
        "macs": [f"aa:bb:cc:dd:ee:{mac_suffix:02d}"],
        "hostname": f"host-{ip.rsplit('.', 1)[-1]}",
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "open_ports": [{"port": p, "service": ""} for p in ports],
        "banners": {},
        "snmp": {},
        "smb": None,
        "conflict": False,
        "status": status,
        "online": status != "offline",
        "passive_only": False,
        "last_seen": TS,
    }


def _snapshot(devices, ports_scanned=True, ts=TS):
    return {
        "timestamp": ts,
        "subnet": "10.0.0.0/24",
        "devices": devices,
        "online_count": sum(1 for d in devices if d["status"] != "offline"),
        "offline_count": 0,
        "passive_count": 0,
        "total_hosts": 254,
        "ports_scanned": ports_scanned,
    }


# ---------- Схема: миграция v5 и таблица device_ports ----------
def test_fresh_db_has_device_ports_table(tmp_path):
    path = str(tmp_path / "ncheck.db")
    applied = db.init_db(path)
    assert applied == list(range(1, db.SCHEMA_VERSION + 1))
    assert db.SCHEMA_VERSION == 10
    conn = db.get_connection(path)
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
            " AND name='device_ports'").fetchone()
        assert row is not None
    finally:
        conn.close()


# ---------- Сохранение снимка: ports_scanned ----------
def test_save_snapshot_without_ports_keeps_known(tmp_path):
    path = str(tmp_path / "ncheck.db")
    db.save_snapshot_to_db(
        _snapshot([_device("10.0.0.1", [80], 1)], ports_scanned=True), path)
    # Фоновый скан без портов: тот же хост с пустым open_ports —
    # данные device_ports не затираются.
    db.save_snapshot_to_db(
        _snapshot([_device("10.0.0.1", [], 1)], ports_scanned=False, ts=TS2),
        path)
    conn = db.get_connection(path)
    try:
        items, _total = store.query_devices(conn)
        assert items[0]["open_ports"] == [{"port": 80, "service": ""}]
    finally:
        conn.close()


# ---------- Сканер: флаг ports_scanned в снимке ----------
def test_snapshot_ports_scanned_flag_ipv6(monkeypatch):
    monkeypatch.setattr(scanner_mod, "ndp_passive_discovery",
                        lambda prefix, interface=None, timeout=15: {})
    snap, _online = scanner_mod.build_snapshot(
        str(PREFIX_V6), {}, passive_timeout=0, enable_ports=False)
    assert snap["ports_scanned"] is False
    monkeypatch.setattr(scanner_mod, "HAS_NMAP", True)
    snap, _online = scanner_mod.build_snapshot(
        str(PREFIX_V6), {}, passive_timeout=0, enable_ports=True)
    assert snap["ports_scanned"] is True


# ---------- Настройки: server.auto_scan_ports ----------
def test_auto_scan_ports_default_and_env(monkeypatch):
    assert settings.DEFAULT_CONFIG["server"]["auto_scan_ports"] is False
    monkeypatch.setenv("NCHECK_SERVER_AUTO_SCAN_PORTS", "true")
    settings.reset_settings()
    try:
        assert settings.get("server.auto_scan_ports") is True
    finally:
        monkeypatch.delenv("NCHECK_SERVER_AUTO_SCAN_PORTS", raising=False)
        settings.reset_settings()
    assert settings.get("server.auto_scan_ports") is False


# ---------- store: разбор портов и номера портов ----------
def test_parse_open_ports_variants():
    assert store._parse_open_ports(None) == []
    assert store._parse_open_ports("") == []
    assert store._parse_open_ports("битый json") == []
    assert store._parse_open_ports('{"port": 80}') == []
    assert store._parse_open_ports('[{"port": 80}]') == [{"port": 80}]


def test_port_numbers_variants():
    dev = {"open_ports": [{"port": 80}, {"port": "443"}, {"port": "abc"},
                          {"service": "http"}, "мусор", None]}
    assert store._port_numbers(dev) == {80, 443}
    assert store._port_numbers({}) == set()


# ---------- store: query_devices — поля и фильтры ----------
def test_query_devices_ports_and_filters(tmp_path):
    path = str(tmp_path / "ncheck.db")
    db.save_snapshot_to_db(_snapshot([
        _device("10.0.0.1", [80], 1),
        _device("10.0.0.2", [], 2),
    ]), path)
    conn = db.get_connection(path)
    try:
        items, total = store.query_devices(conn)
        assert total == 2
        by_ip = {item["ip"]: item for item in items}
        assert by_ip["10.0.0.1"]["ports_count"] == 1
        assert by_ip["10.0.0.2"]["open_ports"] == []

        items, total = store.query_devices(conn, has_ports=True)
        assert total == 1
        assert items[0]["ip"] == "10.0.0.1"

        items, total = store.query_devices(conn, port=80)
        assert total == 1
        assert items[0]["ip"] == "10.0.0.1"

        for bad in ("abc", 0, -1, 70000):
            with pytest.raises(ValueError):
                store.query_devices(conn, port=bad)
    finally:
        conn.close()


# ---------- store: карточка устройства — порты и история ----------
def test_device_detail_ports_and_history(tmp_path):
    path = str(tmp_path / "ncheck.db")
    # Серверная схема (event_states и др.) — её создаёт init_server_db;
    # device_detail запрашивает события устройства.
    store.init_server_db(path)
    db.save_snapshot_to_db(_snapshot([_device("10.0.0.1", [80], 1)]), path)
    db.save_snapshot_to_db(
        _snapshot([_device("10.0.0.1", [80, 443], 1)], ts=TS2), path)
    conn = db.get_connection(path)
    try:
        device_id = conn.execute(
            "SELECT id FROM devices WHERE current_ip = '10.0.0.1'"
        ).fetchone()["id"]
        data = store.device_detail(conn, device_id)
        assert data["device"]["open_ports"] == [
            {"port": 80, "service": ""}, {"port": 443, "service": ""}]
        # История: последний скан первый; у каждого — его порты.
        assert data["history"][0]["ports"] == [
            {"port": 80, "service": ""}, {"port": 443, "service": ""}]
        assert data["history"][1]["ports"] == [{"port": 80, "service": ""}]
    finally:
        conn.close()


# ---------- store: сравнение сканов — порты ----------
def test_compare_scans_ports_change(tmp_path):
    path = str(tmp_path / "ncheck.db")
    db.save_snapshot_to_db(_snapshot([_device("10.0.0.1", [80], 1)]), path)
    db.save_snapshot_to_db(
        _snapshot([_device("10.0.0.1", [80, 443], 1)], ts=TS2), path)
    conn = db.get_connection(path)
    try:
        result = store.compare_scans(conn, 1, 2)
        assert result["changed"][0]["changes"] == [
            {"field": "ports", "from": [80], "to": [80, 443]}]
    finally:
        conn.close()


# ---------- API: /api/devices — поля и фильтры ----------
def test_api_devices_ports_fields(api_client, tmp_db_path):
    db.save_snapshot_to_db(_snapshot([
        _device("10.0.0.1", [80, 443], 1),
        _device("10.0.0.2", [], 2),
    ]), tmp_db_path)
    data = api_client.get("/api/devices").get_json()
    by_ip = {item["ip"]: item for item in data["items"]}
    assert by_ip["10.0.0.1"]["open_ports"] == [
        {"port": 80, "service": ""}, {"port": 443, "service": ""}]
    assert by_ip["10.0.0.1"]["ports_count"] == 2
    assert by_ip["10.0.0.2"]["ports_count"] == 0


def test_api_devices_has_ports_filter(api_client, tmp_db_path):
    db.save_snapshot_to_db(_snapshot([
        _device("10.0.0.1", [80], 1),
        _device("10.0.0.2", [], 2),
    ]), tmp_db_path)
    data = api_client.get("/api/devices?has_ports=1").get_json()
    assert data["total"] == 1
    assert data["items"][0]["ip"] == "10.0.0.1"
    # has_ports=0 — фильтр не применяется (показаны все устройства).
    data = api_client.get("/api/devices?has_ports=0").get_json()
    assert data["total"] == 2


def test_api_devices_port_filter(api_client, tmp_db_path):
    db.save_snapshot_to_db(_snapshot([
        _device("10.0.0.1", [80, 443], 1),
        _device("10.0.0.2", [443], 2),
    ]), tmp_db_path)
    data = api_client.get("/api/devices?port=80").get_json()
    assert [item["ip"] for item in data["items"]] == ["10.0.0.1"]
    data = api_client.get("/api/devices?port=443").get_json()
    assert data["total"] == 2
    assert api_client.get("/api/devices?port=abc").status_code == 400
    assert api_client.get("/api/devices?port=0").status_code == 400
    assert api_client.get("/api/devices?port=70000").status_code == 400


# ---------- API: выгрузка активов — колонка портов ----------
def test_api_export_devices_ports_column(api_client, tmp_db_path):
    db.save_snapshot_to_db(_snapshot([
        _device("10.0.0.1", [8080, 443], 1),
        _device("10.0.0.2", [], 2),
    ]), tmp_db_path)
    text = api_client.get("/api/export/devices?format=csv").get_data(
        as_text=True)
    assert "Открытые порты" in text
    assert "8080, 443" in text
    # Фильтры выгрузки совпадают с /api/devices.
    text = api_client.get(
        "/api/export/devices?format=csv&has_ports=1&port=8080"
    ).get_data(as_text=True)
    assert "10.0.0.1" in text
    assert "10.0.0.2" not in text


# ---------- CLI: enable_ports в serve/scheduler ----------
def _patch_cli_settings(monkeypatch, tmp_path, **extra):
    """Подменяет settings.get CLI: БД во временном файле, остальное — дефолты."""
    db_path = str(tmp_path / "cli.db")
    overrides = {
        "storage.database": db_path,
        "server.host": "127.0.0.1",
        "server.port": 8020,
        "server.agent_stale_after_seconds": 300,
        "server.auto_scan": False,
        "server.auto_scan_ports": False,
        "server.scan_interval_seconds": 3600,
        "server.report_history_limit": 50,
        "scan.enrich_mode": "fast",
        "scan.passive_timeout": 0,
        "scan.ports": "1-1024",
        "scan.nmap_args": "-T4",
    }
    overrides.update(extra)
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)
    return db_path


def test_scheduler_enable_ports_flag(monkeypatch, tmp_path):
    db_path = _patch_cli_settings(monkeypatch, tmp_path)
    seen = []
    monkeypatch.setattr(cli, "run_network_scans",
                        lambda **kwargs: seen.append(kwargs))
    assert cli.main(["scheduler", "--once", "--enable-ports"]) == 0
    assert seen == [{"db_path": db_path, "enable_ports": True}]


def test_scheduler_auto_scan_ports_config(monkeypatch, tmp_path):
    db_path = _patch_cli_settings(monkeypatch, tmp_path,
                                  **{"server.auto_scan_ports": True})
    seen = []
    monkeypatch.setattr(cli, "run_network_scans",
                        lambda **kwargs: seen.append(kwargs))
    assert cli.main(["scheduler", "--once"]) == 0
    assert seen == [{"db_path": db_path, "enable_ports": True}]


def test_serve_scan_func_uses_auto_scan_ports(monkeypatch, tmp_path):
    db_path = _patch_cli_settings(monkeypatch, tmp_path,
                                  **{"server.auto_scan": True,
                                     "server.auto_scan_ports": True})
    seen = []
    monkeypatch.setattr(cli, "run_network_scans",
                        lambda **kwargs: seen.append(kwargs))
    captured = {}

    class _Sched:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def start(self):
            pass

        def stop(self):
            pass

    class _FakeApp:
        def run(self, **kwargs):
            raise KeyboardInterrupt()

    monkeypatch.setattr(cli, "NetworkScanScheduler", _Sched)
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: _FakeApp())
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9007"]) == 0
    captured["scan_func"]()
    assert seen == [{"db_path": db_path, "enable_ports": True}]
