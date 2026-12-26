#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 3.5: мультиподсети.

Приёмка: «скан двух подсетей из одного конфига; данные не смешиваются;
тесты на моках». build_snapshot подменяется моком — реальная сеть не нужна.
"""


import pytest

from ncheck import db, settings
from ncheck.server import scan_service, store


TIMESTAMP = "2026-12-26T12:00:00+00:00"


@pytest.fixture(autouse=True)
def _settings_reset():
    settings.reset_settings()
    yield
    settings.reset_settings()


@pytest.fixture
def cfg_file(tmp_path, monkeypatch):
    """Пишет config.toml во временный каталог и подключает его."""
    def _write(text):
        path = tmp_path / "config.toml"
        path.write_text(text, encoding="utf-8")
        monkeypatch.setenv("NCHECK_CONFIG", str(path))
        settings.reset_settings()
        return path
    return _write


def fake_device(ip, mac, status="occupied"):
    return {
        "ip": ip,
        "macs": [mac],
        "hostname": "host-" + ip.rsplit(".", 1)[-1],
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "open_ports": [],
        "banners": {},
        "snmp": {},
        "smb": None,
        "conflict": False,
        "online": status != "offline",
        "passive_only": False,
        "last_seen": TIMESTAMP,
        "status": status,
    }


def fake_snapshot(subnet, devices):
    online = [d for d in devices if d["status"] in ("occupied", "conflict")]
    offline = [d for d in devices if d["status"] == "offline"]
    return {
        "timestamp": TIMESTAMP,
        "subnet": subnet,
        "devices": devices,
        "online_count": len(online),
        "offline_count": len(offline),
        "passive_count": 0,
        "total_hosts": 254,
    }


# --- settings.get_scan_subnets ------------------------------------------------

def test_scan_subnets_single_from_subnet(cfg_file):
    cfg_file('[scan]\nsubnet = "10.1.0.0/24"\n')
    assert settings.get_scan_subnets() == ["10.1.0.0/24"]


def test_scan_subnets_list_dedup_and_normalize(cfg_file):
    cfg_file(
        '[scan]\nsubnet = "10.1.0.0/24"\n'
        'subnets = ["10.2.0.5/24", "10.2.0.0/24", "10.3.0.0/16"]\n'
    )
    # 10.2.0.5/24 нормализуется к 10.2.0.0/24 и сливается с дублем.
    assert settings.get_scan_subnets() == ["10.2.0.0/24", "10.3.0.0/16"]


def test_scan_subnets_env_csv(monkeypatch, cfg_file):
    cfg_file('[scan]\nsubnet = "10.1.0.0/24"\n')
    monkeypatch.setenv("NCHECK_SUBNETS", "10.9.0.0/24, 10.8.0.0/16")
    settings.reset_settings()
    assert settings.get_scan_subnets() == ["10.9.0.0/24", "10.8.0.0/16"]


def test_scan_subnets_invalid_cidr_raises(cfg_file):
    cfg_file('[scan]\nsubnet = "not-a-subnet"\n')
    with pytest.raises(ValueError):
        settings.get_scan_subnets()


# --- run_network_scans: данные не смешиваются --------------------------------

def test_run_network_scans_two_subnets_data_not_mixed(tmp_path, monkeypatch):
    path = str(tmp_path / "n.db")
    store.init_server_db(path)
    calls = []

    def fake_build_snapshot(subnet, known_devices, **kwargs):
        calls.append(subnet)
        second_octet = subnet.split(".")[1]
        devices = [fake_device(f"10.{second_octet}.0.10",
                               f"AA:BB:CC:00:{int(second_octet):02X}:01")]
        return fake_snapshot(subnet, devices), devices

    monkeypatch.setattr(scan_service, "build_snapshot", fake_build_snapshot)
    snapshots = scan_service.run_network_scans(
        subnets=["10.2.0.0/24", "10.3.0.0/24"], db_path=path
    )

    assert calls == ["10.2.0.0/24", "10.3.0.0/24"]
    assert [snap["subnet"] for snap in snapshots] == [
        "10.2.0.0/24", "10.3.0.0/24"
    ]

    conn = db.get_connection(path)
    try:
        runs = {
            row["subnet"]: row["id"]
            for row in conn.execute("SELECT id, subnet FROM scan_runs")
        }
        assert set(runs) == {"10.2.0.0/24", "10.3.0.0/24"}
        # scan_devices каждого запуска — только адреса его подсети:
        # данные подсетей не смешиваются.
        for subnet, run_id in runs.items():
            prefix = ".".join(subnet.split(".")[:2]) + "."
            ips = [
                row["ip"] for row in conn.execute(
                    "SELECT ip FROM scan_devices WHERE run_id = ?", (run_id,)
                )
            ]
            assert ips, f"в запуске {subnet} нет устройств"
            assert all(ip.startswith(prefix) for ip in ips), (subnet, ips)
    finally:
        conn.close()


def test_run_network_scans_default_from_config(tmp_path, monkeypatch, cfg_file):
    path = str(tmp_path / "n.db")
    store.init_server_db(path)
    cfg_file(
        '[scan]\nsubnet = "10.1.0.0/24"\n'
        'subnets = ["10.4.0.0/24", "10.5.0.0/24"]\n'
    )
    calls = []

    def fake_build_snapshot(subnet, known_devices, **kwargs):
        calls.append(subnet)
        devices = [fake_device("10.9.9.9", "AA:BB:CC:00:00:99")]
        return fake_snapshot(subnet, devices), devices

    monkeypatch.setattr(scan_service, "build_snapshot", fake_build_snapshot)
    scan_service.run_network_scans(db_path=path)
    assert calls == ["10.4.0.0/24", "10.5.0.0/24"]


# --- Идентификация устройств при пересечении подсетей ------------------------

def test_overlapping_subnets_same_mac_single_device(tmp_path, monkeypatch):
    path = str(tmp_path / "n.db")
    store.init_server_db(path)

    def fake_same_mac(subnet, known_devices, **kwargs):
        # Один и тот же MAC в двух пересекающихся подсетях — это одно
        # устройство (идентификация по MAC важнее IP).
        ip = "10.0.0.5" if subnet == "10.0.0.0/24" else "10.0.1.5"
        devices = [fake_device(ip, "AA:BB:CC:DD:EE:FF")]
        return fake_snapshot(subnet, devices), devices

    monkeypatch.setattr(scan_service, "build_snapshot", fake_same_mac)
    scan_service.run_network_scans(
        subnets=["10.0.0.0/24", "10.0.1.0/24"], db_path=path
    )

    conn = db.get_connection(path)
    try:
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM devices").fetchone()["n"] == 1
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM scan_runs").fetchone()["n"] == 2
    finally:
        conn.close()


# --- Имена отчётов и CLI ------------------------------------------------------

def test_report_path_for_subnet(tmp_path):
    base = str(tmp_path / "report.xlsx")
    assert scan_service.report_path_for_subnet(None, "10.0.0.0/24") is None
    out = scan_service.report_path_for_subnet(base, "10.0.0.0/24")
    assert out == str(tmp_path / "report_10-0-0-0_24.xlsx")


def test_scan_once_cli_loops_all_subnets(tmp_path, monkeypatch, cfg_file):
    from ncheck.server import cli as server_cli

    cfg_file(
        '[scan]\nsubnet = "10.1.0.0/24"\n'
        'subnets = ["10.6.0.0/24", "10.7.0.0/24"]\n'
        f'[storage]\ndatabase = "{(tmp_path / "cli.db").as_posix()}"\n'
    )
    calls = []

    def fake_run_network_scan(subnet=None, db_path=None, **kwargs):
        calls.append(subnet)
        return {
            "subnet": subnet, "online_count": 1, "offline_count": 0,
            "total_hosts": 254,
        }

    monkeypatch.setattr(server_cli, "run_network_scan", fake_run_network_scan)
    assert server_cli.main(["scan-once"]) == 0
    assert calls == ["10.6.0.0/24", "10.7.0.0/24"]


def test_scan_once_cli_explicit_subnet_wins(tmp_path, monkeypatch, cfg_file):
    from ncheck.server import cli as server_cli

    cfg_file(
        '[scan]\nsubnet = "10.1.0.0/24"\n'
        'subnets = ["10.6.0.0/24", "10.7.0.0/24"]\n'
        f'[storage]\ndatabase = "{(tmp_path / "cli2.db").as_posix()}"\n'
    )
    calls = []

    def fake_run_network_scan(subnet=None, db_path=None, **kwargs):
        calls.append(subnet)
        return {
            "subnet": subnet, "online_count": 0, "offline_count": 0,
            "total_hosts": 254,
        }

    monkeypatch.setattr(server_cli, "run_network_scan", fake_run_network_scan)
    assert server_cli.main(["scan-once", "--subnet", "192.168.77.0/24"]) == 0
    assert calls == ["192.168.77.0/24"]
