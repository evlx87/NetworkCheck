#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты оркестратора сканирования (``ncheck/scanner.py``): все фазы.

Внешние зависимости (ARP, пассивное обнаружение, nmap, баннеры, SNMP/SMB,
резолвинг имён Windows/NetBIOS) заменены фейками: тесты детерминированы
и не зависят от сети и ОС CI. Логи перехватываются фейковым логгером,
чтобы не зависеть от глобальной конфигурации логирования.
"""

import pytest

from ncheck import scanner
from ncheck.config import (
    STATUS_CONFLICT,
    STATUS_OFFLINE,
)


def _patch_settings(monkeypatch, mapping):
    original = scanner.settings.get

    def fake_get(dotted, default=None):
        if dotted in mapping:
            return mapping[dotted]
        return original(dotted, default)

    monkeypatch.setattr(scanner.settings, "get", fake_get)


def _profile(hostname="", friendly_name="", manufacturer="", device_type="",
             model="", os_name="", confidence=None):
    return {
        "hostname": hostname,
        "friendly_name": friendly_name,
        "manufacturer": manufacturer,
        "device_type": device_type,
        "model": model,
        "os": os_name,
        "confidence": confidence,
    }


class _CaptureLogger:
    """Логируется в список строк: независимо от propagate/configure_logging."""

    def __init__(self):
        self.messages = []

    def _record(self, level, msg, *args):
        self.messages.append(f"{level}: {msg % args if args else msg}")

    def debug(self, msg, *args):
        self._record("debug", msg, *args)

    def info(self, msg, *args):
        self._record("info", msg, *args)

    def warning(self, msg, *args):
        self._record("warning", msg, *args)

    def error(self, msg, *args):
        self._record("error", msg, *args)


class _RuntimeFlag:
    """Флаг модуля (HAS_NMAP и т.п.): значение читается из env в момент
    проверки, поэтому тест может менять его после сетапа фикстуры."""

    def __init__(self, env, key):
        self._env = env
        self._key = key

    def __bool__(self):
        return bool(self._env[self._key])


@pytest.fixture
def scan_env(monkeypatch):
    """Нейтральное окружение: все фазы возвращают пустые результаты."""
    env = {
        "arp": {},
        "passive": [],
        "ndp": {},
        "profiles": {},
        "ports": {},
        "banners": {},
        "snmp": None,
        "smb": None,
        "llmnr": "",
        "win_names": {},
        "nb_names": {},
        "has_nmap": True,
        "has_snmpget": True,
        "has_impacket": True,
        "is_wsl": False,
        "classified": ("", None),
    }

    monkeypatch.setattr(scanner, "logger", _CaptureLogger())
    monkeypatch.setattr(scanner, "arp_scan", lambda subnet: dict(env["arp"]))
    monkeypatch.setattr(
        scanner, "passive_discovery",
        lambda subnet, interface=None, timeout=0: list(env["passive"]),
    )
    monkeypatch.setattr(
        scanner, "ndp_passive_discovery",
        lambda subnet, interface=None, timeout=0: dict(env["ndp"]),
    )
    monkeypatch.setattr(
        scanner, "enrich_devices",
        lambda ips, macs_by_ip=None, mode=None: {
            ip: env["profiles"].get(ip, _profile()) for ip in ips
        },
    )
    monkeypatch.setattr(
        scanner, "scan_ports_batch",
        lambda ips, ports_range, nmap_args: dict(env["ports"]),
    )
    monkeypatch.setattr(
        scanner, "gather_banners",
        lambda ip, ports: dict(env["banners"].get(ip, {})),
    )
    monkeypatch.setattr(scanner, "snmp_probe", lambda ip: env["snmp"])
    monkeypatch.setattr(scanner, "smb_probe", lambda ip: env["smb"])
    monkeypatch.setattr(scanner, "llmnr_probe", lambda ip: env["llmnr"])
    monkeypatch.setattr(
        scanner, "resolve_hostnames_via_windows",
        lambda ips: dict(env["win_names"]),
    )
    monkeypatch.setattr(
        scanner, "resolve_hostnames_via_netbios",
        lambda ips: dict(env["nb_names"]),
    )
    monkeypatch.setattr(scanner, "is_wsl", lambda: env["is_wsl"])
    monkeypatch.setattr(
        scanner, "classify_device",
        lambda ports, manufacturer="": env["classified"],
    )
    monkeypatch.setattr(scanner, "HAS_NMAP", _RuntimeFlag(env, "has_nmap"))
    monkeypatch.setattr(scanner, "HAS_SNMPGET",
                        _RuntimeFlag(env, "has_snmpget"))
    monkeypatch.setattr(scanner, "HAS_IMPACKET",
                        _RuntimeFlag(env, "has_impacket"))
    _patch_settings(monkeypatch, {
        "scan.passive_timeout": 0,
        "scan.ports": "1-1000",
        "scan.nmap_args": "-T4",
        "scan.enrich_mode": "fast",
        "limits.netbios_max_workers": 4,
    })
    return env


def _log_text(env_module_logger):
    return "\n".join(env_module_logger.messages)


# ---------- Сортировка IPv6 ----------
def test_ipv6_sort_key_garbage_goes_last():
    assert scanner._ipv6_sort_key("2001:db8::1")[0] == 0
    assert scanner._ipv6_sort_key("мусор") == (1, "мусор")
    assert scanner._ipv6_sort_key(None) == (1, "None")


# ---------- Ветка IPv6 ----------
def test_ipv6_passive_timeout_default_from_settings(scan_env):
    scan_env["ndp"] = {"2001:db8::1": "aa:bb:cc:dd:ee:ff"}

    snapshot, online = scanner.build_snapshot(
        "2001:db8::/64", {}, passive_timeout=None,
    )

    assert snapshot["ip_version"] == 6
    assert snapshot["total_hosts"] is None
    assert [d["ip"] for d in online] == ["2001:db8::1"]
    assert online[0]["passive_only"] is True
    assert online[0]["status"] == "occupied"


def test_ipv6_zero_hosts_warns(scan_env):
    snapshot, online = scanner.build_snapshot("2001:db8::/64", {})

    assert online == []
    assert snapshot["offline_count"] == 0
    assert "0 хостов" in _log_text(scanner.logger)


def test_ipv6_ports_phase(scan_env):
    scan_env["ndp"] = {"2001:db8::1": "aa:bb:cc:dd:ee:ff"}
    scan_env["ports"] = {"2001:db8::1": [{"port": 80, "service": "http"}]}
    scan_env["classified"] = ("network_device", 0.8)
    scan_env["banners"] = {"2001:db8::1": {"http": {"80": {"server": "T"}}}}

    snapshot, online = scanner.build_snapshot(
        "2001:db8::/64", {}, enable_ports=True,
        ports_range=None, nmap_args=None,
    )

    dev = online[0]
    assert dev["open_ports"] == [{"port": 80, "service": "http"}]
    assert dev["device_type"] == "network_device"
    assert dev["confidence"] == 0.8
    assert dev["passive_only"] is False
    assert dev["banners"]["http"] == {"80": {"server": "T"}}
    # nmap_args без -6 -> флаг добавлен.
    assert "args: -T4 -6" in _log_text(scanner.logger)


def test_ipv6_ports_without_nmap_skipped(scan_env):
    scan_env["ndp"] = {"2001:db8::1": ""}
    scan_env["has_nmap"] = False

    snapshot, online = scanner.build_snapshot(
        "2001:db8::/64", {}, enable_ports=True,
    )

    assert online[0]["open_ports"] == []
    assert "python-nmap не установлен" in _log_text(scanner.logger)


def test_ipv6_offline_filters_registry(scan_env):
    known = {
        "2001:db8::9": {"hostname": "старое",
                        "last_seen": "2026-01-01T00:00:00"},
        "2001:db8::8": "не словарь",           # не-словарь — пропуск
        "10.0.0.1": {"hostname": "ipv4"},      # IPv4 — не часть снимка
        "2001:db8::1": {"hostname": "online"}, # online — не offline
    }
    scan_env["ndp"] = {"2001:db8::1": "aa:bb:cc:dd:ee:ff"}

    snapshot, online = scanner.build_snapshot("2001:db8::/64", known)

    offline = [d for d in snapshot["devices"] if d["status"] == STATUS_OFFLINE]
    assert [d["ip"] for d in offline] == ["2001:db8::9"]
    assert offline[0]["hostname"] == "старое"
    assert snapshot["offline_count"] == 1


def test_ipv6_sorts_and_keeps_garbage_last(scan_env):
    scan_env["ndp"] = {
        "2001:db8::b": "bb",
        "мусор": "xx",
        "2001:db8::a": "aa",
    }

    snapshot, online = scanner.build_snapshot("2001:db8::/64", {})

    ips = [d["ip"] for d in online]
    assert ips[:2] == ["2001:db8::a", "2001:db8::b"]
    assert ips[2] == "мусор"


# ---------- Ветка IPv4: ARP и пассивное обнаружение ----------
def test_zero_arp_devices_warns(scan_env):
    snapshot, online = scanner.build_snapshot("10.0.0.0/24", {})

    assert online == []
    assert snapshot["total_hosts"] == 254
    assert "ARP-скан вернул 0 устройств" in _log_text(scanner.logger)


def test_passive_discovery_adds_traffic_only_devices(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa:bb:cc:dd:ee:01"]}
    scan_env["passive"] = ["10.0.0.1", "10.0.0.2"]

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, passive_timeout=5,
    )

    by_ip = {d["ip"]: d for d in online}
    assert snapshot["passive_count"] == 1
    assert by_ip["10.0.0.2"]["passive_only"] is True
    assert by_ip["10.0.0.2"]["macs"] == []
    assert by_ip["10.0.0.1"]["conflict"] is False
    assert "только в трафике" in _log_text(scanner.logger)


def test_conflict_device_with_multiple_macs(scan_env):
    scan_env["arp"] = {"10.0.0.5": ["aa:bb:cc:dd:ee:01",
                                   "aa:bb:cc:dd:ee:02"]}

    snapshot, online = scanner.build_snapshot("10.0.0.0/24", {})

    dev = online[0]
    assert dev["conflict"] is True
    assert dev["status"] == STATUS_CONFLICT
    assert "КОНФЛИКТ" in _log_text(scanner.logger)


# ---------- Ветка IPv4: резолвинг имён в WSL ----------
def test_wsl_hostname_resolution_dns_then_netbios(scan_env):
    scan_env["is_wsl"] = True
    scan_env["arp"] = {"10.0.0.1": ["aa"], "10.0.0.2": ["bb"],
                       "10.0.0.3": ["cc"]}
    scan_env["profiles"] = {
        "10.0.0.1": _profile(hostname="известно"),
        "10.0.0.2": _profile(),
        "10.0.0.3": _profile(),
    }
    scan_env["win_names"] = {"10.0.0.2": "win-name"}
    scan_env["nb_names"] = {"10.0.0.3": "nb-name"}

    snapshot, online = scanner.build_snapshot("10.0.0.0/24", {})

    by_ip = {d["ip"]: d for d in online}
    # Имя уже есть — DNS его не перезаписывает.
    assert by_ip["10.0.0.1"]["hostname"] == "известно"
    assert by_ip["10.0.0.2"]["hostname"] == "win-name"
    # DNS не помог — попробовал NetBIOS.
    assert by_ip["10.0.0.3"]["hostname"] == "nb-name"


# ---------- Ветка IPv4: порты, баннеры, SNMP/SMB/LLMNR ----------
def test_ports_phase_updates_classification(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa"]}
    scan_env["profiles"] = {"10.0.0.1": _profile(confidence=0.5,
                                                 device_type="server")}
    scan_env["ports"] = {"10.0.0.1": [{"port": 9100, "service": "printer"}]}
    scan_env["classified"] = ("printer", 0.9)

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, enable_ports=True,
    )

    dev = online[0]
    assert dev["open_ports"] == [{"port": 9100, "service": "printer"}]
    # 0.9 >= 0.5 — тип и уверенность обновлены.
    assert dev["device_type"] == "printer"
    assert dev["confidence"] == 0.9


def test_ports_phase_keeps_higher_confidence(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa"]}
    scan_env["profiles"] = {"10.0.0.1": _profile(confidence=0.9,
                                                 device_type="server")}
    scan_env["ports"] = {"10.0.0.1": [{"port": 22, "service": "ssh"}]}
    scan_env["classified"] = ("printer", 0.5)

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, enable_ports=True,
    )

    dev = online[0]
    # 0.5 < 0.9 — прежняя классификация сохранена.
    assert dev["device_type"] == "server"
    assert dev["confidence"] == 0.9


def test_phase3c_snmp_and_llmnr(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa"]}
    scan_env["ports"] = {"10.0.0.1": [{"port": 80, "service": "http"}]}
    scan_env["snmp"] = {"sysDescr": "Router"}
    scan_env["llmnr"] = "llmnr-name"

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, enable_ports=True,
    )

    dev = online[0]
    assert dev["snmp"] == {"sysDescr": "Router"}
    assert dev["hostname"] == "llmnr-name"
    # 445 нет в портах — SMB-проба не вызывалась.
    assert dev["smb"] is None


def test_phase3c_smb_server_name_as_hostname(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa"]}
    scan_env["ports"] = {"10.0.0.1": [{"port": 445,
                                       "service": "microsoft-ds"}]}
    scan_env["snmp"] = None
    scan_env["smb"] = {"server_name": "SRV01"}
    scan_env["llmnr"] = ""

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, enable_ports=True,
    )

    dev = online[0]
    assert dev["smb"] == {"server_name": "SRV01"}
    # Имени нет, LLMNR промолчал — hostname взят из SMB server_name.
    assert dev["hostname"] == "SRV01"
    assert dev["snmp"] == {}


def test_ports_phase_without_nmap_warns(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa"]}
    scan_env["has_nmap"] = False

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, enable_ports=True,
    )

    assert online[0]["open_ports"] == []
    assert "python-nmap не установлен" in _log_text(scanner.logger)


def test_ports_disabled_info(scan_env):
    scan_env["arp"] = {"10.0.0.1": ["aa"]}

    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {}, enable_ports=False,
    )

    assert "Сканирование портов отключено" in _log_text(scanner.logger)


# ---------- Сборка: offline из реестра ----------
def test_offline_devices_from_registry(scan_env):
    known = {
        "10.0.0.9": {"hostname": "пропавшее", "macs": ["cc"],
                     "last_seen": "2026-01-01T00:00:00"},
        "10.0.0.1": {"hostname": "online"},        # online — не offline
        "10.0.0.8": "не словарь",                   # не-словарь — пропуск
        "мусор": {"hostname": "битый IP"},          # невалидный IP — пропуск
        "192.168.1.1": {"hostname": "другая сеть"},  # чужая подсеть — пропуск
    }
    scan_env["arp"] = {"10.0.0.1": ["aa"]}

    snapshot, online = scanner.build_snapshot("10.0.0.0/24", known)

    offline = [d for d in snapshot["devices"]
               if d["status"] == STATUS_OFFLINE]
    assert [d["ip"] for d in offline] == ["10.0.0.9"]
    assert offline[0]["hostname"] == "пропавшее"
    assert snapshot["offline_count"] == 1
    assert "Известных, но не отвечающих" in _log_text(scanner.logger)


def test_build_snapshot_reads_settings_defaults(scan_env):
    # enrich_mode/passive_timeout/ports/nmap_args = None -> settings.get.
    snapshot, online = scanner.build_snapshot(
        "10.0.0.0/24", {},
        enrich_mode=None, passive_timeout=None,
        ports_range=None, nmap_args=None,
    )

    assert snapshot["subnet"] == "10.0.0.0/24"
    assert online == []


def test_ipv6_direct_build_reads_settings_defaults(scan_env):
    # _build_snapshot_ipv6 вызывается напрямую: None -> settings.get.
    # (build_snapshot разрешает значения раньше — здесь проверяем саму ветку.)
    scan_env["ndp"] = {"2001:db8::1": "aa:bb:cc:dd:ee:ff"}
    scan_env["ports"] = {"2001:db8::1": [{"port": 80, "service": "http"}]}

    snapshot, online = scanner._build_snapshot_ipv6(
        scanner.IPv6Network("2001:db8::/64"), {},
        timestamp="2026-01-01T00:00:00",
        passive_timeout=None, enable_ports=True,
        ports_range=None, nmap_args=None,
    )

    assert online[0]["open_ports"] == [{"port": 80, "service": "http"}]
    assert "args: -T4 -6" in _log_text(scanner.logger)
