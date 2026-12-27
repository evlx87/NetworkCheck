#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты сбора инвентаря агента (``ncheck/agent/collector.py``).

Все OS-вызовы изолированы моками (стратегия тестирования, раздел 4.2):
subprocess/PowerShell, ``/proc`` и ``/sys``, ``ifaddr``, socket, ctypes.
Тесты детерминированы и не зависят от ОС разработчика или CI.
"""

import hashlib
import json
import sys
import types
from datetime import datetime

import pytest

from ncheck import __version__
from ncheck.agent import collector
from ncheck.agent_schema import REPORT_SCHEMA_VERSION, ReportValidationError


# ---------- Вспомогательные функции ----------
def _valid_inventory():
    """Минимальный валидный inventory для build_report."""
    return {
        "hostname": "test-host",
        "fqdn": "test-host",
        "domain": "",
        "part_of_domain": False,
        "os_family": "linux",
        "os_name": "Test",
        "os_version": "1",
        "kernel": "rel",
        "architecture": "x86_64",
        "manufacturer": "",
        "model": "",
        "hardware_id": "abc123",
        "cpu_model": "cpu",
        "cpu_logical_count": 4,
        "memory_total_bytes": 1024,
        "uptime_seconds": 10,
        "primary_ip": "10.0.0.5",
        "macs": ["AA:BB:CC:DD:EE:FF"],
        "network_interfaces": [
            {"name": "eth0", "mac": "AA:BB:CC:DD:EE:FF", "ips": ["10.0.0.5"]}
        ],
        "disks": [
            {"mountpoint": "/", "total_bytes": 100, "used_bytes": 40,
             "free_bytes": 60}
        ],
    }


# ---------- Простые хелперы ----------
def test_read_text_reads_and_strips(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("  значение\n", encoding="utf-8")

    assert collector._read_text(file_path) == "значение"


def test_read_text_missing_path_returns_default():
    assert collector._read_text("/nonexistent/file XYZ") == ""
    assert collector._read_text("/nonexistent/file XYZ", "запас") == "запас"


def test_read_text_directory_returns_default(tmp_path):
    assert collector._read_text(tmp_path, "default") == "default"


def test_sha256_is_deterministic_hexdigest():
    expected = hashlib.sha256(b"abc").hexdigest()

    assert collector._sha256("abc") == expected
    assert collector._sha256("abc") == collector._sha256("abc")
    assert collector._sha256("abd") != expected


def test_safe_int_converts_and_guards():
    assert collector._safe_int("42") == 42
    assert collector._safe_int(7) == 7
    assert collector._safe_int(True) == 0  # bool — не число
    assert collector._safe_int(None) == 0
    assert collector._safe_int("пропуск", -1) == -1


def test_normalize_mac_variants():
    assert collector._normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert collector._normalize_mac("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"
    assert collector._normalize_mac(" AA:BB:CC:DD:EE:FF ") == "AA:BB:CC:DD:EE:FF"
    # Некорректные варианты -> пустая строка
    assert collector._normalize_mac("aa:bb:cc:dd:ee:gg") == ""
    assert collector._normalize_mac("aa:bb:cc") == ""
    assert collector._normalize_mac("a:b:c:d:e:f") == ""
    assert collector._normalize_mac(12345) == ""
    assert collector._normalize_mac(None) == ""


# ---------- _run_command / _run_powershell ----------
def test_run_command_returns_stripped_stdout(monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"] = args
        seen["kwargs"] = kwargs
        return types.SimpleNamespace(returncode=0, stdout="  готово\n")

    monkeypatch.setattr(collector.subprocess, "run", fake_run)

    assert collector._run_command(["tool"], timeout=3) == "готово"
    assert seen["args"] == ["tool"]
    assert seen["kwargs"]["timeout"] == 3


def test_run_command_nonzero_returncode_is_empty(monkeypatch):
    monkeypatch.setattr(
        collector.subprocess, "run",
        lambda args, **kw: types.SimpleNamespace(returncode=1, stdout="err"),
    )

    assert collector._run_command(["tool"]) == ""


def test_run_command_exception_is_empty(monkeypatch):
    def boom(args, **kwargs):
        raise RuntimeError("таймаут")

    monkeypatch.setattr(collector.subprocess, "run", boom)

    assert collector._run_command(["tool"]) == ""


def test_run_command_none_stdout_is_empty(monkeypatch):
    monkeypatch.setattr(
        collector.subprocess, "run",
        lambda args, **kw: types.SimpleNamespace(returncode=0, stdout=None),
    )

    assert collector._run_command(["tool"]) == ""


def test_run_powershell_tries_executables_in_order(monkeypatch):
    calls = []

    def fake_run_command(args, timeout=5):
        calls.append(args[0])
        return "PS-OK" if args[0] == "pwsh" else ""

    monkeypatch.setattr(collector, "_run_command", fake_run_command)

    assert collector._run_powershell("echo test") == "PS-OK"
    assert calls == ["powershell.exe", "powershell", "pwsh.exe", "pwsh"]


def test_run_powershell_stops_on_first_output(monkeypatch):
    calls = []

    def fake_run_command(args, timeout=5):
        calls.append(args[0])
        return "первый результат"

    monkeypatch.setattr(collector, "_run_command", fake_run_command)

    assert collector._run_powershell("echo test") == "первый результат"
    assert calls == ["powershell.exe"]


def test_run_powershell_all_empty(monkeypatch):
    monkeypatch.setattr(collector, "_run_command", lambda args, timeout=5: "")

    assert collector._run_powershell("echo test") == ""


# ---------- Windows: сводка ----------
def _windows_raw(computer=None, interfaces=None):
    return json.dumps({"Computer": computer, "Interfaces": interfaces},
                      ensure_ascii=False)


def test_windows_summary_parses_json(monkeypatch):
    raw = _windows_raw(
        computer={"Manufacturer": "Acme", "Model": "X1", "Domain": "CORP",
                  "PartOfDomain": True, "TotalPhysicalMemory": 17179869184,
                  "OSName": "Windows 11", "OSVersion": "10.0",
                  "UUID": "uuid-1", "CPUName": "Core i5"},
        interfaces=[{"Name": "Ethernet", "MAC": "aa-bb-cc-dd-ee-ff",
                     "IPs": ["10.0.0.5", "fe80::1"]}],
    )
    monkeypatch.setattr(collector, "_run_powershell", lambda s, timeout=10: raw)

    computer, interfaces = collector._windows_summary()

    assert computer["Manufacturer"] == "Acme"
    assert computer["OSName"] == "Windows 11"
    # MAC нормализован, IPv6-фильтрация на стороне PowerShell не нужна:
    # остаются только строковые IP как есть.
    assert interfaces == [{"name": "Ethernet", "mac": "AA:BB:CC:DD:EE:FF",
                           "ips": ["10.0.0.5", "fe80::1"]}]


def test_windows_summary_single_interface_object(monkeypatch):
    raw = _windows_raw(computer={}, interfaces={"Name": "Wi-Fi",
                                                "MAC": "", "IPs": "10.0.0.6"})
    monkeypatch.setattr(collector, "_run_powershell", lambda s, timeout=10: raw)

    computer, interfaces = collector._windows_summary()

    assert computer == {}
    # Единственный интерфейс-словарь оборачивается в список, IPs-строка
    # превращается в список.
    assert interfaces == [{"name": "Wi-Fi", "mac": "", "ips": ["10.0.0.6"]}]


def test_windows_summary_broken_payloads(monkeypatch):
    cases = [
        "",                      # пустой вывод
        "не json",               # невалидный JSON
        "[1, 2]",                # не словарь
        "{}",                    # без Computer/Interfaces
        '{"Computer": "список", "Interfaces": "строка"}',
    ]

    for raw in cases:
        monkeypatch.setattr(collector, "_run_powershell",
                            lambda s, timeout=10, value=raw: value)
        computer, interfaces = collector._windows_summary()
        assert computer == {}
        assert interfaces == []


def test_windows_summary_skips_non_dict_interfaces(monkeypatch):
    raw = json.dumps({
        "Computer": {},
        "Interfaces": ["строка", 42, {"Name": "OK", "MAC": "zz", "IPs": None}],
    })
    monkeypatch.setattr(collector, "_run_powershell", lambda s, timeout=10: raw)

    _, interfaces = collector._windows_summary()

    assert interfaces == [{"name": "OK", "mac": "", "ips": []}]


def test_windows_uptime_with_fake_windll(monkeypatch):
    import ctypes

    fake = types.SimpleNamespace(
        kernel32=types.SimpleNamespace(GetTickCount64=lambda: 7200500)
    )
    monkeypatch.setattr(ctypes, "windll", fake, raising=False)

    assert collector._windows_uptime() == 7200


def test_windows_uptime_without_windll(monkeypatch):
    import ctypes

    monkeypatch.setattr(ctypes, "windll", None, raising=False)

    assert collector._windows_uptime() is None


def test_windows_disks_collects_existing_letters(monkeypatch):
    monkeypatch.setattr(collector.os.path, "exists", lambda p: p == "C:\\")
    entry = {"mountpoint": "C:\\", "total_bytes": 10, "used_bytes": 4,
             "free_bytes": 6}
    monkeypatch.setattr(collector, "_disk_entry", lambda m, mp: entry)

    assert collector._windows_disks() == [entry]


def test_windows_disks_swallows_errors_and_empty_entries(monkeypatch):
    monkeypatch.setattr(collector.os.path, "exists", lambda p: True)

    def failing_disk(mount, mountpoint):
        raise OSError("нет диска")

    monkeypatch.setattr(collector, "_disk_entry", failing_disk)
    assert collector._windows_disks() == []

    monkeypatch.setattr(collector, "_disk_entry", lambda m, mp: None)
    assert collector._windows_disks() == []


# ---------- Linux: os-release, домен, железо ----------
def test_linux_os_release_parses_key_value(monkeypatch):
    content = (
        'PRETTY_NAME="Test OS"\n'
        "NAME=Ubuntu\n"
        'VERSION_ID="24.04"\n'
        "строка без равенства\n"
    )
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": content)

    values = collector._linux_os_release()

    assert values == {"PRETTY_NAME": "Test OS", "NAME": "Ubuntu",
                      "VERSION_ID": "24.04"}


def test_linux_domain_from_realm_name(monkeypatch):
    monkeypatch.setattr(collector.shutil, "which",
                        lambda name: "/usr/bin/realm")
    monkeypatch.setattr(collector, "_run_command",
                        lambda args, timeout=5: "  realm-name: Example.LAN\n")
    monkeypatch.delenv("USERDNSDOMAIN", raising=False)

    assert collector._linux_domain("host.corp.lan") == ("example.lan", True)


def test_linux_domain_realm_without_realm_line(monkeypatch):
    monkeypatch.setattr(collector.shutil, "which",
                        lambda name: "/usr/bin/realm")
    monkeypatch.setattr(collector, "_run_command",
                        lambda args, timeout=5: "CORP.EXAMPLE.COM\n")
    monkeypatch.delenv("USERDNSDOMAIN", raising=False)

    # Любой вывод realm (кроме «no realm») означает членство в домене.
    assert collector._linux_domain("host") == ("corp.example.com", True)


def test_linux_domain_no_realm_joined_falls_through(monkeypatch):
    monkeypatch.setattr(collector.shutil, "which",
                        lambda name: "/usr/bin/realm")
    monkeypatch.setattr(collector, "_run_command",
                        lambda args, timeout=5: "No realm joined")
    monkeypatch.delenv("USERDNSDOMAIN", raising=False)

    # Без realm и без USERDNSDOMAIN — разбор FQDN.
    assert collector._linux_domain("host.corp.lan") == ("corp.lan", False)
    assert collector._linux_domain("localhost") == ("", False)
    assert collector._linux_domain("singlehost") == ("", False)


def test_linux_domain_from_env_when_no_realm(monkeypatch):
    monkeypatch.setattr(collector.shutil, "which", lambda name: None)
    monkeypatch.setenv("USERDNSDOMAIN", " ENV.DOMAIN ")

    assert collector._linux_domain("host") == ("env.domain", True)


def test_linux_hardware_id_prefers_product_uuid(monkeypatch):
    values = {"/sys/class/dmi/id/product_uuid": "UUID-123"}
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": values.get(str(p), default))

    assert collector._linux_hardware_id() == collector._sha256("uuid-123")


def test_linux_hardware_id_falls_back_to_machine_id(monkeypatch):
    values = {"/etc/machine-id": "MID-456"}
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": values.get(str(p), default))

    assert collector._linux_hardware_id() == collector._sha256("mid-456")


def test_linux_hardware_id_final_fallback_is_mac(monkeypatch):
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": "")
    monkeypatch.setattr(collector.uuid, "getnode", lambda: 0x001122334455)

    expected = collector._sha256("mac:00:11:22:33:44:55")

    assert collector._linux_hardware_id() == expected


def test_linux_cpu_model_from_cpuinfo(monkeypatch):
    content = "processor\t: 0\nmodel name\t: Intel Test CPU\nvendor: X\n"
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": content)

    # Модель CPU важнее номера процессора: «processor : 0» не ответ.
    assert collector._linux_cpu_model() == "Intel Test CPU"


def test_linux_cpu_model_processor_only_last_resort(monkeypatch):
    content = "processor\t: 0\nprocessor\t: 1\n"
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": content)

    assert collector._linux_cpu_model() == "0"


def test_linux_cpu_model_hardware_key(monkeypatch):
    content = "Hardware\t: Raspberry Pi Model B\n"
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": content)

    assert collector._linux_cpu_model() == "Raspberry Pi Model B"


def test_linux_cpu_model_platform_fallback(monkeypatch):
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": "")
    monkeypatch.setattr(collector.platform, "processor", lambda: "")
    monkeypatch.setattr(collector.platform, "machine", lambda: "aarch64")

    assert collector._linux_cpu_model() == "aarch64"


def test_linux_memory_total_via_sysconf(monkeypatch):
    def fake_sysconf(name):
        if name == "SC_PAGE_SIZE":
            return 4096
        if name == "SC_PHYS_PAGES":
            return 2097152
        raise ValueError(name)

    monkeypatch.setattr(collector.os, "sysconf", fake_sysconf,
                      raising=False)

    assert collector._linux_memory_total() == 4096 * 2097152


def test_linux_memory_total_meminfo_fallback(monkeypatch):
    def broken_sysconf(name):
        raise ValueError("нет такой переменной")

    monkeypatch.setattr(collector.os, "sysconf", broken_sysconf,
                        raising=False)
    monkeypatch.setattr(
        collector, "_read_text",
        lambda p, default="": "MemTotal:       16384344 kB\n",
    )

    assert collector._linux_memory_total() == 16384344 * 1024


def test_linux_memory_total_broken_meminfo_is_zero(monkeypatch):
    def broken_sysconf(name):
        raise OSError("недоступно")

    monkeypatch.setattr(collector.os, "sysconf", broken_sysconf,
                        raising=False)
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": "MemTotal: мусор\n")

    assert collector._linux_memory_total() == 0


def test_linux_uptime_parses_seconds(monkeypatch):
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": "12345.99 6789.00\n")

    assert collector._linux_uptime() == 12345


def test_linux_uptime_invalid_is_none(monkeypatch):
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": "")
    assert collector._linux_uptime() is None

    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": "не число\n")
    assert collector._linux_uptime() is None


# ---------- Linux: интерфейсы ----------
class _FakeIPItem:
    def __init__(self, ip):
        self.ip = ip


class _FakeAdapter:
    def __init__(self, name, ips):
        self.name = name
        self.ips = ips


def test_linux_ip_map_via_ifaddr(monkeypatch):
    fake_module = types.ModuleType("ifaddr")
    fake_module.get_adapters = lambda: [
        _FakeAdapter("eth0", [_FakeIPItem("10.0.0.5"), _FakeIPItem("fe80::1")]),
        _FakeAdapter("docker0", []),
    ]
    monkeypatch.setitem(sys.modules, "ifaddr", fake_module)

    assert collector._linux_ip_map() == {"eth0": ["10.0.0.5"]}


def test_linux_ip_map_utils_fallback(monkeypatch):
    # ifaddr недоступен (None в sys.modules — импорт падает с ImportError).
    monkeypatch.setitem(sys.modules, "ifaddr", None)
    monkeypatch.setattr(
        "ncheck.utils.get_local_interfaces",
        lambda: [{"name": "eth0", "ip": "10.0.0.9"}],
    )

    assert collector._linux_ip_map() == {"eth0": ["10.0.0.9"]}


def test_linux_ip_map_all_sources_fail(monkeypatch):
    monkeypatch.setitem(sys.modules, "ifaddr", None)

    def broken_interfaces():
        raise RuntimeError("сетевой стек недоступен")

    monkeypatch.setattr("ncheck.utils.get_local_interfaces", broken_interfaces)

    assert collector._linux_ip_map() == {}


def test_linux_interfaces_merges_names_and_addresses(monkeypatch):
    monkeypatch.setattr(collector, "_linux_ip_map",
                        lambda: {"eth0": ["10.0.0.5"]})
    monkeypatch.setattr(collector.socket, "if_nameindex",
                        lambda: [(1, "eth0"), (2, "veth9")])
    addresses = {"/sys/class/net/eth0/address": "aa:bb:cc:dd:ee:ff"}
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": addresses.get(str(p), default))

    result = collector._linux_interfaces()

    # veth9 пропускается: нет ни MAC, ни IP.
    assert result == [{"name": "eth0", "mac": "AA:BB:CC:DD:EE:FF",
                       "ips": ["10.0.0.5"]}]


def test_linux_interfaces_listdir_fallback(monkeypatch):
    monkeypatch.setattr(collector, "_linux_ip_map", lambda: {})

    def broken_nameindex():
        raise OSError("if_nameindex недоступен")

    monkeypatch.setattr(collector.socket, "if_nameindex", broken_nameindex)
    monkeypatch.setattr(collector.os, "listdir",
                        lambda p: ["eth0", "lo"])
    monkeypatch.setattr(
        collector, "_read_text",
        lambda p, default="": "11:22:33:44:55:66"
        if str(p).endswith("eth0/address") else "",
    )

    result = collector._linux_interfaces()

    assert result == [{"name": "eth0", "mac": "11:22:33:44:55:66",
                       "ips": []}]


def test_linux_interfaces_empty_when_nothing(monkeypatch):
    monkeypatch.setattr(collector, "_linux_ip_map", lambda: {})
    monkeypatch.setattr(collector.socket, "if_nameindex",
                        lambda: (_ for _ in ()).throw(OSError("нет")))

    def broken_listdir(p):
        raise OSError("каталог отсутствует")

    monkeypatch.setattr(collector.os, "listdir", broken_listdir)

    assert collector._linux_interfaces() == []


def test_fallback_interfaces_filters_ipv6(monkeypatch):
    monkeypatch.setattr(
        collector.socket, "gethostbyname_ex",
        lambda hostname: ("host", [], ["10.0.0.5", "fe80::1"]),
    )
    monkeypatch.setattr(collector.uuid, "getnode", lambda: 0xAABBCCDDEEFF)

    result = collector._fallback_interfaces("host")

    assert result == [{"name": "default", "mac": "AA:BB:CC:DD:EE:FF",
                       "ips": ["10.0.0.5"]}]


def test_fallback_interfaces_survives_dns_failure(monkeypatch):
    def broken_resolve(hostname):
        raise OSError("DNS недоступен")

    monkeypatch.setattr(collector.socket, "gethostbyname_ex", broken_resolve)
    monkeypatch.setattr(collector.uuid, "getnode", lambda: 0xAABBCCDDEEFF)

    result = collector._fallback_interfaces("host")

    assert result[0]["ips"] == []
    assert result[0]["mac"] == "AA:BB:CC:DD:EE:FF"


# ---------- Сетевой выбор основного IP ----------
def _fake_socket_class(getsockname_value="10.0.0.5", connect_error=None):
    class FakeSocket:
        def __init__(self, family, type_):
            pass

        def settimeout(self, seconds):
            pass

        def connect(self, address):
            if connect_error is not None:
                raise connect_error

        def getsockname(self):
            return (getsockname_value, 0)

        def close(self):
            pass

    return FakeSocket


def test_default_route_ipv4_success(monkeypatch):
    monkeypatch.setattr(collector.socket, "socket",
                        _fake_socket_class("10.0.0.5"))

    assert collector._default_route_ipv4() == "10.0.0.5"


def test_default_route_ipv4_connect_error(monkeypatch):
    monkeypatch.setattr(
        collector.socket, "socket",
        _fake_socket_class(connect_error=OSError("нет маршрута")),
    )

    assert collector._default_route_ipv4() == ""


def test_default_route_ipv4_invalid_address(monkeypatch):
    monkeypatch.setattr(collector.socket, "socket",
                        _fake_socket_class("не-ip"))

    assert collector._default_route_ipv4() == ""


def test_choose_primary_ip_prefers_default_route(monkeypatch):
    monkeypatch.setattr(collector, "_default_route_ipv4",
                        lambda: "10.0.0.5")
    interfaces = [{"name": "eth0", "ips": ["10.0.0.5"]}]

    assert collector._choose_primary_ip(interfaces) == "10.0.0.5"


def test_choose_primary_ip_any_candidate_with_ips(monkeypatch):
    # Кандидат не из списка интерфейсов, но интерфейсы непусты — код
    # всё равно отдаёт приоритет маршруту по умолчанию.
    monkeypatch.setattr(collector, "_default_route_ipv4",
                        lambda: "192.168.1.1")
    interfaces = [{"name": "eth0", "ips": ["10.0.0.5"]}]

    assert collector._choose_primary_ip(interfaces) == "192.168.1.1"


def test_choose_primary_ip_skips_loopback_and_link_local(monkeypatch):
    monkeypatch.setattr(collector, "_default_route_ipv4", lambda: "")
    interfaces = [
        {"name": "lo", "ips": ["127.0.0.1"]},
        {"name": "eth0", "ips": ["169.254.1.1", "10.0.0.7"]},
    ]

    assert collector._choose_primary_ip(interfaces) == "10.0.0.7"


def test_choose_primary_ip_second_pass_allows_loopback(monkeypatch):
    monkeypatch.setattr(collector, "_default_route_ipv4", lambda: "")
    interfaces = [{"name": "lo", "ips": ["127.0.0.1", "0.0.0.0"]}]

    assert collector._choose_primary_ip(interfaces) == "127.0.0.1"


def test_choose_primary_ip_skips_invalid_values(monkeypatch):
    monkeypatch.setattr(collector, "_default_route_ipv4", lambda: "")
    interfaces = [{"name": "eth0", "ips": ["мусор", "10.0.0.8"]}]

    assert collector._choose_primary_ip(interfaces) == "10.0.0.8"


def test_choose_primary_ip_empty(monkeypatch):
    monkeypatch.setattr(collector, "_default_route_ipv4", lambda: "")

    assert collector._choose_primary_ip([]) == ""
    assert collector._choose_primary_ip([{"name": "eth0"}]) == ""


# ---------- Диски и финализация сети ----------
def test_disk_entry_real_root():
    entry = collector._disk_entry("/", "/")

    assert entry is not None
    assert entry["mountpoint"] == "/"
    assert entry["total_bytes"] > 0
    assert set(entry) == {"mountpoint", "total_bytes", "used_bytes",
                          "free_bytes"}


def test_disk_entry_oserror_is_none(monkeypatch):
    def broken_usage(path):
        raise OSError("том недоступен")

    monkeypatch.setattr(collector.shutil, "disk_usage", broken_usage)

    assert collector._disk_entry("X:", "X:") is None


def test_disk_entry_zero_total_is_none(monkeypatch):
    monkeypatch.setattr(
        collector.shutil, "disk_usage",
        lambda path: types.SimpleNamespace(total=0, used=0, free=0),
    )

    assert collector._disk_entry("X:", "X:") is None


def test_finalize_network_orders_primary_first_and_dedupes_macs():
    interfaces = [
        {"name": "eth1", "mac": "bb-bb-cc-dd-ee-ff", "ips": ["10.0.0.6"]},
        {"name": "eth0", "mac": "aa:bb:cc:dd:ee:ff", "ips": ["10.0.0.5"]},
        {"name": "eth1", "mac": "BB:BB:CC:DD:EE:FF", "ips": []},
    ]

    ordered, macs = collector._finalize_network(interfaces, "10.0.0.5")

    assert [iface["name"] for iface in ordered][0] == "eth0"
    # MAC основной сети первый, дубликаты схлопнуты, регистр единый.
    assert macs == ["AA:BB:CC:DD:EE:FF", "BB:BB:CC:DD:EE:FF"]
    assert all(iface["mac"] for iface in ordered)


def test_finalize_network_without_primary_and_empty_macs():
    interfaces = [
        {"name": "eth0", "mac": "", "ips": ["10.0.0.5"]},
        {"name": "lo"},
    ]

    ordered, macs = collector._finalize_network(interfaces, "")

    assert [iface["name"] for iface in ordered] == ["eth0", "lo"]
    assert macs == []
    assert ordered[1]["mac"] == ""


# ---------- build_report ----------
def test_build_report_explicit_inventory_and_time():
    inventory = _valid_inventory()

    payload = collector.build_report(
        inventory=inventory, collected_at="2026-12-27T12:00:00+00:00"
    )

    assert payload["schema_version"] == REPORT_SCHEMA_VERSION
    assert payload["agent_version"] == __version__
    assert payload["collected_at"] == "2026-12-27T12:00:00+00:00"
    assert payload["inventory"] == inventory


def test_build_report_collects_inventory_by_default(monkeypatch):
    inventory = _valid_inventory()
    monkeypatch.setattr(collector, "collect_inventory", lambda: inventory)

    payload = collector.build_report()

    parsed = datetime.fromisoformat(payload["collected_at"])
    assert parsed.tzinfo is not None
    assert payload["inventory"] == inventory


def test_build_report_rejects_invalid_payload():
    with pytest.raises(ReportValidationError):
        collector.build_report(inventory={}, collected_at="2026-12-27T00:00:00")

    bad_ip = _valid_inventory()
    bad_ip["primary_ip"] = "999.999.999.999"
    with pytest.raises(ReportValidationError):
        collector.build_report(inventory=bad_ip,
                               collected_at="2026-12-27T00:00:00")


# ---------- collect_inventory: сквозные сценарии ----------
def _patch_common(monkeypatch, system, hostname, fqdn):
    monkeypatch.setattr(collector.platform, "system", lambda: system)
    monkeypatch.setattr(collector.socket, "gethostname", lambda: hostname)
    monkeypatch.setattr(collector.socket, "getfqdn", lambda: fqdn)
    monkeypatch.setattr(collector.os, "cpu_count", lambda: 8)


def test_collect_inventory_linux(monkeypatch):
    _patch_common(monkeypatch, "Linux", "testhost", "testhost.corp.lan")
    monkeypatch.setattr(collector.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(collector.platform, "release", lambda: "6.8.0")
    monkeypatch.setattr(
        collector, "_linux_os_release",
        lambda: {"NAME": "Ubuntu", "VERSION_ID": "24.04"},
    )
    monkeypatch.setattr(collector, "_linux_domain",
                        lambda fqdn: ("corp.lan", True))
    monkeypatch.setattr(collector, "_linux_hardware_id", lambda: "hwid")
    monkeypatch.setattr(collector, "_linux_cpu_model", lambda: "TestCPU")
    monkeypatch.setattr(collector, "_linux_memory_total", lambda: 2**33)
    monkeypatch.setattr(collector, "_linux_uptime", lambda: 999)
    monkeypatch.setattr(
        collector, "_disk_entry",
        lambda path, mp: {"mountpoint": "/", "total_bytes": 9,
                          "used_bytes": 3, "free_bytes": 6},
    )
    monkeypatch.setattr(
        collector, "_linux_interfaces",
        lambda: [{"name": "eth0", "mac": "aa:bb:cc:dd:ee:ff",
                  "ips": ["10.0.0.5"]}],
    )
    monkeypatch.setattr(collector, "_choose_primary_ip", lambda ifaces: "10.0.0.5")
    dmi = {"/sys/class/dmi/id/sys_vendor": "Acme",
           "/sys/class/dmi/id/product_name": "Model X"}
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": dmi.get(str(p), default))

    report = collector.collect_inventory()

    assert report["hostname"] == "testhost"
    assert report["fqdn"] == "testhost.corp.lan"
    assert report["domain"] == "corp.lan"
    assert report["part_of_domain"] is True
    assert report["os_family"] == "linux"
    assert report["os_name"] == "Ubuntu"
    assert report["os_version"] == "24.04"
    assert report["kernel"] == "6.8.0"
    assert report["architecture"] == "x86_64"
    assert report["manufacturer"] == "Acme"
    assert report["model"] == "Model X"
    assert report["hardware_id"] == "hwid"
    assert report["cpu_model"] == "TestCPU"
    assert report["cpu_logical_count"] == 8
    assert report["memory_total_bytes"] == 2**33
    assert report["uptime_seconds"] == 999
    assert report["primary_ip"] == "10.0.0.5"
    assert report["macs"] == ["AA:BB:CC:DD:EE:FF"]
    assert report["disks"][0]["mountpoint"] == "/"
    assert report["network_interfaces"][0]["name"] == "eth0"


def test_collect_inventory_linux_fallbacks(monkeypatch):
    _patch_common(monkeypatch, "Linux", "testhost", "")

    def broken_fqdn():
        raise OSError("getfqdn недоступен")

    monkeypatch.setattr(collector.socket, "getfqdn", broken_fqdn)
    monkeypatch.setattr(collector.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(collector.platform, "release", lambda: "6.8.0")
    monkeypatch.setattr(collector.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(collector, "_linux_os_release", lambda: {})
    monkeypatch.setattr(collector, "_linux_domain", lambda fqdn: ("", False))
    monkeypatch.setattr(collector, "_linux_hardware_id", lambda: "hwid")
    monkeypatch.setattr(collector, "_linux_cpu_model", lambda: "CPU")
    monkeypatch.setattr(collector, "_linux_memory_total", lambda: 0)
    monkeypatch.setattr(collector, "_linux_uptime", lambda: None)
    monkeypatch.setattr(collector, "_disk_entry", lambda path, mp: None)
    monkeypatch.setattr(collector, "_linux_interfaces", lambda: [])
    monkeypatch.setattr(
        collector, "_fallback_interfaces",
        lambda hostname: [{"name": "default", "mac": "CC:DD:EE:FF:00:11:22",
                           "ips": ["10.0.0.9"]}],
    )
    monkeypatch.setattr(collector, "_choose_primary_ip", lambda ifaces: "10.0.0.9")
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": "")

    report = collector.collect_inventory()

    # getfqdn упал — fqdn равна hostname; нет релиза — имя ОС из platform.
    assert report["fqdn"] == "testhost"
    assert report["os_family"] == "darwin"  # system.lower()
    assert report["os_name"] == "Darwin"
    assert report["os_version"] == "6.8.0"
    assert report["disks"] == []
    assert report["uptime_seconds"] is None
    assert report["memory_total_bytes"] == 0
    # Пустой список интерфейсов заменён запасным.
    assert report["network_interfaces"][0]["name"] == "default"


def test_collect_inventory_windows(monkeypatch):
    _patch_common(monkeypatch, "Windows", "winhost", "winhost.corp")
    monkeypatch.setattr(collector.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(collector.platform, "version", lambda: "10.0.22631")
    monkeypatch.setattr(collector.platform, "release", lambda: "11")
    monkeypatch.setattr(collector.platform, "processor",
                        lambda: "FallbackCPU")
    computer = {
        "Manufacturer": "Acme",
        "Model": "Model Z",
        "Domain": "CORP",
        "PartOfDomain": True,
        "TotalPhysicalMemory": 2**33,
        "OSName": "Windows 11 Pro",
        "OSVersion": "10.0.22631",
        "UUID": "4920a8d6-ac2d-2546-cf8a-1acde2c3c223",
        "CPUName": "Core i7",
    }
    interfaces = [{"name": "Ethernet", "mac": "aa:bb:cc:dd:ee:ff",
                   "ips": ["10.0.0.9"]}]
    monkeypatch.setattr(collector, "_windows_summary",
                        lambda: (computer, interfaces))
    monkeypatch.setattr(collector, "_windows_uptime", lambda: 500)
    monkeypatch.setattr(
        collector, "_windows_disks",
        lambda: [{"mountpoint": "C:\\", "total_bytes": 5, "used_bytes": 1,
                  "free_bytes": 4}],
    )
    monkeypatch.setattr(collector, "_linux_memory_total", lambda: 0)
    monkeypatch.setattr(collector.uuid, "getnode", lambda: 12345)
    monkeypatch.setattr(collector, "_choose_primary_ip", lambda ifaces: "10.0.0.9")

    report = collector.collect_inventory()

    assert report["os_family"] == "windows"
    assert report["os_name"] == "Windows 11 Pro"
    assert report["os_version"] == "10.0.22631"
    assert report["kernel"] == "10.0.22631"
    assert report["architecture"] == "AMD64"
    assert report["manufacturer"] == "Acme"
    assert report["model"] == "Model Z"
    assert report["domain"] == "CORP"
    assert report["part_of_domain"] is True
    assert report["cpu_model"] == "Core i7"
    assert report["memory_total_bytes"] == 2**33
    assert report["uptime_seconds"] == 500
    # UUID чистый -> hardware_id = SHA-256 от нижнего регистра.
    assert report["hardware_id"] == collector._sha256(
        "4920a8d6-ac2d-2546-cf8a-1acde2c3c223"
    )
    assert report["disks"][0]["mountpoint"] == "C:\\"


def test_collect_inventory_windows_empty_summary(monkeypatch):
    _patch_common(monkeypatch, "Windows", "winhost", "winhost")
    monkeypatch.setattr(collector.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(collector.platform, "version", lambda: "10.0")
    monkeypatch.setattr(collector.platform, "release", lambda: "10")
    monkeypatch.setattr(collector.platform, "processor", lambda: "FallbackCPU")
    # Пустая сводка: все поля ОС берутся из platform/резерва.
    monkeypatch.setattr(collector, "_windows_summary", lambda: ({}, []))
    monkeypatch.setattr(collector, "_windows_uptime", lambda: None)
    monkeypatch.setattr(collector, "_windows_disks", lambda: [])
    monkeypatch.setattr(collector, "_linux_memory_total", lambda: 4096)
    monkeypatch.setattr(collector.uuid, "getnode", lambda: 777)
    monkeypatch.setattr(
        collector, "_fallback_interfaces",
        lambda hostname: [{"name": "default", "mac": "", "ips": []}],
    )
    monkeypatch.setattr(collector, "_choose_primary_ip", lambda ifaces: "")

    report = collector.collect_inventory()

    assert report["os_name"] == "Windows"
    assert report["os_version"] == "10"
    assert report["domain"] == ""
    assert report["part_of_domain"] is False
    assert report["manufacturer"] == ""
    assert report["cpu_model"] == "FallbackCPU"
    # TotalPhysicalMemory отсутствует -> 0 -> резерв через _linux_memory_total.
    assert report["memory_total_bytes"] == 4096
    # Нулевой UUID -> hardware_id от MAC-узла.
    assert report["hardware_id"] == collector._sha256("node:777")
    assert report["network_interfaces"] == [
        {"name": "default", "mac": "", "ips": []}
    ]


def test_collect_inventory_windows_zero_uuid_uses_node(monkeypatch):
    _patch_common(monkeypatch, "Windows", "winhost", "winhost")
    monkeypatch.setattr(collector.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(collector.platform, "version", lambda: "10.0")
    monkeypatch.setattr(collector.platform, "release", lambda: "10")
    monkeypatch.setattr(collector.platform, "processor", lambda: "")
    computer = {"UUID": "00000000-0000-0000-0000-000000000000",
                "TotalPhysicalMemory": "не число"}
    monkeypatch.setattr(
        collector, "_windows_summary",
        lambda: (computer, [{"name": "eth", "mac": "", "ips": ["10.0.0.9"]}]),
    )
    monkeypatch.setattr(collector, "_windows_uptime", lambda: 1)
    monkeypatch.setattr(collector, "_windows_disks", lambda: [])
    monkeypatch.setattr(collector, "_linux_memory_total", lambda: 2048)
    monkeypatch.setattr(collector.uuid, "getnode", lambda: 999)
    monkeypatch.setattr(collector, "_choose_primary_ip", lambda ifaces: "10.0.0.9")

    report = collector.collect_inventory()

    # UUID из нулей очищается в пустоту -> резерв от узла.
    assert report["hardware_id"] == collector._sha256("node:999")
    # Нечисловой память -> 0 -> резерв.
    assert report["memory_total_bytes"] == 2048
    # Пустой CPUName -> platform.processor() (пустая строка в этом тесте).
    assert report["cpu_model"] == ""
