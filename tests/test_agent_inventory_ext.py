#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты расширений инвентаря агента (направление 2, п. 2.6).

Покрыты: детект виртуализации, порты прослушивания (Linux /proc/net и
Windows cmdlet+netstat), обновления Windows (Get-HotFix), залогиненные
пользователи (who/users, qwinsta), встраивание полей в collect_inventory
и валидация схемы. Все OS-вызовы изолированы моками: реальных
subprocess/сети/файлов /proc нет.
"""

import json

import pytest

from ncheck.agent import collector
from ncheck.agent_schema import (
    REPORT_SCHEMA_VERSION,
    ReportValidationError,
    validate_report_payload,
)


# ---------- Детект виртуализации ----------
def test_virtualization_dmi_marker_wins():
    result = collector._detect_virtualization(
        "VMware, Inc.", "VMware Virtual Platform", [],
    )

    assert result == {
        "is_vm": True,
        "platform": "VMware",
        "evidence": ["DMI/CIM: vmware"],
    }


def test_virtualization_virtualbox_marker():
    result = collector._detect_virtualization("innotek GmbH", "VirtualBox", [])

    assert result["is_vm"] is True
    assert result["platform"] == "VirtualBox"


def test_virtualization_hypervisor_cpu_flag():
    result = collector._detect_virtualization(
        "Acme", "Model X", [], cpuinfo="flags : fpu hypervisor avx\n",
    )

    assert result == {
        "is_vm": True,
        "platform": "Hypervisor",
        "evidence": ["CPU: флаг hypervisor"],
    }


def test_virtualization_mac_oui_fallback():
    result = collector._detect_virtualization(
        "Dell Inc.", "OptiPlex 7090", ["00:0C:29:AA:BB:CC"],
    )

    assert result["is_vm"] is True
    assert result["platform"] == "VMware"
    assert result["evidence"] == ["MAC OUI 00:0C:29"]


def test_virtualization_not_detected_is_honest():
    result = collector._detect_virtualization("Dell Inc.", "OptiPlex", [])

    assert result == {"is_vm": False, "platform": "", "evidence": []}


def test_virtualization_none_macs_and_empty_strings():
    result = collector._detect_virtualization("", "", None)

    assert result["is_vm"] is False


# ---------- Нормализация портов ----------
def test_normalize_ports_dedup_sort_cap():
    ports = [
        {"port": 443, "protocol": "tcp"},
        {"port": 80, "protocol": "tcp"},
        {"port": 80, "protocol": "tcp"},   # дубликат
        {"port": 53, "protocol": "udp"},
    ]

    assert collector._normalize_ports(ports) == [
        {"port": 80, "protocol": "tcp"},
        {"port": 443, "protocol": "tcp"},
        {"port": 53, "protocol": "udp"},
    ]  # сортировка по (protocol, port): tcp раньше udp


def test_normalize_ports_caps_at_256():
    ports = [{"port": i, "protocol": "tcp"} for i in range(1, 400)]

    result = collector._normalize_ports(ports)

    assert len(result) == 256
    assert result[0]["port"] == 1


# ---------- Linux: порты из /proc/net ----------
def test_linux_listening_ports_parses_proc_net(monkeypatch):
    files = {
        "/proc/net/tcp": (
            "  sl  local_address rem_address   st tx_queue\n"
            "   0: 0100007F:0050 00000000:0000 0A 00000000\n"
            "   1: 0100007F:0016 00000000:0000 0A 00000000\n"
            "   2: 0100007F:C000 0200007F:0050 01 00000000\n"
        ),
        "/proc/net/tcp6": (
            "  sl  local_address rem_address   st\n"
            "   0: 00000000000000000000000000000000:1F90 "
            "00000000000000000000000000000000:0000 0A\n"
        ),
        "/proc/net/udp": (
            "  sl  local_address rem_address   st\n"
            "   0: 00000000:0035 00000000:0000 07\n"
            "   1: 0100007F:00A1 00000000:0000 06\n"
        ),
        "/proc/net/udp6": "  sl  local_address rem_address   st\n",
    }
    monkeypatch.setattr(
        collector, "_read_text",
        lambda p, default="": files.get(str(p), default),
    )

    assert collector._linux_listening_ports() == [
        {"port": 22, "protocol": "tcp"},     # 0x0016
        {"port": 80, "protocol": "tcp"},     # 0x0050
        {"port": 8080, "protocol": "tcp"},   # 0x1F90 (tcp6)
        {"port": 53, "protocol": "udp"},     # 0x0035
    ]


def test_linux_listening_ports_skips_malformed(monkeypatch):
    files = {
        "/proc/net/tcp": (
            "  sl  local_address rem_address   st\n"
            "   0: мусор 0A\n"                       # мало полей
            "   1: 0100007F:ZZZZ 00000000:0000 0A\n"  # не hex
            "   2: 0100007F:0000 00000000:0000 0A\n"  # порт 0
            "   3: 0100007F:FFFF 00000000:0000 0A\n"  # вне диапазона? 65535 — в диапазоне
        ),
    }
    monkeypatch.setattr(
        collector, "_read_text",
        lambda p, default="": files.get(str(p), default),
    )

    result = collector._linux_listening_ports()

    # 0xFFFF = 65535 проходит (0 < 65535 < 65536); мусор отброшен.
    assert result == [{"port": 65535, "protocol": "tcp"}]


def test_linux_listening_ports_missing_files(monkeypatch):
    monkeypatch.setattr(collector, "_read_text", lambda p, default="": "")

    assert collector._linux_listening_ports() == []


# ---------- Windows: порты ----------
def test_windows_listening_ports_parses_json(monkeypatch):
    raw = json.dumps({"Tcp": [445, 3389], "Udp": 5353})
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: raw)

    assert collector._windows_listening_ports() == [
        {"port": 445, "protocol": "tcp"},
        {"port": 3389, "protocol": "tcp"},
        {"port": 5353, "protocol": "udp"},
    ]  # tcp раньше udp (сортировка по protocol)


def test_windows_listening_ports_filters_bad_values(monkeypatch):
    raw = json.dumps({"Tcp": [0, 70000, "abc", True, 80, None],
                      "Udp": {"не": "список"},
                      "лишнее": [1]})
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: raw)

    assert collector._windows_listening_ports() == [
        {"port": 80, "protocol": "tcp"},
    ]


def test_windows_listening_ports_broken_json_falls_back_to_netstat(monkeypatch):
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "не json")
    monkeypatch.setattr(
        collector, "_run_command",
        lambda args, timeout=5: (
            "  Протокол  Местный адрес  Внешний адрес  Состояние  PID\n"
            "  TCP        0.0.0.0:445    0.0.0.0:0      LISTENING   4\n"
            "  TCP        [::]:135       [::]:0         LISTENING   1234\n"
            "  UDP        0.0.0.0:5353   *:*                         5678\n"
            "  TCP        127.0.0.1:49664 0.0.0.0:0     LISTENING   90\n"
        ),
    )

    assert collector._windows_listening_ports() == [
        {"port": 135, "protocol": "tcp"},
        {"port": 445, "protocol": "tcp"},
        {"port": 49664, "protocol": "tcp"},
    ]


def test_windows_listening_ports_netstat_malformed(monkeypatch):
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "")
    monkeypatch.setattr(
        collector, "_run_command",
        lambda args, timeout=5: (
            "  TCP        0.0.0.0:мусор   0.0.0.0:0   LISTENING   4\n"
            "  TCP        0.0.0.0:80      0.0.0.0:0   ESTABLISHED   4\n"
            "  строка\n"
        ),
    )

    assert collector._windows_listening_ports() == []


def test_windows_listening_ports_non_dict_json(monkeypatch):
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "[1, 2]")
    monkeypatch.setattr(collector, "_run_command",
                        lambda args, timeout=5: "")

    assert collector._windows_listening_ports() == []


def test_windows_listening_ports_netstat_fallback_on_empty(monkeypatch):
    # Пустой (но валидный) JSON: портов нет — переходим к netstat.
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: json.dumps({"Tcp": [], "Udp": []}))
    seen = {}

    def fake_run(args, timeout=5):
        seen["args"] = args
        return ""

    monkeypatch.setattr(collector, "_run_command", fake_run)

    assert collector._windows_listening_ports() == []
    assert seen["args"] == ["netstat", "-ano"]


# ---------- Windows: обновления ----------
def test_windows_updates_parses_list(monkeypatch):
    raw = json.dumps([
        {"HotFixId": "KB5034441", "InstalledOn": "2026-05-13",
         "Description": "Обновление"},
        {"HotFixId": "KB5034442", "InstalledOn": None, "Description": None},
    ])
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: raw)

    assert collector._windows_updates() == [
        {"hotfix_id": "KB5034441", "installed_on": "2026-05-13",
         "description": "Обновление"},
        {"hotfix_id": "KB5034442", "installed_on": "", "description": ""},
    ]


def test_windows_updates_single_object_and_garbage(monkeypatch):
    monkeypatch.setattr(
        collector, "_run_powershell",
        lambda s, timeout=10: json.dumps({"HotFixId": "KB1"}),
    )
    assert collector._windows_updates() == [
        {"hotfix_id": "KB1", "installed_on": "", "description": ""},
    ]

    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "[1, 2]")
    assert collector._windows_updates() == []

    # Neither a dict nor a list (e.g., a number) — empty.
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "42")
    assert collector._windows_updates() == []

    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "не json")
    assert collector._windows_updates() == []

    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: "")
    assert collector._windows_updates() == []


def test_windows_updates_skips_items_without_id(monkeypatch):
    raw = json.dumps([{"InstalledOn": "2026-01-01"}, "мусор", 42,
                      {"HotFixId": "KB9"}])
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: raw)

    assert collector._windows_updates() == [
        {"hotfix_id": "KB9", "installed_on": "", "description": ""},
    ]


def test_windows_updates_caps_at_100(monkeypatch):
    raw = json.dumps([{"HotFixId": f"KB{i}"} for i in range(150)])
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: raw)

    assert len(collector._windows_updates()) == 100


# ---------- Залогиненные пользователи ----------
def test_linux_logged_in_users_from_who(monkeypatch):
    monkeypatch.setattr(
        collector, "_run_command",
        lambda args, timeout=5: (
            "ivanov tty1  2026-12-30 09:00\n"
            "pete   pts/0 2026-12-30 10:00\n"
            "ivanov pts/1 2026-12-30 11:00\n"  # дубликат
        ),
    )

    assert collector._linux_logged_in_users() == ["ivanov", "pete"]


def test_linux_logged_in_users_falls_back_to_users(monkeypatch):
    calls = []

    def fake_run(args, timeout=5):
        calls.append(args[0])
        return "ivanov pete" if args[0] == "users" else ""

    monkeypatch.setattr(collector, "_run_command", fake_run)

    assert collector._linux_logged_in_users() == ["ivanov", "pete"]
    assert calls == ["who", "users"]


def test_linux_logged_in_users_empty(monkeypatch):
    monkeypatch.setattr(collector, "_run_command",
                        lambda args, timeout=5: "")

    assert collector._linux_logged_in_users() == []


def test_windows_logged_in_users_parses_qwinsta(monkeypatch):
    monkeypatch.setattr(
        collector, "_run_command",
        lambda args, timeout=5: (
            " ПОИМЕСТОПОДКЛ  ИМЯПОЛЬЗ          ID  СОСТОЯНИЕ  ТИП  УСТРОЙСТВО\n"
            " services                                        0  Отключено\n"
            ">console           ivanov           2  Активно  консоль\n"
            " rdp-tcp#0         pete             3  Активно  клиент\n"
        ),
    )

    assert collector._windows_logged_in_users() == ["ivanov", "pete"]


def test_windows_logged_in_users_dedup_and_empty(monkeypatch):
    monkeypatch.setattr(
        collector, "_run_command",
        lambda args, timeout=5: (
            "ЗАГОЛОВОК\n"
            ">console           ivanov           2  Активно\n"
            " rdp-tcp#1         ivanov           4  Активно\n"
        ),
    )

    assert collector._windows_logged_in_users() == ["ivanov"]

    monkeypatch.setattr(collector, "_run_command",
                        lambda args, timeout=5: "")
    assert collector._windows_logged_in_users() == []


# ---------- Встраивание в collect_inventory ----------
def _base_inventory_patches(monkeypatch, system, computer=None):
    monkeypatch.setattr(collector.platform, "system", lambda: system)
    monkeypatch.setattr(collector.socket, "gethostname", lambda: "h")
    monkeypatch.setattr(collector.socket, "getfqdn", lambda: "h")
    monkeypatch.setattr(collector.os, "cpu_count", lambda: 4)
    monkeypatch.setattr(collector, "_choose_primary_ip", lambda ifaces: "")
    monkeypatch.setattr(collector, "_detect_virtualization",
                        lambda m, mo, macs, cpuinfo="": {
                            "is_vm": False, "platform": "", "evidence": []})
    if system == "Windows":
        monkeypatch.setattr(collector, "_windows_summary",
                            lambda: (computer or {}, []))
        monkeypatch.setattr(collector, "_windows_uptime", lambda: None)
        monkeypatch.setattr(collector, "_windows_disks", lambda: [])
        monkeypatch.setattr(collector, "_windows_listening_ports",
                            lambda: [{"port": 445, "protocol": "tcp"}])
        monkeypatch.setattr(collector, "_windows_updates", lambda: [])
        monkeypatch.setattr(collector, "_windows_logged_in_users",
                            lambda: ["иванов"])
        monkeypatch.setattr(collector, "_fallback_interfaces",
                            lambda hostname: [{"name": "d", "mac": "",
                                               "ips": []}])
        monkeypatch.setattr(collector.platform, "machine", lambda: "AMD64")
        monkeypatch.setattr(collector.platform, "version", lambda: "10")
        monkeypatch.setattr(collector.platform, "release", lambda: "10")
        monkeypatch.setattr(collector.platform, "processor", lambda: "")
    else:
        monkeypatch.setattr(collector, "_linux_os_release", lambda: {})
        monkeypatch.setattr(collector, "_linux_domain", lambda fqdn: ("", False))
        monkeypatch.setattr(collector, "_linux_hardware_id", lambda: "hw")
        monkeypatch.setattr(collector, "_linux_cpu_model", lambda: "cpu")
        monkeypatch.setattr(collector, "_linux_memory_total", lambda: 0)
        monkeypatch.setattr(collector, "_linux_uptime", lambda: None)
        monkeypatch.setattr(collector, "_disk_entry", lambda p, mp: None)
        monkeypatch.setattr(
            collector, "_linux_interfaces",
            lambda: [{"name": "eth0", "mac": "", "ips": []}],
        )
        monkeypatch.setattr(collector, "_linux_listening_ports",
                            lambda: [{"port": 22, "protocol": "tcp"}])
        monkeypatch.setattr(collector, "_linux_logged_in_users",
                            lambda: ["root"])
        monkeypatch.setattr(collector, "_read_text", lambda p, default="": "")
        monkeypatch.setattr(collector.platform, "machine", lambda: "x86_64")
        monkeypatch.setattr(collector.platform, "release", lambda: "6.8")


def test_collect_inventory_includes_new_fields_linux(monkeypatch):
    _base_inventory_patches(monkeypatch, "Linux")

    report = collector.collect_inventory()

    assert report["listening_ports"] == [{"port": 22, "protocol": "tcp"}]
    assert report["windows_updates"] == []
    assert report["logged_in_users"] == ["root"]
    assert report["virtualization"] == {
        "is_vm": False, "platform": "", "evidence": []}


def test_collect_inventory_includes_new_fields_windows(monkeypatch):
    _base_inventory_patches(monkeypatch, "Windows")

    report = collector.collect_inventory()

    assert report["listening_ports"] == [{"port": 445, "protocol": "tcp"}]
    assert report["logged_in_users"] == ["иванов"]


def test_collect_inventory_virtualization_uses_dmi(monkeypatch):
    real_detect = collector._detect_virtualization
    _base_inventory_patches(monkeypatch, "Linux")
    monkeypatch.setattr(collector, "_detect_virtualization", real_detect)
    dmi = {"/sys/class/dmi/id/sys_vendor": "Red Hat",
           "/sys/class/dmi/id/product_name": "RHEL KVM Guest",
           "/proc/cpuinfo": ""}
    monkeypatch.setattr(collector, "_read_text",
                        lambda p, default="": dmi.get(str(p), default))

    report = collector.collect_inventory()

    assert report["virtualization"] == {
        "is_vm": True, "platform": "KVM", "evidence": ["DMI/CIM: kvm"]}


def test_build_report_accepts_new_fields():
    payload = collector.build_report({
        "hostname": "h",
        "fqdn": "h",
        "domain": "",
        "part_of_domain": False,
        "os_family": "linux",
        "os_name": "T",
        "os_version": "1",
        "kernel": "r",
        "architecture": "x86_64",
        "manufacturer": "",
        "model": "",
        "hardware_id": "hw",
        "cpu_model": "cpu",
        "cpu_logical_count": 4,
        "memory_total_bytes": 0,
        "uptime_seconds": None,
        "primary_ip": "10.0.0.5",
        "macs": [],
        "network_interfaces": [],
        "disks": [],
        "listening_ports": [{"port": 22, "protocol": "tcp"}],
        "windows_updates": [],
        "virtualization": {"is_vm": False, "platform": "", "evidence": []},
        "logged_in_users": ["root"],
    })

    assert payload["schema_version"] == REPORT_SCHEMA_VERSION


# ---------- Валидация схемы: новые поля ----------
def _schema_payload():
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00Z",
        "inventory": {"hostname": "pc"},
    }


def test_schema_accepts_new_fields():
    payload = _schema_payload()
    payload["inventory"].update({
        "listening_ports": [{"port": 22, "protocol": "tcp"}],
        "windows_updates": [{"hotfix_id": "KB1", "installed_on": "2026-01-01",
                             "description": "описание"}],
        "virtualization": {"is_vm": True, "platform": "KVM",
                           "evidence": ["DMI/CIM: kvm"]},
        "logged_in_users": ["root"],
    })

    assert validate_report_payload(payload) is payload


@pytest.mark.parametrize("bad", [
    [{"port": "22", "protocol": "tcp"}],
    [{"port": 0, "protocol": "tcp"}],
    [{"port": 70000, "protocol": "tcp"}],
    [{"port": True, "protocol": "tcp"}],
    [{"port": 22}],
    ["строка"],
])
def test_schema_rejects_bad_listening_ports(bad):
    payload = _schema_payload()
    payload["inventory"]["listening_ports"] = bad

    with pytest.raises(ReportValidationError):
        validate_report_payload(payload)


def test_schema_rejects_ports_not_list():
    payload = _schema_payload()
    payload["inventory"]["listening_ports"] = {"port": 22}

    with pytest.raises(ReportValidationError, match="списком"):
        validate_report_payload(payload)


@pytest.mark.parametrize("bad", [
    [{"hotfix_id": 1}],
    [{"installed_on": "x"}],
    [42],
])
def test_schema_rejects_bad_windows_updates(bad):
    payload = _schema_payload()
    payload["inventory"]["windows_updates"] = bad

    with pytest.raises(ReportValidationError):
        validate_report_payload(payload)


@pytest.mark.parametrize("bad", [
    {"is_vm": "да"},
    {"platform": "KVM"},                    # без is_vm
    "строка",
    {"is_vm": True, "platform": 42},        # platform — строка
    {"is_vm": True, "platform": "KVM", "evidence": [" ok ", 42]},
])
def test_schema_rejects_bad_virtualization(bad):
    payload = _schema_payload()
    payload["inventory"]["virtualization"] = bad

    with pytest.raises(ReportValidationError):
        validate_report_payload(payload)


@pytest.mark.parametrize("bad", [
    [42],
    [""],
    ["x" * 65],
])
def test_schema_rejects_bad_logged_in_users(bad):
    payload = _schema_payload()
    payload["inventory"]["logged_in_users"] = bad

    with pytest.raises(ReportValidationError):
        validate_report_payload(payload)
