#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты диагностики окружения (``ncheck/diagnose.py``).

Все внешние проверки (root, WSL, интерфейсы, ARP, наличие библиотек)
изолированы моками: тесты не требуют root и реальной сети.
"""

import logging
import os

from ncheck import diagnose

IFACE = {
    "name": "eth0",
    "ip": "10.0.0.5",
    "network": "10.0.0.0/24",
    "mac": "AA:BB:CC:DD:EE:FF",
}


def _patch_diag(monkeypatch, *, wsl=False, root=True, interfaces=None,
                matching=None, arp=True, subnet_get=None):
    """Стабит моки всех внешних зависимостей diagnose_environment."""
    monkeypatch.setattr(diagnose, "is_wsl", lambda: wsl)
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(os, "geteuid", lambda: 0 if root else 1000,
                        raising=False)

    ifaces = [IFACE] if interfaces is None else interfaces
    monkeypatch.setattr(diagnose, "get_local_interfaces", lambda: ifaces)

    def fake_matches(subnet, interfaces=None):
        if matching is not None:
            return matching
        return ifaces

    monkeypatch.setattr(diagnose, "check_subnet_matches", fake_matches)

    calls = {"arp": []}

    def fake_arp(probe_ip, timeout=None):
        calls["arp"].append((probe_ip, timeout))
        return arp

    monkeypatch.setattr(diagnose, "quick_arp_test", fake_arp)
    monkeypatch.setattr(diagnose, "_find_powershell", lambda: None)

    for name in ("HAS_NMAP", "HAS_HOSTLENS", "HAS_MAC_VENDOR",
                 "HAS_SNMPGET", "HAS_IMPACKET"):
        monkeypatch.setattr(diagnose, name, False)

    if subnet_get is not None:
        monkeypatch.setattr(
            diagnose.settings, "get",
            lambda dotted, default=None: (
                subnet_get if dotted == "scan.subnet" else default
            ),
        )

    return calls


def test_diagnose_ready_with_root_and_arp(monkeypatch, caplog):
    calls = _patch_diag(monkeypatch, root=True, arp=True)
    caplog.set_level(logging.INFO, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24")

    assert result is True
    #ARP-проба — первый адрес подсети.
    assert calls["arp"] == [("10.0.0.1", 2.0)]
    assert "ГОТОВО к сканированию" in caplog.text


def test_diagnose_arp_skipped_without_root(monkeypatch, caplog):
    calls = _patch_diag(monkeypatch, root=False, arp=True)
    caplog.set_level(logging.INFO, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24")

    # Без root ARP-тест не выполняется — вердикт «ЕСТЬ ПРОБЛЕМЫ».
    assert result is False
    assert calls["arp"] == []
    assert "ARP-запрос пропущен" in caplog.text


def test_diagnose_arp_fail_wsl_shows_hint(monkeypatch, caplog):
    _patch_diag(monkeypatch, wsl=True, root=True, arp=False)
    caplog.set_level(logging.INFO, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24")

    assert result is False
    # В WSL печатается расширенная памятка о NAT/Hyper-V.
    assert "WSL2 всё ещё в NAT" in caplog.text


def test_diagnose_arp_fail_without_wsl_no_box(monkeypatch, caplog):
    _patch_diag(monkeypatch, wsl=False, root=True, arp=False)
    caplog.set_level(logging.INFO, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24")

    assert result is False
    assert "╔" not in caplog.text


def test_diagnose_invalid_subnet_skips_probe(monkeypatch):
    calls = _patch_diag(monkeypatch, root=True, arp=True)

    result = diagnose.diagnose_environment(subnet="не CIDR")

    # IPv4Network не парсится -> проба не отправляется -> не ГОТОВО.
    assert result is False
    assert calls["arp"] == []


def test_diagnose_no_interfaces_still_uses_arp(monkeypatch, caplog):
    calls = _patch_diag(monkeypatch, root=True, arp=True, interfaces=[])
    caplog.set_level(logging.WARNING, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24",
                                           interface="eth0")

    # Пустое перечисление интерфейсов — не приговор: ARP — ground truth.
    assert result is True
    assert len(calls["arp"]) == 1
    assert "Перечисление интерфейсов не удалось" in caplog.text
    # Явно указанный интерфейс при пустом списке не считается найденным.
    assert "Интерфейс 'eth0' не найден" not in caplog.text


def test_diagnose_warns_about_unknown_interface(monkeypatch, caplog):
    _patch_diag(monkeypatch, root=True, arp=True)
    caplog.set_level(logging.WARNING, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24",
                                           interface="wlan9")

    assert result is True
    assert "не найден" in caplog.text
    assert "wlan9" in caplog.text


def test_diagnose_known_interface_logged(monkeypatch, caplog):
    _patch_diag(monkeypatch, root=True, arp=True)
    caplog.set_level(logging.INFO, logger="ncheck.diagnose")

    diagnose.diagnose_environment(subnet="10.0.0.0/24", interface="eth0")

    assert "указан явно" in caplog.text


def test_diagnose_subnet_from_settings(monkeypatch):
    calls = _patch_diag(monkeypatch, root=True, arp=True,
                        subnet_get="10.0.0.0/24")

    result = diagnose.diagnose_environment()

    assert result is True
    assert calls["arp"] == [("10.0.0.1", 2.0)]


def test_diagnose_warns_when_no_interface_matches(monkeypatch, caplog):
    other = {"name": "wlan0", "ip": "192.168.1.5",
             "network": "192.168.0.0/16", "mac": ""}
    _patch_diag(monkeypatch, root=True, arp=True, interfaces=[other],
                matching=[])
    caplog.set_level(logging.WARNING, logger="ncheck.diagnose")

    result = diagnose.diagnose_environment(subnet="10.0.0.0/24")

    assert result is True  # ARP прошёл — вердикт положительный
    assert "Ни один локальный интерфейс не входит" in caplog.text
