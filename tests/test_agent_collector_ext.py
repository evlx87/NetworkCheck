#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ===== ROUND-4 COV-TAILS =====
"""Расширенные тесты сбора инвентаря агента (``ncheck/agent/collector.py``).

Раунд 4:
  • строка 139 — «IPs» из PowerShell-вывода присутствует, но не является
    ни строкой, ни списком: приводится к пустому списку;
  • строки 341–342 — второй проход ``_choose_primary_ip`` пропускает
    невалидные адреса и в итоге отдаёт пустой IP.
Все OS-вызовы изолированы моками: реальных subprocess/сети нет.
"""

import json

from ncheck.agent import collector


# ---------- Windows: странное значение IPs ----------
def test_windows_summary_coerces_non_list_ips(monkeypatch):
    """Числовой и словарный IPs превращаются в пустой список."""
    raw = json.dumps({
        "Computer": {},
        "Interfaces": [
            {"Name": "Ethernet", "MAC": "aa:bb:cc:dd:ee:ff", "IPs": 42},
            {"Name": "Wi-Fi", "MAC": "", "IPs": {"addr": "10.0.0.6"}},
        ],
    })
    monkeypatch.setattr(collector, "_run_powershell",
                        lambda s, timeout=10: raw)

    computer, interfaces = collector._windows_summary()

    assert computer == {}
    assert interfaces == [
        {"name": "Ethernet", "mac": "AA:BB:CC:DD:EE:FF", "ips": []},
        {"name": "Wi-Fi", "mac": "", "ips": []},
    ]


# ---------- Основной IP: все значения невалидны ----------
def test_choose_primary_ip_all_invalid_returns_empty(monkeypatch):
    """Оба прохода пропускают мусор — основной IP пуст."""
    monkeypatch.setattr(collector, "_default_route_ipv4", lambda: "")
    interfaces = [{"name": "eth0", "ips": ["мусор", "тоже-не-ip"]}]

    assert collector._choose_primary_ip(interfaces) == ""


def test_choose_primary_ip_unspecified_then_invalid(monkeypatch):
    """0.0.0.0 отбрасывается в первом проходе, мусор — во втором."""
    monkeypatch.setattr(collector, "_default_route_ipv4", lambda: "")
    interfaces = [{"name": "eth0", "ips": ["0.0.0.0", "мусор"]}]

    assert collector._choose_primary_ip(interfaces) == ""
