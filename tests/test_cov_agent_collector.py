#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты покрытия ``ncheck/agent/collector.py``: пустой вывод ``realm list``
и DEBUG-сводка размера в ``build_report``.

Все OS-вызовы изолированы моками (``collector.shutil.which`` и
``collector._run_command``), окружение — через monkeypatch; тесты
детерминированы и офлайнны. Уровень логирования — только через
``caplog.set_level`` с автовосстановлением.
"""

import logging

from ncheck.agent import collector
from ncheck.agent_schema import REPORT_SCHEMA_VERSION


# Минимальный валидный inventory (копия образца из tests/test_agent_collector.py).
def _valid_inventory():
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


def test_linux_domain_realm_list_empty_output(monkeypatch, caplog):
    """realm найден, но ``realm list`` вернул пусто → debug-лог, домен "".

    Покрывает строку debug «realm list не вернул вывода» в ``_linux_domain``.
    """
    caplog.set_level(logging.DEBUG, logger="ncheck.agent.collector")
    monkeypatch.setattr(collector.shutil, "which", lambda name: "/usr/bin/realm")
    monkeypatch.setattr(collector, "_run_command", lambda args, timeout=5: "")
    monkeypatch.delenv("USERDNSDOMAIN", raising=False)

    domain, part = collector._linux_domain("host")

    assert (domain, part) == ("", False)
    assert "realm list не вернул вывода" in caplog.text


def test_build_report_logs_debug_size_summary(caplog):
    """При включённом DEBUG ``build_report`` пишет сводку «отчёт сформирован»."""
    caplog.set_level(logging.DEBUG, logger="ncheck.agent.collector")

    payload = collector.build_report(
        inventory=_valid_inventory(), collected_at="2026-12-30T00:00:00+00:00",
    )

    assert payload["schema_version"] == REPORT_SCHEMA_VERSION
    assert "отчёт сформирован" in caplog.text
