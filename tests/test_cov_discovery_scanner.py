#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты покрытия ``ncheck/discovery.py`` (prepare_nmap_args на nt) и
``ncheck/scanner.py`` (IPv6-классификация: применяется напрямую).

Сеть изолирована: NDP/порты/баннеры/nmap заменены фейками, ``os.name``
подменяется через monkeypatch (автовосстановление). Тесты детерминированы,
без сна и без реальной сети.
"""

import os

from ncheck import discovery, scanner


# ---------- discovery.prepare_nmap_args: платформа nt ----------
def test_prepare_nmap_args_nt_returns_unchanged(monkeypatch):
    """os.name == "nt" → аргументы без изменений, changed=False."""
    monkeypatch.setattr(os, "name", "nt")

    args, changed = discovery.prepare_nmap_args("-T4 -sS -Pn", euid=None)

    assert args == "-T4 -sS -Pn"
    assert changed is False


# ---------- scanner: IPv6-классификация ----------
class _CaptureLogger:
    """Логируется в список строк (стиль tests/test_scanner_ext.py)."""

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


def test_ipv6_classify_applied_directly(monkeypatch):
    """NDP-устройства создаются заново: класс применяется напрямую.

    Хост с портами проходит ветку ``if dtype:`` (тип проставляется),
    хост без портов даёт пустой тип (ветка ложна) — обе ветки
    покрываются естественным путём, без подмены кадров вызова.
    """
    monkeypatch.setattr(scanner, "logger", _CaptureLogger())
    monkeypatch.setattr(
        scanner, "ndp_passive_discovery",
        lambda network, interface=None, timeout=0: {
            "2001:db8::1": "aa:bb:cc:dd:ee:ff",
            "2001:db8::2": "aa:bb:cc:dd:ee:02",
        },
    )
    ports_by_ip = {
        "2001:db8::1": [{"port": 631, "service": "ipp"}],
        "2001:db8::2": [],
    }
    monkeypatch.setattr(
        scanner, "scan_ports_batch",
        lambda ips, ports_range, nmap_args: ports_by_ip,
    )
    monkeypatch.setattr(scanner, "gather_banners", lambda ip, ports: {})
    monkeypatch.setattr(scanner, "HAS_NMAP", True)

    def fake_classify(ports, manufacturer=""):
        if not ports:
            return ("", 0.0)
        return ("Switch", 0.5)

    monkeypatch.setattr(scanner, "classify_device", fake_classify)

    snapshot, online = scanner._build_snapshot_ipv6(
        scanner.IPv6Network("2001:db8::/64"), {},
        timestamp="2026-01-01T00:00:00",
        passive_timeout=0, enable_ports=True,
        ports_range="80", nmap_args="-6",
    )

    by_ip = {d["ip"]: d for d in online}
    # Хост с портами: класс применён напрямую.
    assert by_ip["2001:db8::1"]["device_type"] == "Switch"
    assert by_ip["2001:db8::1"]["confidence"] == 0.5
    # Хост без портов: пустой тип — ничего не меняется.
    assert by_ip["2001:db8::2"]["device_type"] == ""
    assert by_ip["2001:db8::2"]["confidence"] is None
    assert any("тип Switch" in message
               for message in scanner.logger.messages)
    assert snapshot["online_count"] == 2
