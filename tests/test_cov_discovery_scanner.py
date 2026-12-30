#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты покрытия ``ncheck/discovery.py`` (prepare_nmap_args на nt) и
``ncheck/scanner.py`` (IPv6-классификация: класс не применяется).

Сеть изолирована: NDP/порты/баннеры/nmap заменены фейками, ``os.name``
подменяется через monkeypatch (автовосстановление). Тесты детерминированы,
без сна и без реальной сети.
"""

import os
import sys

from ncheck import discovery, scanner


# ---------- discovery.prepare_nmap_args: платформа nt ----------
def test_prepare_nmap_args_nt_returns_unchanged(monkeypatch):
    """os.name == "nt" → аргументы без изменений, changed=False."""
    monkeypatch.setattr(os, "name", "nt")

    args, changed = discovery.prepare_nmap_args("-T4 -sS -Pn", euid=None)

    assert args == "-T4 -sS -Pn"
    assert changed is False


# ---------- scanner: IPv6-ветка классификации ----------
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


def test_ipv6_classify_not_applied_when_existing_confidence_higher(monkeypatch):
    """Устройство уже имеет тип и уверенность ≥ новой → класс не применяется.

    В естественном потоке NDP-устройства создаются с пустым device_type,
    поэтому защитная ветка «класс не применён» иначе недостижима:
    фейковая ``classify_device`` доходит до цикла классификации и
    выставляет устройству существующий тип/уверенность через локальную
    область вызывающего кадра (только тестовая техника, исходник не
    меняется, monkeypatch всё восстанавливает).
    """
    monkeypatch.setattr(scanner, "logger", _CaptureLogger())
    monkeypatch.setattr(
        scanner, "ndp_passive_discovery",
        lambda network, interface=None, timeout=0: {
            "2001:db8::1": "aa:bb:cc:dd:ee:ff",
        },
    )
    monkeypatch.setattr(
        scanner, "scan_ports_batch",
        lambda ips, ports_range, nmap_args: {
            "2001:db8::1": [{"port": 80, "service": "http"}],
        },
    )
    monkeypatch.setattr(scanner, "gather_banners", lambda ip, ports: {})
    monkeypatch.setattr(scanner, "HAS_NMAP", True)

    def fake_classify(ports, manufacturer=""):
        # Кадр-вызывающий — цикл классификации в _build_snapshot_ipv6;
        # там есть локальная переменная dev. Предзаполняем её полями
        # «уже классифицированного» устройства.
        dev = sys._getframe(1).f_locals.get("dev")
        assert dev is not None, "ожидался кадр цикла классификации"
        dev["device_type"] = "Router"
        dev["confidence"] = 0.9
        return ("Switch", 0.5)

    monkeypatch.setattr(scanner, "classify_device", fake_classify)

    snapshot, online = scanner._build_snapshot_ipv6(
        scanner.IPv6Network("2001:db8::/64"), {},
        timestamp="2026-01-01T00:00:00",
        passive_timeout=0, enable_ports=True,
        ports_range="80", nmap_args="-6",
    )

    # Класс Switch (0.5) НЕ применён: уже есть Router с уверенностью 0.9.
    assert len(online) == 1
    assert online[0]["device_type"] == "Router"
    assert online[0]["confidence"] == 0.9
    assert any("не применён" in message for message in scanner.logger.messages)
    assert snapshot["online_count"] == 1
