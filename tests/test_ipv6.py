#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 3.6: IPv6 — обнаружение, снимки и отчёты.

Приёмка: «IPv6-хосты обнаруживаются (или ограничение задокументировано);
существующий IPv4-функционал не регрессирует». Обнаружение NDP по
определению пассивное, поэтому тесты используют созданные scapy-пакеты и
моки — живая сеть не нужна. Ограничения метода задокументированы в
``discovery.ndp_passive_discovery`` и README.
"""

import json

from scapy.all import Ether, ICMPv6ND_NA, IP, IPv6, TCP, UDP

from ncheck import discovery, reports, scanner


PREFIX = "2001:db8:1::/64"


def _na_packet(src, mac="AA:BB:CC:DD:EE:FF"):
    """Neighbor Advertisement: ICMPv6 type 136 (в диапазоне NDP 128–137)."""
    return Ether(src=mac) / IPv6(src=src) / ICMPv6ND_NA(tgt=src)


def _mdns_packet(src):
    return Ether() / IPv6(src=src) / UDP(sport=5353, dport=5353)


def _tcp_packet(src):
    return Ether() / IPv6(src=src) / TCP(sport=1234, dport=80)


def _device6(ip, status="occupied", macs=None):
    return {
        "ip": ip, "status": status,
        "macs": macs if macs is not None else ["AA:BB:CC:00:00:01"],
        "hostname": "host", "friendly_name": "", "conflict": False,
        "last_seen": "2026-12-26T12:00:00+00:00",
    }


# --- Разбор NDP-пакетов -------------------------------------------------------

def test_ndp_packet_source_na():
    result = discovery._ndp_packet_source(_na_packet("fe80::1"))
    assert result == ("fe80::1", "AA:BB:CC:DD:EE:FF")


def test_ndp_packet_source_mdns():
    result = discovery._ndp_packet_source(_mdns_packet("2001:db8:1::30"))
    assert result is not None
    assert result[0] == "2001:db8:1::30"


def test_ndp_packet_source_ignores_non_ndp():
    assert discovery._ndp_packet_source(_tcp_packet("2001:db8:1::20")) is None
    # IPv4-пакет — не IPv6 NDP.
    assert discovery._ndp_packet_source(
        Ether() / IP(src="10.0.0.1") / UDP()
    ) is None


def test_ndp_passive_discovery_filters_by_prefix(monkeypatch):
    packets = [
        _na_packet("2001:db8:1::10", mac="aa:bb:cc:dd:ee:01"),
        _na_packet("2001:db8:2::10"),   # вне префикса
        _tcp_packet("2001:db8:1::20"),  # не NDP
        _mdns_packet("2001:db8:1::30"),
    ]

    def fake_sniff(iface=None, prn=None, timeout=None, store=None):
        for pkt in packets:
            prn(pkt)

    monkeypatch.setattr(discovery, "sniff", fake_sniff)
    found = discovery.ndp_passive_discovery(PREFIX, timeout=1)
    assert found["2001:db8:1::10"] == "AA:BB:CC:DD:EE:01"
    assert "2001:db8:1::30" in found
    assert "2001:db8:2::10" not in found
    assert "2001:db8:1::20" not in found


def test_ndp_passive_discovery_zero_timeout(monkeypatch):
    def fail_sniff(*args, **kwargs):
        raise AssertionError("sniff не должен вызываться при timeout=0")

    monkeypatch.setattr(discovery, "sniff", fail_sniff)
    assert discovery.ndp_passive_discovery(PREFIX, timeout=0) == {}


# --- Снимок IPv6 ---------------------------------------------------------------

def test_build_snapshot_ipv6(monkeypatch):
    captured = {}

    def fake_ndp(prefix, interface=None, timeout=15):
        captured["prefix"] = prefix
        captured["timeout"] = timeout
        return {
            "2001:db8:1::10": "AA:BB:CC:00:00:01",
            "2001:db8:1::20": None,
        }

    monkeypatch.setattr(scanner, "ndp_passive_discovery", fake_ndp)
    known = {
        "2001:db8:1::99": {},   # известн, но молчит — в этой же подсети
        "2001:db8:2::5": {},    # другая подсеть — не попадает
        "192.168.0.1": {},      # IPv4 — не попадает
    }
    snapshot, online = scanner.build_snapshot(
        PREFIX, known, passive_timeout=5, enable_ports=False,
    )
    assert captured == {"prefix": PREFIX, "timeout": 5}
    assert snapshot["ip_version"] == 6
    assert snapshot["subnet"] == PREFIX
    # IPv6: число адресов префикса не оценивается.
    assert snapshot["total_hosts"] is None
    assert [d["ip"] for d in online] == ["2001:db8:1::10", "2001:db8:1::20"]
    assert online[0]["macs"] == ["AA:BB:CC:00:00:01"]
    assert online[1]["macs"] == []
    assert snapshot["online_count"] == 2
    offline = [
        d["ip"] for d in snapshot["devices"] if d["status"] == "offline"
    ]
    assert offline == ["2001:db8:1::99"]
    assert snapshot["offline_count"] == 1


def test_build_snapshot_ipv6_default_passive_window(monkeypatch):
    captured = {}

    def fake_ndp(prefix, interface=None, timeout=15):
        captured["timeout"] = timeout
        return {}

    monkeypatch.setattr(scanner, "ndp_passive_discovery", fake_ndp)
    snapshot, online = scanner.build_snapshot(
        PREFIX, {}, passive_timeout=0, enable_ports=False,
    )
    # IPv6 без ARP: passive_timeout=0 заменяется окном 15 с — иначе скан
    # гарантированно пустой (NDP ловится только в прослушивании).
    assert captured["timeout"] == 15
    assert snapshot["online_count"] == 0
    assert online == []


# --- Сравнение и отчёты --------------------------------------------------------

def test_compute_changes_handles_ipv6():
    previous = {"devices": [_device6("2001:db8:1::10")]}
    current = {"devices": [_device6("2001:db8:1::20")]}
    changes = reports.compute_changes(previous, current)
    types = {change[1] for change in changes}
    assert "Новое устройство" in types
    assert "Забыто (устарело)" in types


def _ipv6_snapshot():
    devices = [
        _device6("2001:db8:1::10"),
        _device6("2001:db8:1::99", status="offline", macs=[]),
    ]
    return {
        "timestamp": "2026-12-26T12:00:00+00:00",
        "subnet": PREFIX,
        "ip_version": 6,
        "devices": devices,
        "online_count": 1,
        "offline_count": 1,
        "passive_count": 1,
        "total_hosts": None,
    }


def test_excel_and_json_reports_handle_ipv6(tmp_path):
    snapshot = _ipv6_snapshot()
    xlsx = tmp_path / "report.xlsx"
    jsn = tmp_path / "report.json"
    # IPv6: лист «Все IP» строится по устройствам, без перебора адресов /64.
    reports.write_excel_report(snapshot, None, str(xlsx), known_count=2)
    assert xlsx.exists() and xlsx.stat().st_size > 1000

    reports.write_json_report(snapshot, None, str(jsn), known_count=2)
    data = json.loads(jsn.read_text(encoding="utf-8"))
    assert data["ip_version"] == 6
    assert data["summary"]["total_hosts"] is None
    assert data["summary"]["free"] is None


def test_dashboard_payload_handles_ipv6():
    payload = reports.build_dashboard_payload(_ipv6_snapshot(), [], 2)
    assert payload["devices"]["total"] == 2
    assert payload["scans"]["items"][0]["total_hosts"] is None
