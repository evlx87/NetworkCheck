#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты режима инспекции (``ncheck/inspect.py``).

Все источники данных (ARP, пассив, обогащение, DNS/NetBIOS/LLMNR,
nmap, баннеры, SNMP, SMB, история) подменяются в пространстве имён
модуля ``inspect``. Сеть и файлы вне ``tmp_path`` не затрагиваются;
тесты кроссплатформенны.
"""

import json
import logging
import types

from ncheck import inspect as insp


BASE_PROFILE = {
    "hostname": "pc-local",
    "friendly_name": "",
    "manufacturer": "",
    "device_type": "",
    "model": "",
    "os": "",
    "confidence": None,
}

EMPTY_HISTORY = {
    "appeared": 0,
    "first_seen": "",
    "last_seen": "",
    "macs_seen": [],
    "hostnames_seen": [],
    "conflict_count": 0,
}


def _stub(monkeypatch, *, macs=None, passive=True, wsl=False,
          profile=None, ports=None, gather=None, formatted=None,
          snmpget=False, snmp_data=None, impacket=False, smb_data=None,
          classify=None, history=None, known=None,
          win_resolver=None, nb_resolver=None, llmnr=""):
    """Базовая замена всех внешних зависимостей inspect_one_ip."""
    monkeypatch.setattr(
        insp, "arp_probe_single",
        lambda ip, timeout=2.0: macs if macs is not None
        else ["AA:BB:CC:DD:EE:FF"])
    watched = {"calls": 0}

    def fake_watch(ip, interface=None, timeout=5):
        watched["calls"] += 1
        return passive

    monkeypatch.setattr(insp, "passive_watch_ip", fake_watch)
    monkeypatch.setattr(insp, "enrich_device",
                        lambda ip, macs_arg, mode="fast":
                        dict(profile if profile is not None
                             else BASE_PROFILE))
    monkeypatch.setattr(insp, "is_wsl", lambda: wsl)
    monkeypatch.setattr(
        insp, "resolve_hostnames_via_windows",
        win_resolver or (lambda ips: {}))
    monkeypatch.setattr(
        insp, "resolve_hostnames_via_netbios",
        nb_resolver or (lambda ips: {}))
    monkeypatch.setattr(insp, "llmnr_probe", lambda ip, timeout=2: llmnr)
    monkeypatch.setattr(insp, "HAS_NMAP", True)
    monkeypatch.setattr(
        insp, "scan_ports",
        lambda ip, ports_range, nmap_args:
        ports if ports is not None
        else [{"port": 80, "service": "http", "product": "", "version": ""}])
    monkeypatch.setattr(
        insp, "gather_banners",
        gather or (lambda ip, open_ports: {"http": {}, "tls": {},
                                           "simple": {}, "ssdp": None,
                                           "ttl": None, "os_guess": ""}))
    monkeypatch.setattr(insp, "format_banners_for_excel",
                        lambda banners:
                        formatted or {"http": "", "tls": "", "simple": "",
                                      "ssdp": "", "ttl": "", "os_guess": ""})
    monkeypatch.setattr(insp, "HAS_SNMPGET", snmpget)
    monkeypatch.setattr(insp, "snmp_probe", lambda ip: snmp_data)
    monkeypatch.setattr(insp, "HAS_IMPACKET", impacket)
    monkeypatch.setattr(insp, "smb_probe", lambda ip: smb_data)
    monkeypatch.setattr(
        insp, "classify_device",
        classify or (lambda open_ports, manufacturer: ("", 0.0)))
    # ВАЖНО: результат фиксируем в локальной переменной с именем,
    # не совпадающим с параметрами лямбды (иначе затенение).
    stats_cap = (history if history is not None else dict(EMPTY_HISTORY))
    monkeypatch.setattr(insp, "ip_history_stats",
                        lambda ip_arg, hist_arg: stats_cap)
    return watched


def _run(monkeypatch, ip="10.0.0.5", subnet="10.0.0.0/24", known=None,
         history=None, passive_timeout=3, **kwargs):
    return insp.inspect_one_ip(
        ip, subnet,
        known_devices={ip: {"first_seen": "2026-01-01T00:00:00"}}
        if known is None else known,
        history=history if history is not None else [],
        passive_timeout=passive_timeout,
        interface=None, enrich_mode="fast",
        ports_range="1-1024", nmap_args="-T4",
        **kwargs)


# ---------- базовые сценарии ----------
def test_invalid_ip_returns_error(monkeypatch, caplog):
    _stub(monkeypatch)
    caplog.set_level(logging.ERROR, logger="ncheck.inspect")

    result = _run(monkeypatch, ip="не-ipo")

    assert result == {"ip": "не-ipo", "error": "Некорректный IP-адрес"}
    assert "Некорректный IP" in caplog.text


def test_full_happy_path(monkeypatch):
    _stub(
        monkeypatch,
        macs=["AA:BB:CC:DD:EE:FF"],
        ports=[{"port": 80, "service": "http", "product": "nginx",
                "version": "1.25"},
               {"port": 443, "service": "https", "product": "",
                "version": ""},
               {"port": 445, "service": "microsoft-ds", "product": "",
                "version": ""}],
        snmpget=True,
        snmp_data={"sysDescr": "Router OS", "sysName": "r1",
                   "sysLocation": "Этаж 2"},
        impacket=True,
        smb_data={"server_name": "SRV01", "domain": "corp",
                  "os": "Windows Server 2022", "shares": ["C$", "IPC$"]},
        classify=lambda ports, mfr: ("network_device", 0.65),
        history={"appeared": 3, "first_seen": "2026-01-01",
                 "last_seen": "2026-06-01",
                 "macs_seen": ["AA:BB:CC:DD:EE:FF"],
                 "hostnames_seen": ["pc-local"], "conflict_count": 1},
    )

    result = _run(monkeypatch)

    assert result["ip"] == "10.0.0.5"
    assert result["in_subnet"] is True
    assert result["online"] is True
    assert result["conflict"] is False
    assert result["passive_seen"] is True
    assert result["macs"] == ["AA:BB:CC:DD:EE:FF"]
    assert result["profile"]["hostname"] == "pc-local"
    assert len(result["open_ports"]) == 3
    assert result["snmp"]["sysName"] == "r1"
    assert result["smb"]["server_name"] == "SRV01"
    assert result["history_stats"]["appeared"] == 3
    assert result["known_entry"]["first_seen"] == "2026-01-01T00:00:00"
    assert result["timestamp"]


def test_outside_subnet_flagged(monkeypatch, caplog):
    _stub(monkeypatch)
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch, ip="192.168.1.5", subnet="10.0.0.0/24")

    assert result["in_subnet"] is False
    assert "вне подсети" in caplog.text


def test_mac_conflict_detected(monkeypatch, caplog):
    _stub(monkeypatch,
          macs=["AA:AA:AA:AA:AA:AA", "BB:BB:BB:BB:BB:BB"])
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert result["conflict"] is True
    assert len(result["macs"]) == 2
    assert "КОНФЛИКТ" in caplog.text


def test_passive_disabled_by_zero_timeout(monkeypatch):
    watched = _stub(monkeypatch)

    result = _run(monkeypatch, passive_timeout=0)

    assert result["passive_seen"] is False
    assert watched["calls"] == 0


def test_offline_host(monkeypatch, caplog):
    _stub(monkeypatch, macs=[], passive=False)
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert result["online"] is False
    assert "ARP-ответ" in caplog.text


# ---------- цепочка hostname-fallback ----------
def test_hostname_from_windows_dns_in_wsl(monkeypatch):
    _stub(monkeypatch, wsl=True,
          profile={**BASE_PROFILE, "hostname": ""},
          win_resolver=lambda ips: {"10.0.0.5": "win-pc"})

    result = _run(monkeypatch)

    assert result["profile"]["hostname"] == "win-pc"


def test_hostname_falls_through_to_netbios(monkeypatch):
    _stub(monkeypatch, wsl=True,
          profile={**BASE_PROFILE, "hostname": ""},
          win_resolver=lambda ips: {},
          nb_resolver=lambda ips: {"10.0.0.5": "nb-pc"})

    result = _run(monkeypatch)

    assert result["profile"]["hostname"] == "nb-pc"


def test_hostname_falls_through_to_llmnr(monkeypatch):
    _stub(monkeypatch, wsl=True,
          profile={**BASE_PROFILE, "hostname": ""},
          win_resolver=lambda ips: {},
          nb_resolver=lambda ips: {},
          llmnr="llmnr-pc")

    result = _run(monkeypatch)

    assert result["profile"]["hostname"] == "llmnr-pc"


def test_llmnr_not_used_when_hostname_known(monkeypatch):
    calls = []

    def spy_llmnr(ip, timeout=2):
        calls.append(ip)
        return ""

    _stub(monkeypatch, profile={**BASE_PROFILE, "hostname": "уже-задано"})
    monkeypatch.setattr(insp, "llmnr_probe", spy_llmnr)

    result = _run(monkeypatch)

    assert calls == []
    assert result["profile"]["hostname"] == "уже-задано"


def test_no_wsl_skips_windows_and_netbios(monkeypatch):
    win_calls = []
    nb_calls = []

    _stub(monkeypatch, wsl=False,
          profile={**BASE_PROFILE, "hostname": ""},
          llmnr="")
    # Перехватываем резолверы после _stub, чтобы считать вызовы.
    monkeypatch.setattr(
        insp, "resolve_hostnames_via_windows",
        lambda ips: win_calls.append(ips) or {})
    monkeypatch.setattr(
        insp, "resolve_hostnames_via_netbios",
        lambda ips: nb_calls.append(ips) or {})

    result = _run(monkeypatch)

    assert win_calls == []
    assert nb_calls == []
    assert result["profile"]["hostname"] == ""


# ---------- порты и баннеры ----------
def test_without_nmap_ports_skipped(monkeypatch, caplog):
    scanned = []
    _stub(monkeypatch)
    monkeypatch.setattr(insp, "HAS_NMAP", False)
    monkeypatch.setattr(
        insp, "scan_ports",
        lambda *a: scanned.append(a) or [])
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert scanned == []
    assert result["open_ports"] == []
    assert result["banners"] == {}
    assert "nmap не установлен" in caplog.text


def test_no_open_ports_message(monkeypatch, caplog):
    _stub(monkeypatch, ports=[])
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert result["open_ports"] == []
    assert "Открытых портов не обнаружено" in caplog.text


def test_banner_lines_logged(monkeypatch, caplog):
    banners = {
        "http": {80: {"server": "nginx", "title": "Home",
                      "auth_realm": ""}},
        "tls": {},
        "simple": {22: "SSH-2.0-test"},
        "ssdp": {"friendly_name": "Printer"},
        "ttl": 64,
        "os_guess": "Linux/Unix",
    }
    _stub(monkeypatch,
          gather=lambda ip, ports: banners,
          formatted={"http": "80: Server=nginx",
                     "tls": "443: CN=h.local",
                     "simple": "22: SSH-2.0-test",
                     "ssdp": "Name=Printer", "ttl": "64",
                     "os_guess": "Linux/Unix"})
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    text = caplog.text
    assert "HTTP     : 80: Server=nginx" in text
    assert "TLS      : 443: CN=h.local" in text
    assert "Баннеры  : 22: SSH-2.0-test" in text
    assert "SSDP     : Name=Printer" in text
    assert "TTL      : 64 (Linux/Unix)" in text
    assert result["banners"] == banners


# ---------- SNMP / SMB ----------
def test_snmp_skipped_without_snmpget(monkeypatch):
    probed = []
    _stub(monkeypatch, snmpget=False)
    monkeypatch.setattr(
        insp, "snmp_probe", lambda ip: probed.append(ip) or {})

    result = _run(monkeypatch)

    assert probed == []
    assert result["snmp"] is None


def test_snmp_none_response(monkeypatch, caplog):
    _stub(monkeypatch, snmpget=True, snmp_data=None)
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert result["snmp"] is None


def test_smb_requires_445_and_impacket(monkeypatch):
    probed = []
    _stub(monkeypatch, impacket=True,
          ports=[{"port": 80, "service": "http", "product": "",
                  "version": ""}])
    monkeypatch.setattr(
        insp, "smb_probe", lambda ip: probed.append(ip) or {"x": 1})

    result = _run(monkeypatch)

    assert probed == []          # 445 открыт не был
    assert result["smb"] is None


def test_smb_hostname_fallback_from_server_name(monkeypatch):
    _stub(monkeypatch, impacket=True,
          ports=[{"port": 445, "service": "microsoft-ds", "product": "",
                  "version": ""}],
          profile={**BASE_PROFILE, "hostname": ""},
          smb_data={"server_name": "FILESRV", "domain": "", "os": "",
                    "shares": []})

    result = _run(monkeypatch)

    assert result["smb"]["server_name"] == "FILESRV"
    # Имя из SMB подставилось, когда остальные источники молчали.
    assert result["profile"]["hostname"] == "FILESRV"


def test_smb_empty_result_keeps_none(monkeypatch):
    _stub(monkeypatch, impacket=True,
          ports=[{"port": 445, "service": "microsoft-ds", "product": "",
                  "version": ""}],
          smb_data=None)

    result = _run(monkeypatch)

    assert result["smb"] is None


# ---------- классификация и профиль ----------
def test_classification_upgrades_profile(monkeypatch, caplog):
    _stub(monkeypatch,
          classify=lambda ports, mfr: ("printer", 0.9),
          profile={**BASE_PROFILE, "device_type": "", "confidence": None})
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert result["profile"]["device_type"] == "printer"
    assert result["profile"]["confidence"] == 0.9
    assert "Тип (по портам/OUI): printer" in caplog.text


def test_classification_keeps_higher_existing_confidence(monkeypatch):
    _stub(monkeypatch,
          classify=lambda ports, mfr: ("router", 0.4),
          profile={**BASE_PROFILE, "device_type": "switch",
                   "confidence": 0.8})

    result = _run(monkeypatch)

    # Более уверенная существующая оценка сохраняется.
    assert result["profile"]["device_type"] == "switch"
    assert result["profile"]["confidence"] == 0.8


def test_classification_empty_dtype_skipped(monkeypatch, caplog):
    _stub(monkeypatch, classify=lambda ports, mfr: ("", 0.0),
          profile={**BASE_PROFILE, "device_type": "", "confidence": None})
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch)

    assert result["profile"]["device_type"] == ""
    assert "Тип (по портам/OUI)" not in caplog.text


def test_empty_profile_notice(monkeypatch, caplog):
    _stub(monkeypatch,
          profile={"hostname": "", "friendly_name": "", "manufacturer": "",
                   "device_type": "", "model": "", "os": "",
                   "confidence": None},
          macs=[], classify=lambda ports, mfr: ("", 0.0))
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    _run(monkeypatch)

    assert "Профиль пуст" in caplog.text


# ---------- история и реестр ----------
def test_history_absent_notice(monkeypatch, caplog):
    _stub(monkeypatch)
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch, known={}, history=[])

    assert result["history_stats"]["appeared"] == 0
    assert result["known_entry"] is None
    text = caplog.text
    assert "В истории нет записей" in text
    assert "В реестре        : нет" in text


def test_history_present_logs_details(monkeypatch, caplog):
    history = {"appeared": 2, "first_seen": "2026-01-01",
               "last_seen": "2026-05-01",
               "macs_seen": ["AA:BB:CC:DD:EE:FF"],
               "hostnames_seen": ["pc"], "conflict_count": 1}
    _stub(monkeypatch, history=history)
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    result = _run(monkeypatch, history=[{}])

    assert result["history_stats"] == history
    text = caplog.text
    assert "Сканов с этим IP : 2" in text
    assert "Первое появление : 2026-01-01" in text
    assert "Все MAC" in text and "AA:BB:CC:DD:EE:FF" in text
    assert "Все имена" in text and "pc" in text
    assert "Сканов с конфл." in text
    assert "В реестре        : да" in text


# ---------- run_inspect_mode ----------
class _Args(types.SimpleNamespace):
    pass


def _args(tmp_path, with_json=True):
    fields = dict(subnet="10.0.0.0/24", passive_timeout=0, iface=None,
                  enrich_mode="fast", ports="1-1024", nmap_args="-T4",
                  output=str(tmp_path / "report.xlsx"))
    if with_json:
        fields["json"] = str(tmp_path / "report.json")
    return _Args(**fields)


def test_run_inspect_mode_writes_excel_and_json(monkeypatch, tmp_path):
    sheets = []

    def fake_writer(wb, results):
        # Настоящий write_inspect_sheet создаёт лист; без него openpyxl
        # отказывается сохранять книгу («At least one sheet»).
        wb.create_sheet("Инспекция IP")
        sheets.append(results)

    monkeypatch.setattr(insp, "write_inspect_sheet", fake_writer)
    monkeypatch.setattr(
        insp, "inspect_one_ip",
        lambda **kw: {"ip": kw["ip"], "online": True})

    args = _args(tmp_path)
    results = insp.run_inspect_mode(["10.0.0.5", "bad-ip"], args,
                                    known={}, history=[])

    assert [r["ip"] for r in results] == ["10.0.0.5", "bad-ip"]
    assert sheets == [results]
    assert (tmp_path / "report.xlsx").exists()
    saved = json.loads((tmp_path / "report.json").read_text(
        encoding="utf-8"))
    assert saved == results


def test_run_inspect_mode_json_failure_logged(monkeypatch, tmp_path, caplog):
    def fake_writer(wb, results):
        wb.create_sheet("Инспекция IP")

    monkeypatch.setattr(insp, "write_inspect_sheet", fake_writer)
    monkeypatch.setattr(
        insp, "inspect_one_ip", lambda **kw: {"ip": kw["ip"]})
    caplog.set_level(logging.INFO, logger="ncheck.inspect")

    args = _args(tmp_path)
    # Каталог вместо файла — запись JSON обязана провалиться мягко.
    args.json = str(tmp_path)

    results = insp.run_inspect_mode(["10.0.0.5"], args, known={},
                                    history=[])

    assert len(results) == 1
    assert "Ошибка записи JSON" in caplog.text


def test_run_inspect_mode_without_json_attribute(monkeypatch, tmp_path):
    def fake_writer(wb, results):
        wb.create_sheet("Инспекция IP")

    monkeypatch.setattr(insp, "write_inspect_sheet", fake_writer)
    monkeypatch.setattr(
        insp, "inspect_one_ip", lambda **kw: {"ip": kw["ip"]})

    args = _args(tmp_path, with_json=False)

    results = insp.run_inspect_mode(["10.0.0.5"], args, known={},
                                    history=[])

    assert len(results) == 1
    assert not (tmp_path / "report.json").exists()
