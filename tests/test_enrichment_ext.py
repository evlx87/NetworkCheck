#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты обогащения хостов (``ncheck/enrichment.py``).

Все внешние зависимости изолированы моками: hostlens, scapy, сокеты,
subprocess (PowerShell/nmblookup/snmpget), impacket, cryptography и
urllib подменяются. Тесты детерминированы, не требуют сети и не зависят
от ОС разработчика или CI (урок Windows-матрицы: никаких литералов
путей в сравнениях, ``raising=False`` для POSIX-атрибутов).
"""

import asyncio
import datetime
import logging
import os
import socket
import subprocess
import sys
import types

import pytest

from ncheck import enrichment


# ---------- Вспомогательные объекты ----------
def _dev(**overrides):
    """Фейковый результат hostlens.identify."""
    base = {
        "hostname": "pc-local",
        "friendly_name": "Рабочий стол",
        "manufacturer": "Dell",
        "device_type": "windows_pc",
        "model": "OptiPlex 7090",
        "os": "Windows 11",
        "confidence": 0.85,
    }
    base.update(overrides)
    return types.SimpleNamespace(**base)


class _Chain:
    """Сборка пакета scapy через ``/`` (любые слои)."""

    def __truediv__(self, other):
        return self


def _install_fake_scapy(monkeypatch, **attrs):
    mod = types.ModuleType("scapy")
    allm = types.ModuleType("scapy.all")
    for key, value in attrs.items():
        setattr(allm, key, value)
    mod.all = allm
    monkeypatch.setitem(sys.modules, "scapy", mod)
    monkeypatch.setitem(sys.modules, "scapy.all", allm)


# ---------- _run_coroutine ----------
def test_run_coroutine_plain_branch_returns_result():
    assert enrichment._run_coroutine(
        lambda: asyncio.sleep(0, result=7)) == 7


def test_run_coroutine_propagates_error_inside_running_loop():
    async def _boom():
        raise RuntimeError("взрыв в потоке")

    async def _scenario():
        with pytest.raises(RuntimeError, match="взрыв"):
            enrichment._run_coroutine(lambda: _boom())

    asyncio.run(_scenario())


# ---------- _hl_identify / батч ----------
def test_hl_identify_single_passes_mode(monkeypatch):
    seen = {}

    class FakeHostLens:
        async def identify(self, ip, *, mode="normal"):
            seen["ip"] = ip
            seen["mode"] = mode
            return _dev()

    monkeypatch.setattr(enrichment, "_HostLens", FakeHostLens)

    result = enrichment._hl_identify("192.0.2.7", mode="deep")

    assert seen == {"ip": "192.0.2.7", "mode": "deep"}
    assert result.hostname == "pc-local"


def test_hl_identify_batch_empty_short_circuit(monkeypatch):
    called = []
    monkeypatch.setattr(
        enrichment, "_run_coroutine", lambda fn: called.append(fn))

    assert enrichment._hl_identify_batch([]) == {}
    assert called == []


def test_enrich_devices_batch_exception_keeps_profiles(monkeypatch):
    def broken_batch(*args, **kwargs):
        raise RuntimeError("hostlens упал")

    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", True)
    monkeypatch.setattr(enrichment, "_hl_identify_batch", broken_batch)
    monkeypatch.setattr(
        enrichment.socket, "gethostbyaddr",
        lambda ip: ("fallback.local", [], [ip]))

    profiles = enrichment.enrich_devices(
        ["192.0.2.1"], macs_by_ip={}, max_concurrent=2)

    assert set(profiles) == {"192.0.2.1"}
    assert profiles["192.0.2.1"]["hostname"] == "fallback.local"


def test_enrich_devices_default_concurrency_from_settings(monkeypatch):
    seen = {}

    def fake_batch(ips, mode, max_concurrent):
        seen["max_concurrent"] = max_concurrent
        return {ip: None for ip in ips}

    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", True)
    monkeypatch.setattr(enrichment, "_hl_identify_batch", fake_batch)
    monkeypatch.setattr(
        enrichment.settings, "get",
        lambda dotted, default=None: 7)
    monkeypatch.setattr(
        enrichment.socket, "gethostbyaddr",
        lambda ip: (_ for _ in ()).throw(OSError("нет DNS")))

    profiles = enrichment.enrich_devices(["192.0.2.2"], macs_by_ip=None)

    assert seen["max_concurrent"] == 7
    assert profiles["192.0.2.2"]["hostname"] == ""


def test_hl_identify_many_per_host_errors_are_none(monkeypatch):
    class FlakyHostLens:
        async def identify(self, ip, *, mode="normal"):
            if ip.endswith(".9"):
                raise ConnectionError("хост молчит")
            return _dev(hostname=f"host-{ip}")

    monkeypatch.setattr(enrichment, "_HostLens", FlakyHostLens)
    monkeypatch.setattr(
        enrichment.socket, "gethostbyaddr",
        lambda ip: (_ for _ in ()).throw(OSError("нет DNS")))

    results = enrichment._hl_identify_batch(
        ["192.0.2.8", "192.0.2.9"], mode="fast", max_concurrent=2)

    assert results["192.0.2.8"].hostname == "host-192.0.2.8"
    assert results["192.0.2.9"] is None


# ---------- профиль: hostlens/DNS/OUI fallback ----------
def test_apply_hostlens_none_keeps_empty_profile():
    profile = enrichment._empty_profile()

    enrichment._apply_hostlens(profile, None)

    assert profile == enrichment._empty_profile()


def test_apply_hostlens_copies_fields_and_confidence():
    profile = enrichment._empty_profile()

    enrichment._apply_hostlens(profile, _dev(confidence="0.5"))

    assert profile["hostname"] == "pc-local"
    assert profile["device_type"] == "windows_pc"
    assert profile["confidence"] == 0.5


def test_apply_hostlens_missing_attrs_become_empty():
    profile = enrichment._empty_profile()

    enrichment._apply_hostlens(profile, types.SimpleNamespace())

    assert profile["hostname"] == ""
    assert profile["confidence"] is None


def test_apply_dns_fallback_skipped_when_hostname_set(monkeypatch):
    profile = enrichment._empty_profile()
    profile["hostname"] = "уже есть"

    def forbidden(ip):
        raise AssertionError("DNS не должен вызываться")

    monkeypatch.setattr(enrichment.socket, "gethostbyaddr", forbidden)

    enrichment._apply_dns_fallback(profile, "192.0.2.3")

    assert profile["hostname"] == "уже есть"


def test_apply_dns_fallback_sets_and_restores_timeout(monkeypatch):
    profile = enrichment._empty_profile()
    real_before = socket.getdefaulttimeout()
    timeouts = []

    monkeypatch.setattr(
        enrichment.socket, "setdefaulttimeout", timeouts.append)
    monkeypatch.setattr(
        enrichment.settings, "get",
        lambda dotted, default=None: 2.5)
    monkeypatch.setattr(
        enrichment.socket, "gethostbyaddr",
        lambda ip: ("srv.local", [], [ip]))

    enrichment._apply_dns_fallback(profile, "192.0.2.3")

    assert profile["hostname"] == "srv.local"
    assert timeouts[0] == 2.5
    # Глобальный таймаут сокетов восстановлен как был.
    assert timeouts[-1] == real_before


def test_apply_dns_fallback_swallows_errors(monkeypatch):
    profile = enrichment._empty_profile()

    def broken(ip):
        raise OSError("PTR нет")

    monkeypatch.setattr(enrichment.socket, "gethostbyaddr", broken)
    monkeypatch.setattr(enrichment.socket, "setdefaulttimeout",
                        lambda t: None)

    enrichment._apply_dns_fallback(profile, "192.0.2.3")

    assert profile["hostname"] == ""


def test_apply_oui_fallback_guards(monkeypatch):
    looked = []

    class FakeLookup:
        def lookup(self, mac):
            looked.append(mac)
            return "Cisco"

    monkeypatch.setattr(enrichment, "_mac_lookup", FakeLookup())

    # Производитель уже задан — lookup не нужен.
    profile = enrichment._empty_profile()
    profile["manufacturer"] = "Svoи"
    enrichment._apply_oui_fallback(profile, ["AA:BB:CC:DD:EE:FF"])
    assert looked == []

    # Нет MAC-адресов — lookup не нужен.
    profile = enrichment._empty_profile()
    enrichment._apply_oui_fallback(profile, [])
    assert looked == []

    # Библиотека отсутствует — lookup не нужен.
    monkeypatch.setattr(enrichment, "HAS_MAC_VENDOR", False)
    enrichment._apply_oui_fallback(profile, ["AA:BB:CC:DD:EE:FF"])
    assert looked == []

    # Основной путь: производитель заполняется.
    monkeypatch.setattr(enrichment, "HAS_MAC_VENDOR", True)
    profile = enrichment._empty_profile()
    enrichment._apply_oui_fallback(profile, ["aa:bb:cc:dd:ee:ff"])
    assert profile["manufacturer"] == "Cisco"
    assert looked == ["aa:bb:cc:dd:ee:ff"]


def test_apply_oui_fallback_swallows_errors_and_empty(monkeypatch):
    class BrokenLookup:
        def lookup(self, mac):
            raise RuntimeError("база недоступна")

    monkeypatch.setattr(enrichment, "HAS_MAC_VENDOR", True)
    monkeypatch.setattr(enrichment, "_mac_lookup", BrokenLookup())
    profile = enrichment._empty_profile()

    enrichment._apply_oui_fallback(profile, ["AA:BB:CC:DD:EE:FF"])

    assert profile["manufacturer"] == ""

    class EmptyLookup:
        def lookup(self, mac):
            return ""

    monkeypatch.setattr(enrichment, "_mac_lookup", EmptyLookup())
    enrichment._apply_oui_fallback(profile, ["AA:BB:CC:DD:EE:FF"])
    assert profile["manufacturer"] == ""


# ---------- enrich_device ----------
def test_enrich_device_without_hostlens_uses_dns_and_oui(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", False)
    monkeypatch.setattr(
        enrichment.socket, "gethostbyaddr",
        lambda ip: ("cam.local", [], [ip]))
    monkeypatch.setattr(enrichment, "HAS_MAC_VENDOR", True)

    class FakeLookup:
        def lookup(self, mac):
            return "HP Inc."

    monkeypatch.setattr(enrichment, "_mac_lookup", FakeLookup())

    profile = enrichment.enrich_device("192.0.2.4", ["00:11:22:33:44:55"])

    assert profile["hostname"] == "cam.local"
    assert profile["manufacturer"] == "HP Inc."
    assert set(profile) == set(enrichment._empty_profile())


def test_enrich_device_hostlens_error_still_falls_back(monkeypatch):
    def broken_identify(ip, mode="fast"):
        raise RuntimeError("hostlens завис")

    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", True)
    monkeypatch.setattr(enrichment, "_hl_identify", broken_identify)
    monkeypatch.setattr(enrichment, "HAS_MAC_VENDOR", False)
    monkeypatch.setattr(
        enrichment.socket, "gethostbyaddr",
        lambda ip: (_ for _ in ()).throw(OSError("нет DNS")))

    profile = enrichment.enrich_device("192.0.2.5", [])

    assert profile["hostname"] == ""
    assert profile["manufacturer"] == ""


# ---------- _find_powershell ----------
def test_find_powershell_prefers_path_lookup(monkeypatch):
    calls = []

    def fake_which(name):
        calls.append(name)
        return "/usr/lib/pwsh/pwsh.exe" if name == "pwsh.exe" else None

    monkeypatch.setattr(enrichment.shutil, "which", fake_which)

    assert enrichment._find_powershell() == "/usr/lib/pwsh/pwsh.exe"
    assert calls == ["powershell.exe", "pwsh.exe"]


def test_find_powershell_absolute_paths_fallback(monkeypatch):
    def broken_which(name):
        raise OSError("PATH недоступен")

    found = []

    def fake_exists(path):
        found.append(path)
        return path.endswith("v1.0/powershell.exe")

    monkeypatch.setattr(enrichment.shutil, "which", broken_which)
    monkeypatch.setattr(os.path, "exists", fake_exists)

    result = enrichment._find_powershell()

    assert result is not None
    assert result.endswith("powershell.exe")
    assert found  # абсолютные пути перебирались


def test_find_powershell_nothing_found(monkeypatch):
    monkeypatch.setattr(enrichment.shutil, "which", lambda name: None)
    monkeypatch.setattr(os.path, "exists", lambda path: False)

    assert enrichment._find_powershell() is None


# ---------- resolve_hostnames_via_windows ----------
def test_windows_resolver_requires_wsl_and_ips(monkeypatch):
    monkeypatch.setattr(enrichment, "is_wsl", lambda: False)
    assert enrichment.resolve_hostnames_via_windows(["10.0.0.1"]) == {}

    monkeypatch.setattr(enrichment, "is_wsl", lambda: True)
    assert enrichment.resolve_hostnames_via_windows([]) == {}


def test_windows_resolver_missing_powershell_warns_once(monkeypatch, caplog):
    monkeypatch.setattr(enrichment, "is_wsl", lambda: True)
    monkeypatch.setattr(enrichment, "_find_powershell", lambda: None)
    monkeypatch.setattr(enrichment, "_powershell_warned", False)
    caplog.set_level(logging.WARNING, logger="ncheck.enrichment")

    assert enrichment.resolve_hostnames_via_windows(["10.0.0.1"]) == {}
    assert enrichment.resolve_hostnames_via_windows(["10.0.0.1"]) == {}

    warnings = [r.getMessage() for r in caplog.records
                if "PowerShell не найден" in r.getMessage()]
    assert len(warnings) == 1


def test_windows_resolver_parses_json(monkeypatch):
    seen = {}

    def fake_check_output(args, **kwargs):
        seen["args"] = args
        return '{"10.0.0.5": "pc1", "10.0.0.6": "dc1"}\n'

    monkeypatch.setattr(enrichment, "is_wsl", lambda: True)
    monkeypatch.setattr(enrichment, "_find_powershell",
                        lambda: "/fake/powershell.exe")
    monkeypatch.setattr(enrichment.subprocess, "check_output",
                        fake_check_output)

    result = enrichment.resolve_hostnames_via_windows(
        ["10.0.0.5", "10.0.0.6"], timeout=5)

    assert result == {"10.0.0.5": "pc1", "10.0.0.6": "dc1"}
    assert seen["args"][0] == "/fake/powershell.exe"
    assert "-Command" in seen["args"]


@pytest.mark.parametrize("payload,expected", [
    ("{}", {}),                       # пустой ответ PowerShell
    ("[]", {}),                       # не dict
    ("не json", {}),                  # битый JSON -> ветка Exception
])
def test_windows_resolver_bad_payloads(monkeypatch, payload, expected):
    monkeypatch.setattr(enrichment, "is_wsl", lambda: True)
    monkeypatch.setattr(enrichment, "_find_powershell",
                        lambda: "/fake/powershell.exe")
    monkeypatch.setattr(
        enrichment.subprocess, "check_output",
        lambda args, **kwargs: payload)

    assert enrichment.resolve_hostnames_via_windows(["10.0.0.5"]) == expected


def test_windows_resolver_timeout_and_errors(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger="ncheck.enrichment")
    monkeypatch.setattr(enrichment, "is_wsl", lambda: True)
    monkeypatch.setattr(enrichment, "_find_powershell",
                        lambda: "/fake/powershell.exe")

    def timeout_run(args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="powershell", timeout=1)

    monkeypatch.setattr(enrichment.subprocess, "check_output", timeout_run)
    assert enrichment.resolve_hostnames_via_windows(["10.0.0.5"]) == {}
    assert any("таймаут" in r.getMessage() for r in caplog.records)

    def broken(args, **kwargs):
        raise OSError("Windows не отвечает")

    monkeypatch.setattr(enrichment.subprocess, "check_output", broken)
    assert enrichment.resolve_hostnames_via_windows(["10.0.0.5"]) == {}


# ---------- resolve_hostnames_via_netbios ----------
def _nb_run(results_by_ip, calls=None):
    """Фейковый subprocess.run для nmblookup по карте ip -> (rc, stdout)."""
    class _Proc:
        def __init__(self, rc, out):
            self.returncode = rc
            self.stdout = out

    def fake_run(cmd, **kwargs):
        ip = cmd[2]
        if calls is not None:
            calls.append(ip)
        item = results_by_ip.get(ip)
        if isinstance(item, Exception):
            raise item
        rc, out = item
        return _Proc(rc, out)

    return fake_run


def test_netbios_requires_nmblookup_and_ips(monkeypatch):
    monkeypatch.setattr(enrichment.shutil, "which", lambda name: None)
    assert enrichment.resolve_hostnames_via_netbios(["10.0.0.1"]) == {}

    monkeypatch.setattr(enrichment.shutil, "which",
                        lambda name: "/usr/bin/nmblookup")
    assert enrichment.resolve_hostnames_via_netbios([]) == {}


def test_netbios_parses_unique_workstation_records(monkeypatch):
    stdout = (
        "PC1 \t\t<00> -\n"          # уникальная станция — берём
        "PC1 \t\t<20> -\n"          # файл-шеринг — игнор
        "WORKGROUP \t<00> <GROUP>\n"  # группа — игнор
        "10.0.0.7 \t<00>\n"         # имя равно ip — игнор
        "BAD<1F> \t<00>\n"          # имя со «<» — игнор
    )
    monkeypatch.setattr(enrichment.shutil, "which",
                        lambda name: "/usr/bin/nmblookup")
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        _nb_run({"10.0.0.7": (0, stdout)}))

    result = enrichment.resolve_hostnames_via_netbios(
        ["10.0.0.7"], max_workers=1)

    assert result == {"10.0.0.7": "PC1"}


def test_netbios_failures_return_nothing(monkeypatch):
    monkeypatch.setattr(enrichment.shutil, "which",
                        lambda name: "/usr/bin/nmblookup")
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        _nb_run({
            "10.0.0.8": (1, ""),                    # ненулевой код
            "10.0.0.9": OSError("nmblookup пропал"),  # исключение
            "10.0.0.10": (0, "мусор без типов\n"),
        }))

    result = enrichment.resolve_hostnames_via_netbios(
        ["10.0.0.8", "10.0.0.9", "10.0.0.10"], max_workers=2)

    assert result == {}


def test_netbios_default_workers_from_settings(monkeypatch):
    seen = {}

    def fake_get(dotted, default=None):
        seen["workers"] = default
        return 4

    monkeypatch.setattr(enrichment.shutil, "which",
                        lambda name: "/usr/bin/nmblookup")
    monkeypatch.setattr(enrichment.settings, "get", fake_get)
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        _nb_run({"10.0.0.5": (0, "PC1 \t<00>\n")}))

    result = enrichment.resolve_hostnames_via_netbios(["10.0.0.5"])

    assert result == {"10.0.0.5": "PC1"}


# ---------- llmnr_probe ----------
def test_llmnr_requires_scapy(monkeypatch):
    monkeypatch.setitem(sys.modules, "scapy", None)
    monkeypatch.setitem(sys.modules, "scapy.all", None)

    assert enrichment.llmnr_probe("10.0.0.5") == ""


def test_llmnr_extracts_ptr_answer(monkeypatch):
    class _Answer:
        type = 12
        rdata = "printer.local."

    class _DnsLayer:
        ancount = 1
        an = [_Answer()]

    class _Packet:
        def __getitem__(self, layer):
            return _DnsLayer()

    _install_fake_scapy(
        monkeypatch,
        IP=lambda **kw: _Chain(),
        UDP=lambda **kw: _Chain(),
        DNS=lambda **kw: _Chain(),
        DNSQR=lambda **kw: _Chain(),
        send=lambda pkt, verbose=False: None,
        sniff=lambda **kw: [_Packet()],
    )

    assert enrichment.llmnr_probe("10.0.0.5", timeout=0.5) == "printer.local"


def test_llmnr_ignores_non_ptr_answers(monkeypatch):
    class _Answer:
        type = 1  # A-запись, не PTR

        rdata = "10.0.0.5"

    class _DnsLayer:
        ancount = 1
        an = [_Answer()]

    class _Packet:
        def __getitem__(self, layer):
            return _DnsLayer()

    _install_fake_scapy(
        monkeypatch,
        IP=lambda **kw: _Chain(),
        UDP=lambda **kw: _Chain(),
        DNS=lambda **kw: _Chain(),
        DNSQR=lambda **kw: _Chain(),
        send=lambda pkt, verbose=False: None,
        sniff=lambda **kw: [_Packet()],
    )

    assert enrichment.llmnr_probe("10.0.0.5", timeout=0.5) == ""


def test_llmnr_send_failure_is_quiet(monkeypatch):
    def broken_send(pkt, verbose=False):
        raise OSError("multicast недоступен")

    _install_fake_scapy(
        monkeypatch,
        IP=lambda **kw: _Chain(),
        UDP=lambda **kw: _Chain(),
        DNS=lambda **kw: _Chain(),
        DNSQR=lambda **kw: _Chain(),
        send=broken_send,
        sniff=lambda **kw: [],
    )

    assert enrichment.llmnr_probe("10.0.0.5", timeout=0.5) == ""


# ---------- баннеры: HTTP/TLS/simple ----------
class _FakeHTTPSocket:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        if self.chunks:
            item = self.chunks.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return b""


def _patch_create_connection(monkeypatch, fake_sock):
    monkeypatch.setattr(
        enrichment.socket, "create_connection",
        lambda addr, timeout=None: fake_sock)


def test_grab_http_info_parses_headers_and_title(monkeypatch):
    response = (
        b"HTTP/1.0 200 OK\r\n"
        b"Server: nginx/1.25.3\r\n"
        b'X-Custom: skip\r\n'
        b'WWW-Authenticate: Basic realm="Admin"\r\n'
        b"\r\n"
        b"<html><head><TITLE>\r\n   My   Page \n</TITLE></head></html>"
    )
    fake = _FakeHTTPSocket([response, b""])
    _patch_create_connection(monkeypatch, fake)

    info = enrichment.grab_http_info("192.0.2.10", 80)

    assert info["server"] == "nginx/1.25.3"
    assert info["auth_realm"] == 'Basic realm="Admin"'
    assert info["title"] == "My Page"
    assert fake.sent.startswith(b"GET / HTTP/1.0")


def test_grab_http_info_recv_timeout_breaks_loop(monkeypatch):
    fake = _FakeHTTPSocket([socket.timeout(), b"Server: apache\r\n\r\n"])
    _patch_create_connection(monkeypatch, fake)

    info = enrichment.grab_http_info("192.0.2.10", 8080)

    # Таймаут прервал чтение до заголовков — всё пусто.
    assert info == {"server": "", "title": "", "auth_realm": ""}


def test_grab_http_info_connection_error_is_quiet(monkeypatch):
    def refused(addr, timeout=None):
        raise ConnectionRefusedError("порт закрыт")

    monkeypatch.setattr(enrichment.socket, "create_connection", refused)

    assert enrichment.grab_http_info("192.0.2.10", 80) == {
        "server": "", "title": "", "auth_realm": ""}


def test_grab_banner_simple_reads_and_truncates(monkeypatch):
    banner = ("SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n" + "x" * 500)

    class _BannerSock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def recv(self, size):
            return banner.encode()

    _patch_create_connection(monkeypatch, _BannerSock())

    result = enrichment.grab_banner_simple("192.0.2.11", 22)

    assert result.startswith("SSH-2.0-OpenSSH_9.6p1")
    assert len(result) <= 200


def test_grab_banner_simple_error_is_empty(monkeypatch):
    def refused(addr, timeout=None):
        raise OSError("нет соединения")

    monkeypatch.setattr(enrichment.socket, "create_connection", refused)

    assert enrichment.grab_banner_simple("192.0.2.11", 22) == ""


# ---------- TLS с фейковым cryptography ----------
class _FakeTLSSocket:
    def __init__(self, der):
        self.der = der

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getpeercert(self, binary_form=True):
        return self.der


def _patch_tls(monkeypatch, der):
    class _FakeCtx:
        check_hostname = True
        verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            return _FakeTLSSocket(der)

    monkeypatch.setattr(
        enrichment.ssl, "create_default_context", lambda: _FakeCtx())
    # create_connection обязан вернуть контекст-менеджер (используется
    # в ``with ... as sock``); сам сокет в wrap_socket не смотрят.
    monkeypatch.setattr(
        enrichment.socket, "create_connection",
        lambda addr, timeout=None: _FakeTLSSocket(None))


def _install_fake_cryptography(monkeypatch, cert):
    crypt = types.ModuleType("cryptography")
    x509mod = types.ModuleType("cryptography.x509")
    oidmod = types.ModuleType("cryptography.x509.oid")

    class NameOID:
        COMMON_NAME = "CN"

    oidmod.NameOID = NameOID
    x509mod.load_der_x509_certificate = lambda der: cert
    x509mod.SubjectAlternativeName = type("SubjectAlternativeName", (), {})
    x509mod.DNSName = type("DNSName", (), {})
    crypt.x509 = x509mod

    monkeypatch.setitem(sys.modules, "cryptography", crypt)
    monkeypatch.setitem(sys.modules, "cryptography.x509", x509mod)
    monkeypatch.setitem(sys.modules, "cryptography.x509.oid", oidmod)


def _fake_cert(subject_cn="router.local", issuer_cn="Internal CA",
               san_ok=True, not_after=None):
    class _Name:
        def __init__(self, cn):
            self.cn = cn

        def get_attributes_for_oid(self, oid):
            if self.cn is None:
                return []
            return [types.SimpleNamespace(value=self.cn)]

    class _Extensions:
        def get_extension_for_class(self, cls):
            if not san_ok:
                raise KeyError("расширение отсутствует")
            value = types.SimpleNamespace(
                get_values_for_type=lambda t: [
                    "router.local", "www.router.local", "c", "d", "e"])
            return types.SimpleNamespace(value=value)

    return types.SimpleNamespace(
        subject=_Name(subject_cn),
        issuer=_Name(issuer_cn),
        not_valid_after_utc=None,
        not_valid_after=not_after or datetime.datetime(
            2027, 12, 31, 23, 59, 59),
        extensions=_Extensions(),
    )


def test_grab_tls_no_certificate_is_empty(monkeypatch):
    _patch_tls(monkeypatch, b"")

    info = enrichment.grab_tls_info("192.0.2.12", 443)

    assert info == {"subject": "", "issuer": "", "san": [], "not_after": ""}


def test_grab_tls_parses_certificate(monkeypatch):
    _patch_tls(monkeypatch, b"DER-FAKE")
    _install_fake_cryptography(monkeypatch, _fake_cert())

    info = enrichment.grab_tls_info("192.0.2.12", 443)

    assert info["subject"] == "router.local"
    assert info["issuer"] == "Internal CA"
    assert info["not_after"] == "2027-12-31 23:59:59"
    # SAN обрезается до первых трёх значений на уровне форматтера,
    # но хранится полным.
    assert info["san"] == [
        "router.local", "www.router.local", "c", "d", "e"]


def test_grab_tls_missing_names_and_san(monkeypatch):
    _patch_tls(monkeypatch, b"DER-FAKE")
    _install_fake_cryptography(
        monkeypatch,
        _fake_cert(subject_cn=None, issuer_cn=None, san_ok=False))

    info = enrichment.grab_tls_info("192.0.2.12", 8443)

    assert info["subject"] == ""
    assert info["issuer"] == ""
    assert info["san"] == []
    assert info["not_after"] == "2027-12-31 23:59:59"


def test_grab_tls_connection_error_is_quiet(monkeypatch):
    def refused(addr, timeout=None):
        raise ConnectionRefusedError("TLS нет")

    monkeypatch.setattr(enrichment.socket, "create_connection", refused)

    assert enrichment.grab_tls_info("192.0.2.12", 443) == {
        "subject": "", "issuer": "", "san": [], "not_after": ""}


# ---------- SSDP ----------
class _FakeUDPSocket:
    response = b""
    error = None

    def __init__(self, family, type):
        self.sent = None

    def settimeout(self, value):
        pass

    def sendto(self, msg, addr):
        if self.error:
            raise self.error
        self.sent = msg

    def recvfrom(self, size):
        if self.error:
            raise self.error
        return self.response, ("192.0.2.20", 1900)

    def close(self):
        pass


def _patch_ssdp_socket(monkeypatch, response, error=None):
    def fake_socket(family, type):
        sock = _FakeUDPSocket(family, type)
        sock.response = response
        sock.error = error
        return sock

    monkeypatch.setattr(enrichment.socket, "socket", fake_socket)


def _install_fake_urllib(monkeypatch, xml, calls):
    import urllib

    ur = types.ModuleType("urllib.request")

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            return xml.encode("utf-8")

    def urlopen(url, timeout=None):
        calls.append(url)
        return _Resp()

    ur.urlopen = urlopen
    # ``import urllib.request`` биндит имя urllib и обращается к атрибуту
    # подпакета, поэтому ставим и в sys.modules, и на пакет-родитель.
    monkeypatch.setattr(urllib, "request", ur, raising=False)
    monkeypatch.setitem(sys.modules, "urllib.request", ur)


_SSDP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"ST: upnp:rootdevice\r\n"
    b"SERVER: LibreUPnP/2.3\r\n"
    b"LOCATION: http://192.0.2.20:80/device.xml\r\n"
    b"\r\n"
)

_SSDP_XML = (
    "<root>"
    "<modelName>LaserJet 4100</modelName>"
    "<friendlyName>Принтер этажа</friendlyName>"
    "<manufacturer>HP</manufacturer>"
    "<serialNumber>SN123456</serialNumber>"
    "<UDN>uuid:ABCDEF</UDN>"
    "</root>"
)


def test_grab_ssdp_parses_headers_and_xml(monkeypatch):
    _patch_ssdp_socket(monkeypatch, _SSDP_RESPONSE)
    calls = []
    _install_fake_urllib(monkeypatch, _SSDP_XML, calls)

    result = enrichment.grab_ssdp("192.0.2.20")

    assert result["server"] == "LibreUPnP/2.3"
    assert result["st"] == "upnp:rootdevice"
    assert result["model"] == "LaserJet 4100"
    assert result["friendly_name"] == "Принтер этажа"
    assert result["manufacturer"] == "HP"
    assert result["serial"] == "SN123456"
    assert result["udn"] == "uuid:ABCDEF"
    assert calls == ["http://192.0.2.20:80/device.xml"]


def test_grab_ssdp_without_location_skips_fetch(monkeypatch):
    _patch_ssdp_socket(monkeypatch, b"HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n")
    calls = []
    _install_fake_urllib(monkeypatch, "<root/>", calls)

    result = enrichment.grab_ssdp("192.0.2.20")

    assert result["st"] == "ssdp:all"
    assert result["location"] == ""
    assert calls == []


def test_grab_ssdp_send_error_returns_defaults(monkeypatch):
    _patch_ssdp_socket(monkeypatch, b"", error=OSError("multicast блокирован"))

    result = enrichment.grab_ssdp("192.0.2.20")

    assert result["server"] == ""
    assert result["location"] == ""


def test_grab_ssdp_unreachable_location_is_quiet(monkeypatch):
    _patch_ssdp_socket(
        monkeypatch,
        b"HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.20/x.xml\r\n\r\n")

    def broken_urlopen(url, timeout=None):
        raise OSError("устройство не отвечает")

    import urllib

    ur = types.ModuleType("urllib.request")
    ur.urlopen = broken_urlopen
    monkeypatch.setattr(urllib, "request", ur, raising=False)
    monkeypatch.setitem(sys.modules, "urllib.request", ur)

    result = enrichment.grab_ssdp("192.0.2.20")

    assert result["location"] == "http://192.0.2.20/x.xml"
    assert result["model"] == ""


# ---------- TTL ----------
def test_ping_ttl_extracts_ttl(monkeypatch):
    class _Reply:
        def haslayer(self, layer):
            return True

        def __getitem__(self, layer):
            return types.SimpleNamespace(ttl=64)

    _install_fake_scapy(
        monkeypatch,
        IP=lambda **kw: _Chain(),
        ICMP=lambda **kw: _Chain(),
        sr1=lambda pkt, timeout=None, verbose=False: _Reply(),
    )

    assert enrichment.ping_ttl("192.0.2.30") == 64


def test_ping_ttl_no_reply_or_error(monkeypatch):
    _install_fake_scapy(
        monkeypatch,
        IP=lambda **kw: _Chain(),
        ICMP=lambda **kw: _Chain(),
        sr1=lambda pkt, timeout=None, verbose=False: None,
    )
    assert enrichment.ping_ttl("192.0.2.30") is None

    def broken_sr1(pkt, timeout=None, verbose=False):
        raise OSError("raw-сокеты запрещены")

    monkeypatch.setattr(sys.modules["scapy.all"], "sr1", broken_sr1)
    assert enrichment.ping_ttl("192.0.2.30") is None


@pytest.mark.parametrize("ttl,expected", [
    (None, ""),
    (0, "Linux/Unix"),
    (64, "Linux/Unix"),
    (65, "Windows"),
    (128, "Windows"),
    (129, "Network device / Unix"),
    (255, "Network device / Unix"),
    (256, ""),
])
def test_ttl_to_os_boundaries(ttl, expected):
    assert enrichment.ttl_to_os(ttl) == expected


# ---------- gather_banners ----------
def test_gather_banners_routes_ports_and_guesses_os(monkeypatch):
    calls = {"http": [], "tls": [], "simple": []}

    def fake_http(ip, port, timeout):
        calls["http"].append(port)
        return {"server": "nginx", "title": "", "auth_realm": ""}

    def fake_tls(ip, port, timeout):
        calls["tls"].append(port)
        return {"subject": "", "issuer": "", "san": [], "not_after": ""}

    def fake_simple(ip, port, timeout):
        calls["simple"].append(port)
        return "SSH-2.0-test"

    monkeypatch.setattr(enrichment, "grab_http_info", fake_http)
    monkeypatch.setattr(enrichment, "grab_tls_info", fake_tls)
    monkeypatch.setattr(enrichment, "grab_banner_simple", fake_simple)
    monkeypatch.setattr(
        enrichment, "grab_ssdp",
        lambda ip, timeout=2: {"server": "", "location": "", "st": "",
                               "model": "", "friendly_name": "",
                               "manufacturer": "", "serial": "", "udn": ""})
    monkeypatch.setattr(enrichment, "ping_ttl", lambda ip, timeout=1.0: 128)

    banners = enrichment.gather_banners(
        "192.0.2.40",
        [{"port": 80}, {"port": 8080}, {"port": 443}, {"port": 22},
         {"port": 9999}, "мусор"])

    assert calls["http"] == [80, 8080]
    assert calls["tls"] == [443]
    assert calls["simple"] == [22]
    # Пустой TLS-ответ не сохраняют; пустой SSDP тоже.
    assert banners["tls"] == {}
    assert banners["ssdp"] is None
    assert banners["http"] == {
        80: {"server": "nginx", "title": "", "auth_realm": ""},
        8080: {"server": "nginx", "title": "", "auth_realm": ""},
    }
    assert banners["simple"] == {22: "SSH-2.0-test"}
    assert banners["ttl"] == 128
    assert banners["os_guess"] == "Windows"


def test_gather_banners_survives_source_failures(monkeypatch):
    # HTTP/TLS/simple-источники сами глотают свои ошибки и возвращают
    # пустые структуры; падающими делаем только обёрнутые в try ветки
    # (SSDP и TTL) —gather_banners обязан пережить их обе.
    def boom(*args, **kwargs):
        raise RuntimeError("источник упал")

    def empty_http(ip, port, timeout):
        return {"server": "", "title": "", "auth_realm": ""}

    monkeypatch.setattr(enrichment, "grab_http_info", empty_http)
    monkeypatch.setattr(
        enrichment, "grab_tls_info",
        lambda ip, port, timeout: {"subject": "", "issuer": "",
                                   "san": [], "not_after": ""})
    monkeypatch.setattr(enrichment, "grab_banner_simple",
                        lambda ip, port, timeout: "")
    monkeypatch.setattr(enrichment, "grab_ssdp", boom)
    monkeypatch.setattr(enrichment, "ping_ttl", boom)

    banners = enrichment.gather_banners("192.0.2.40", [{"port": 80}])

    assert banners == {"http": {}, "tls": {}, "ssh": {}, "simple": {},
                       "ssdp": None, "ttl": None, "os_guess": ""}


# ---------- форматтеры Excel ----------
def test_format_banners_empty_contract():
    assert enrichment.format_banners_for_excel({}) == {
        "http": "", "tls": "", "ssh": "", "simple": "",
        "ssdp": "", "ttl": "", "os_guess": ""}


def test_format_banners_realistic_assembly():
    banners = {
        "http": {80: {"server": "nginx", "title": "Home",
                      "auth_realm": "Basic realm=" + "R" * 100}},
        "tls": {443: {"subject": "h.local", "issuer": "CA",
                      "san": ["a", "b", "c", "d", "e"],
                      "not_after": "Dec 31 23:59:59 2027 GMT"}},
        "simple": {22: "SSH-2.0-x\r\nвторая строка " + "y" * 200},
        "ssdp": {"friendly_name": "Принтер", "model": "LJ4100",
                 "manufacturer": "HP", "server": "LibreUPnP",
                 "serial": "SN1", "location": "http://h/x.xml"},
        "ttl": 64,
        "os_guess": "Linux/Unix",
    }

    out = enrichment.format_banners_for_excel(banners)

    assert "Server=nginx" in out["http"]
    assert "Title=Home" in out["http"]
    # Realm обрезается до 60 символов ("Basic realm=" — 12 символов).
    assert "Auth=Basic realm=" + "R" * 48 in out["http"]
    assert "Auth=Basic realm=" + "R" * 49 not in out["http"]
    assert "CN=h.local" in out["tls"]
    assert "SAN=a,b,c" in out["tls"]
    assert "до Dec 31 23:59:59 2027 GMT" in out["tls"]
    assert "\r" not in out["simple"] and "\n" not in out["simple"]
    assert len(out["simple"].split(": ", 1)[1]) <= 100
    for label in ("Name=Принтер", "Model=LJ4100", "Mfr=HP",
                  "Server=LibreUPnP", "SN=SN1", "Location=http://h/x.xml"):
        assert label in out["ssdp"]
    assert out["ttl"] == "64"
    assert out["os_guess"] == "Linux/Unix"


def test_format_banners_without_optional_blocks():
    banners = {"http": {}, "tls": {}, "simple": {},
               "ssdp": None, "ttl": None, "os_guess": ""}

    out = enrichment.format_banners_for_excel(banners)

    assert out["http"] == ""
    assert out["tls"] == ""
    assert out["simple"] == ""
    assert out["ssdp"] == ""
    assert out["ttl"] == ""


def test_format_snmp_for_excel():
    assert enrichment.format_snmp_for_excel(None) == ""
    assert enrichment.format_snmp_for_excel({}) == ""

    line = enrichment.format_snmp_for_excel({
        "sysDescr": "D" * 150, "sysName": "r1",
        "sysLocation": "L" * 80, "sysObjectID": ".1.2.3",
    })

    assert line.startswith("Descr: " + "D" * 100)
    assert "Name: r1" in line
    assert "Loc: " + "L" * 60 in line
    assert "OID: .1.2.3" in line


def test_format_smb_for_excel():
    assert enrichment.format_smb_for_excel(None) == ""
    assert enrichment.format_smb_for_excel({}) == ""

    shares = [f"share{i}" for i in range(8)]
    line = enrichment.format_smb_for_excel({
        "server_name": "SRV01", "domain": "corp",
        "os": "W" * 80, "shares": shares,
    })

    assert "NetBIOS: SRV01" in line
    assert "Domain: corp" in line
    assert "OS: " + "W" * 60 in line
    # Показываются первые 5 шар + счётчик остатка.
    assert "share4 (+3)" in line


# ---------- SNMP ----------
def test_snmp_probe_requires_snmpget(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_SNMPGET", False)
    called = []
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        lambda *a, **kw: called.append(a))

    assert enrichment.snmp_probe("192.0.2.50") is None
    assert called == []


def _snmp_run(stdout_by_community, calls=None):
    class _Proc:
        def __init__(self, rc, out):
            self.returncode = rc
            self.stdout = out

    def fake_run(cmd, **kwargs):
        community = next(a for a in cmd if a.startswith("-c"))[2:]
        if calls is not None:
            calls.append(community)
        item = stdout_by_community.get(community)
        if isinstance(item, Exception):
            raise item
        rc, out = item
        return _Proc(rc, out)

    return fake_run


_SNMP_STDOUT = (
    '.1.3.6.1.2.1.1.5.0 = STRING: "router1"\n'
    ".1.3.6.1.2.1.1.1.0 = Hex-STRING: 54 65 73 74 20\n"
    "мусорная строка без разделителя\n"
    ".9.9.9.9 = OID: что-то-неизвестное\n"
    ".1.3.6.1.2.1.1.6.0 = No Such Object available on this agent\n"
    ".1.3.6.1.2.1.1.3.0 = Timeticks: (12345) 0:20:34.50\n"
)


def test_snmp_probe_tries_communities_in_order(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_SNMPGET", True)
    calls = []
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        _snmp_run({"public": (1, ""), "private": (0, _SNMP_STDOUT)}, calls))

    result = enrichment.snmp_probe(
        "192.0.2.50", communities=("public", "private", ""))

    assert result is not None
    assert result["community"] == "private"
    assert result["sysName"] == "router1"          # кавычки сняты
    assert result["sysDescr"] == "54 65 73 74 20"  # Hex-STRING очищен
    assert result["sysUpTime"] == "(12345) 0:20:34.50"
    # Неизвестный OID пропущен, No Such Object отброшен.
    assert "sysObjectID" not in result
    assert "sysLocation" not in result
    # Пустой community не опрашивается вовсе.
    assert calls == ["public", "private"]


def test_snmp_probe_no_data_returns_none(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_SNMPGET", True)
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        _snmp_run({"public": (0, "пусто\n")}))

    assert enrichment.snmp_probe("192.0.2.50", communities=("public",)) is None


def test_snmp_probe_subprocess_exception_returns_none(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_SNMPGET", True)
    monkeypatch.setattr(
        enrichment.subprocess, "run",
        _snmp_run({"public": subprocess.TimeoutExpired(cmd="s", timeout=1)}))

    assert enrichment.snmp_probe(
        "192.0.2.50", communities=("public",)) is None


# ---------- SMB ----------
def test_smb_probe_requires_impacket(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_IMPACKET", False)

    assert enrichment.smb_probe("192.0.2.60") is None


class _FakeSMBConnection:
    instances = []

    def __init__(self, name, ip, sess_port=None, timeout=None):
        self.name = name
        self.ip = ip
        self.logged_off = False
        _FakeSMBConnection.instances.append(self)

    def getServerName(self):
        return " SRV01 "

    def getServerDomain(self):
        return ""

    def getServerOS(self):
        raise RuntimeError("ОС недоступна анонимно")

    def listShares(self):
        return [
            {"shi1_netname": b"C$\x00\x00", "shi1_remark": b"System\x00"},
            {"shi1_netname": "IPC$"},
            {"shi1_netname": "\x00\x00"},  # пустое имя — пропускается
        ]

    def logoff(self):
        self.logged_off = True


def test_smb_probe_collects_server_info(monkeypatch):
    _FakeSMBConnection.instances.clear()
    monkeypatch.setattr(enrichment, "HAS_IMPACKET", True)
    monkeypatch.setattr(enrichment, "_SMBConnection", _FakeSMBConnection)

    result = enrichment.smb_probe("192.0.2.60")

    assert result["server_name"] == "SRV01"
    assert "domain" not in result      # пустое значение не сохраняется
    assert "os" not in result          # исключение глотается
    assert result["shares"] == ["C$ (System)", "IPC$"]
    conn = _FakeSMBConnection.instances[0]
    assert conn.logged_off is True     # сессия закрыта


def test_smb_probe_empty_result_is_none(monkeypatch):
    class SilentConnection(_FakeSMBConnection):
        def getServerName(self):
            return ""

        def getServerDomain(self):
            return ""

        def getServerOS(self):
            return ""

        def listShares(self):
            return []

    monkeypatch.setattr(enrichment, "HAS_IMPACKET", True)
    monkeypatch.setattr(enrichment, "_SMBConnection", SilentConnection)

    assert enrichment.smb_probe("192.0.2.60") is None


def test_smb_probe_connection_failure_is_none(monkeypatch):
    class BrokenConnection:
        def __init__(self, *args, **kwargs):
            raise OSError("порт 445 закрыт")

    monkeypatch.setattr(enrichment, "HAS_IMPACKET", True)
    monkeypatch.setattr(enrichment, "_SMBConnection", BrokenConnection)

    assert enrichment.smb_probe("192.0.2.60") is None


def test_smb_probe_shares_limit_and_logoff_errors(monkeypatch):
    class ManySharesConnection(_FakeSMBConnection):
        def listShares(self):
            return [{"shi1_netname": f"s{i}\x00"} for i in range(20)]

        def logoff(self):
            raise OSError("logoff не прошёл")

    monkeypatch.setattr(enrichment, "HAS_IMPACKET", True)
    monkeypatch.setattr(enrichment, "_SMBConnection", ManySharesConnection)

    result = enrichment.smb_probe("192.0.2.60")

    assert len(result["shares"]) == 15
    assert result["shares"][0] == "s0"
