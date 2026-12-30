#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Покрытие непокрытых веток ncheck/enrichment.py (test_cov_enrichment.py).

Все тесты офлайн и детерминированы: внешние границы (socket, ssl,
subprocess, scapy, impacket, hostlens, mac_vendor_lookup, cryptography)
мокаются через monkeypatch/unittest.mock. Reload-тесты опциональных
зависимостей вручную восстанавливают состояние модуля после
``importlib.reload`` (флаги HAS_* и приватные имена сохраняются ДО reload
и присваиваются обратно ПОСЛЕ; второй reload с нормальными импортами не
выполняется никогда).
"""

import builtins
import datetime
import importlib
import logging
import subprocess
import sys
import types
from unittest import mock

import pytest

from ncheck import enrichment

LOG = "ncheck.enrichment"

_FLAG_NAMES = (
    "HAS_HOSTLENS", "_HostLens",
    "HAS_MAC_VENDOR", "_mac_lookup",
    "HAS_IMPACKET", "_SMBConnection",
)


def _save_flags():
    """Сохраняет состояние опциональных зависимостей модуля до reload."""
    return {name: getattr(enrichment, name) for name in _FLAG_NAMES}


def _restore_flags(saved):
    """Возвращает состояние модуля к значениям, снятым до reload."""
    for name, value in saved.items():
        setattr(enrichment, name, value)


def _block_imports(monkeypatch, blocked_roots):
    """Временно блокирует импорт модулей с указанными корнями."""
    real_import = builtins.__import__

    def wrapper(name, globals=None, locals=None, fromlist=(), level=0):
        if name.split(".")[0] in blocked_roots:
            raise ModuleNotFoundError(f"No module named {name!r}")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", wrapper)


def _fake_mac_vendor_module(monkeypatch, ctor_raises=False,
                            lookup_raises=False):
    """Подменяет sys.modules["mac_vendor_lookup"] управляемой заглушкой."""
    mod = types.ModuleType("mac_vendor_lookup")

    class MacLookup:
        def __init__(self):
            if ctor_raises:
                raise RuntimeError("конструктор MacLookup упал")

        def lookup(self, mac):
            if lookup_raises:
                raise RuntimeError("lookup MacLookup упал")
            return ""

    mod.MacLookup = MacLookup
    monkeypatch.setitem(sys.modules, "mac_vendor_lookup", mod)
    return mod


def _debug_messages(caplog):
    """Сообщения уровня DEBUG из записей caplog (после форматирования)."""
    return [
        rec.getMessage()
        for rec in caplog.records
        if rec.levelno == logging.DEBUG
    ]


# ---------- 1. Module-level fallbacks: 47-49, 126-131, 136-138 ----------

def test_all_optional_deps_missing_sets_flags_off(monkeypatch):
    """hostlens/impacket заблокированы, MacLookup-конструктор бросает.

    Покрывает: except импорта hostlens (47-49), внешний except блока
    mac_vendor_lookup (129-131) и except импорта impacket (136-138).
    """
    saved = _save_flags()
    try:
        _fake_mac_vendor_module(monkeypatch, ctor_raises=True)
        _block_imports(monkeypatch, {"hostlens", "impacket"})
        importlib.reload(enrichment)
        assert enrichment.HAS_HOSTLENS is False
        assert enrichment._HostLens is None
        assert enrichment.HAS_MAC_VENDOR is False
        assert enrichment._mac_lookup is None
        assert enrichment.HAS_IMPACKET is False
        assert enrichment._SMBConnection is None
    finally:
        _restore_flags(saved)


def test_mac_lookup_probe_exception_is_swallowed(monkeypatch):
    """Импорт mac_vendor_lookup проходит, но lookup бросает → pass.

    Покрывает 126-127 (try/except вокруг пробного lookup) при
    HAS_MAC_VENDOR=True. Второй reload с реальными импортами не делают:
    состояние восстанавливается вручную.
    """
    saved = _save_flags()
    try:
        _fake_mac_vendor_module(monkeypatch, lookup_raises=True)
        importlib.reload(enrichment)
        assert enrichment.HAS_MAC_VENDOR is True
        assert enrichment._mac_lookup is not None
    finally:
        _restore_flags(saved)


# ---------- 2. enrich_device / enrich_devices: 227, 269 ----------

class _FakeHLDevice:
    """Результат hostlens.identify для _apply_hostlens."""

    hostname = "pc-cov"
    friendly_name = ""
    manufacturer = ""
    device_type = "PC"
    model = ""
    os = ""
    confidence = 0.9


def test_enrich_device_single_hostlens_profile(monkeypatch, caplog):
    """Одиночный enrich_device: hostlens заполнил профиль + debug-запись."""
    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", True)
    monkeypatch.setattr(
        enrichment, "_hl_identify", lambda ip, mode="fast": _FakeHLDevice()
    )
    # DNS/OUI fallback исключаем, чтобы не трогать сеть.
    monkeypatch.setattr(
        enrichment, "_apply_dns_fallback", lambda profile, ip: None
    )
    monkeypatch.setattr(
        enrichment, "_apply_oui_fallback", lambda profile, macs: None
    )
    with caplog.at_level(logging.DEBUG, logger=LOG):
        profile = enrichment.enrich_device("192.0.2.5", [])
    assert profile["hostname"] == "pc-cov"
    assert profile["device_type"] == "PC"
    assert profile["confidence"] == 0.9
    msgs = _debug_messages(caplog)
    assert any("hostlens применил профиль" in m for m in msgs)


def test_enrich_devices_batch_without_hostlens(monkeypatch, caplog):
    """Батч при HAS_HOSTLENS=False → debug о DNS/OUI-обогащении (269)."""
    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", False)
    monkeypatch.setattr(
        enrichment, "_apply_dns_fallback", lambda profile, ip: None
    )
    monkeypatch.setattr(
        enrichment, "_apply_oui_fallback", lambda profile, macs: None
    )
    with caplog.at_level(logging.DEBUG, logger=LOG):
        profiles = enrichment.enrich_devices(["192.0.2.6"])
    assert set(profiles) == {"192.0.2.6"}
    msgs = _debug_messages(caplog)
    assert any("батч-обогащение через DNS/OUI" in m for m in msgs)


# ---------- 3. NetBIOS: 393, 413-414 ----------

def test_netbios_skips_short_lines(monkeypatch):
    """Строка stdout с <2 полями пропускается (continue, 393)."""
    stdout = (
        "SOLOWORD\n"
        "NAME <00> - PC1\n"
        "GRP <00> <GROUP>\n"
        "HOST <20> - y\n"
    )
    proc = subprocess.CompletedProcess(
        ["nmblookup"], 0, stdout=stdout, stderr=""
    )
    with mock.patch("shutil.which", return_value="/usr/bin/nmblookup"), \
            mock.patch("subprocess.run", return_value=proc):
        result = enrichment.resolve_hostnames_via_netbios(
            ["192.0.2.7"], max_workers=1
        )
    # В результат попал только UNIQUE <00> без <GROUP>.
    assert result == {"192.0.2.7": "NAME"}


class _FaultyIPs:
    """Итератор IP: первый элемент ок, второй бросает RuntimeError."""

    def __len__(self):
        return 2

    def __iter__(self):
        yield "192.0.2.9"
        raise RuntimeError("сбой итератора IP")


def test_netbios_faulty_iterator_warns(monkeypatch, caplog):
    """ex.map по дефектному итератору → warning «Параллельный NetBIOS»."""
    proc = subprocess.CompletedProcess(["nmblookup"], 1, stdout="", stderr="")
    with mock.patch("shutil.which", return_value="/usr/bin/nmblookup"), \
            mock.patch("subprocess.run", return_value=proc), \
            caplog.at_level(logging.WARNING, logger=LOG):
        result = enrichment.resolve_hostnames_via_netbios(
            _FaultyIPs(), max_workers=1
        )
    assert result == {}
    assert any("Параллельный NetBIOS" in rec.getMessage()
               for rec in caplog.records)


# ---------- 4. LLMNR: 451-455 ----------

def _install_fake_scapy(monkeypatch, sniff_impl):
    """Подменяет sys.modules["scapy"]/["scapy.all"] детерминированной заглушкой."""
    parent = types.ModuleType("scapy")
    mod = types.ModuleType("scapy.all")

    class _Layer:
        def __init__(self, *args, **kwargs):
            pass

        def __truediv__(self, other):
            return self

    sent = []

    def send(pkt, verbose=False):
        sent.append(pkt)

    mod.IP = _Layer
    mod.UDP = _Layer
    mod.DNS = _Layer
    mod.DNSQR = _Layer
    mod.send = send
    mod.sniff = sniff_impl
    mod._sent = sent
    parent.all = mod
    monkeypatch.setitem(sys.modules, "scapy", parent)
    monkeypatch.setitem(sys.modules, "scapy.all", mod)
    return mod


class _BrokenPacket:
    """Пакет, обращение к которому (pkt[DNS]) бросает исключение."""

    def __getitem__(self, item):
        raise RuntimeError("битый DNS-пакет")


def test_llmnr_inner_parse_failure_continues(monkeypatch, caplog):
    """Внутренний except разбора пакета → debug + continue (451-453)."""
    _install_fake_scapy(monkeypatch, lambda **kwargs: [_BrokenPacket()])
    with caplog.at_level(logging.DEBUG, logger=LOG):
        name = enrichment.llmnr_probe("192.0.2.20", timeout=0.01)
    assert name == ""
    msgs = _debug_messages(caplog)
    assert any("разбор пакета не удался" in m for m in msgs)


def test_llmnr_listener_failure_debug(monkeypatch, caplog):
    """Внешний except слушателя: сам sniff бросает (454-456)."""
    def broken_sniff(**kwargs):
        raise RuntimeError("слушатель не стартовал")

    _install_fake_scapy(monkeypatch, broken_sniff)
    with caplog.at_level(logging.DEBUG, logger=LOG):
        name = enrichment.llmnr_probe("192.0.2.21", timeout=0.01)
    assert name == ""
    msgs = _debug_messages(caplog)
    assert any("LLMNR-слушатель" in m and "не сработал" in m for m in msgs)


# ---------- 5. TLS: 540-541, 548-549, 560-561, 569-571, 573-574 ----------

class _FakeAttrs:
    """Имитатор cert.subject / cert.issuer."""

    def __init__(self, exc=None, value="cn-value"):
        self._exc = exc
        self._value = value

    def get_attributes_for_oid(self, oid):
        if self._exc:
            raise self._exc
        return [types.SimpleNamespace(value=self._value)]


class _FakeSanExt:
    """Имитатор расширения SAN."""

    def __init__(self):
        self.value = types.SimpleNamespace(
            get_values_for_type=lambda oid: ["fake.local"]
        )


class _FakeExtensions:
    def __init__(self, exc=None):
        self._exc = exc

    def get_extension_for_class(self, cls):
        if self._exc:
            raise self._exc
        return _FakeSanExt()


class _FakeCert:
    """Заглушка x509-сертификата: каждое поле может бросать отдельно."""

    def __init__(self, subject_exc=None, issuer_exc=None,
                 notafter_exc=None, san_exc=None):
        self.subject = _FakeAttrs(subject_exc, "test-subject")
        self.issuer = _FakeAttrs(issuer_exc, "test-issuer")
        self._notafter_exc = notafter_exc
        self.extensions = _FakeExtensions(san_exc)

    @property
    def not_valid_after_utc(self):
        if self._notafter_exc:
            raise self._notafter_exc
        return datetime.datetime(2030, 1, 1, 12, 0, 0)


class _FakeSSLSocket:
    def getpeercert(self, binary_form=False):
        return b"\x30\x82\x01\x00DER"


class _FakeWrapContext:
    def __enter__(self):
        return _FakeSSLSocket()

    def __exit__(self, *args):
        return False


class _FakeSSLContext:
    def wrap_socket(self, sock, server_hostname=None):
        return _FakeWrapContext()


class _FakeTcpSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _patch_tls_layer():
    """Патчит сокет/ssl-слой так, чтобы der-байты доходили до x509."""
    return (
        mock.patch(
            "socket.create_connection",
            lambda addr, timeout=None: _FakeTcpSocket(),
        ),
        mock.patch("ssl.create_default_context", lambda: _FakeSSLContext()),
    )


_TLS_EXPECTED = {
    "subject": "test-subject",
    "issuer": "test-issuer",
    "not_after": "2030-01-01 12:00:00",
    "san": ["fake.local"],
}

_TLS_LOG_MARKERS = {
    "subject": "subject не разобран",
    "issuer": "issuer не разобран",
    "not_after": "срок действия не разобран",
    "san": "SAN не разобран",
}

_TLS_CASES = [
    ({"subject_exc": RuntimeError("subject boom")}, "subject"),
    ({"issuer_exc": RuntimeError("issuer boom")}, "issuer"),
    ({"notafter_exc": RuntimeError("notafter boom")}, "not_after"),
    ({"san_exc": RuntimeError("san boom")}, "san"),
]


@pytest.mark.parametrize("cert_kwargs, broken_field", _TLS_CASES)
def test_grab_tls_info_field_parse_failures(monkeypatch, caplog,
                                            cert_kwargs, broken_field):
    """Одно из полей сертификата бросает → соответствующий debug."""
    cert = _FakeCert(**cert_kwargs)
    conn_patch, ctx_patch = _patch_tls_layer()
    load_patch = mock.patch(
        "cryptography.x509.load_der_x509_certificate", return_value=cert
    )
    with conn_patch, ctx_patch, load_patch:
        with caplog.at_level(logging.DEBUG, logger=LOG):
            info = enrichment.grab_tls_info("192.0.2.31", 443)
    if broken_field == "san":
        assert info["san"] == []
    else:
        assert info[broken_field] == ""
    for field, expected in _TLS_EXPECTED.items():
        if field != broken_field:
            assert info[field] == expected
    msgs = _debug_messages(caplog)
    assert any(_TLS_LOG_MARKERS[broken_field] in m for m in msgs)


def test_grab_tls_info_cryptography_unavailable(monkeypatch, caplog):
    """Загрузка сертификата бросает → внешний except «cryptography недоступен»."""
    conn_patch, ctx_patch = _patch_tls_layer()
    load_patch = mock.patch(
        "cryptography.x509.load_der_x509_certificate",
        side_effect=RuntimeError("cryptography сломан"),
    )
    with conn_patch, ctx_patch, load_patch:
        with caplog.at_level(logging.DEBUG, logger=LOG):
            info = enrichment.grab_tls_info("192.0.2.32", 443)
    assert info == {"subject": "", "issuer": "", "san": [], "not_after": ""}
    msgs = _debug_messages(caplog)
    assert any("cryptography недоступен" in m for m in msgs)


# ---------- 6. gather_banners: 723, 736 ----------

def test_gather_banners_records_tls_and_ssdp(monkeypatch):
    """ports=[443]: TLS-инфо и SSDP-словарь попадают в banners."""
    monkeypatch.setattr(
        enrichment, "grab_tls_info",
        lambda ip, port, timeout=2: {
            "subject": "x", "issuer": "", "san": [], "not_after": "",
        },
    )
    monkeypatch.setattr(
        enrichment, "grab_ssdp",
        lambda ip, timeout=2: {
            "server": "srv", "location": "", "st": "", "model": "",
            "friendly_name": "", "manufacturer": "", "serial": "", "udn": "",
        },
    )
    monkeypatch.setattr(
        enrichment, "ping_ttl", lambda ip, timeout=1.0: 64
    )
    banners = enrichment.gather_banners("192.0.2.40", [{"port": 443}])
    assert banners["tls"][443]["subject"] == "x"
    assert banners["ssdp"] is not None
    assert banners["ssdp"]["server"] == "srv"
    assert banners["ttl"] == 64
    assert banners["os_guess"] == "Linux/Unix"


# ---------- 7. SSDP: Location не HTTP(S) → 640 ----------

def test_grab_ssdp_non_http_location_rejected(monkeypatch, caplog):
    """Location с file:// схемой → ValueError → debug «не разобран»."""
    class FakeUDPSocket:
        def settimeout(self, timeout):
            pass

        def sendto(self, data, addr):
            pass

        def recvfrom(self, size):
            payload = (
                b"HTTP/1.1 200 OK\r\n"
                b"ST: upnp:rootdevice\r\n"
                b"LOCATION: file:///etc/passwd\r\n\r\n"
            )
            return payload, ("192.0.2.70", 1900)

        def close(self):
            pass

    monkeypatch.setattr(
        enrichment.socket, "socket", lambda *a, **k: FakeUDPSocket()
    )
    with caplog.at_level(logging.DEBUG, logger=LOG):
        result = enrichment.grab_ssdp("192.0.2.70")
    assert result["location"] == "file:///etc/passwd"
    assert result["model"] == ""
    msgs = _debug_messages(caplog)
    assert any("SSDP Location" in m and "не разобран" in m for m in msgs)


# ---------- 8. SNMP: 846 ----------

def test_snmp_probe_skips_empty_community(monkeypatch):
    """Пустая community пропускается через continue; «public» опрашивается."""
    monkeypatch.setattr(enrichment, "HAS_SNMPGET", True)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr(enrichment.subprocess, "run", fake_run)
    result = enrichment.snmp_probe(
        "192.0.2.50", communities=("", "public"), timeout=1
    )
    assert result is None
    # Вызов состоялся ровно один — для непустой community "public".
    assert len(calls) == 1
    assert "-cpublic" in calls[0]


# ---------- 9. SMB: 964-967, 970-971 ----------

def _make_smb_conn(shares=None, list_shares_exc=None):
    """Заглушка impacket SMBConnection с настраемым поведением."""
    class FakeSMBConnection:
        def __init__(self, *args, **kwargs):
            pass

        def getServerName(self):
            return "SRV01"

        def getServerDomain(self):
            return "CORP"

        def getServerOS(self):
            return "Windows 10"

        def listShares(self):
            if list_shares_exc:
                raise list_shares_exc
            return shares if shares is not None else []

        def logoff(self):
            pass

    return FakeSMBConnection


def test_smb_probe_skips_broken_share_record(monkeypatch, caplog):
    """Запись о шаре без shi1_netname → debug «пропущена» + continue."""
    shares = [
        {"shi1_netname": "C$", "shi1_remark": b"Disk\x00"},
        {"shi1_remark": "запись без имени"},
    ]
    monkeypatch.setattr(enrichment, "HAS_IMPACKET", True)
    monkeypatch.setattr(
        enrichment, "_SMBConnection", _make_smb_conn(shares=shares)
    )
    with caplog.at_level(logging.DEBUG, logger=LOG):
        result = enrichment.smb_probe("192.0.2.60")
    assert result is not None
    assert result["shares"] == ["C$ (Disk)"]
    msgs = _debug_messages(caplog)
    assert any("запись о шаре пропущена" in m for m in msgs)


def test_smb_probe_share_list_unavailable(monkeypatch, caplog):
    """Сам вызов listShares бросает → debug «список шар недоступен»."""
    monkeypatch.setattr(enrichment, "HAS_IMPACKET", True)
    monkeypatch.setattr(
        enrichment, "_SMBConnection",
        _make_smb_conn(list_shares_exc=RuntimeError("access denied")),
    )
    with caplog.at_level(logging.DEBUG, logger=LOG):
        result = enrichment.smb_probe("192.0.2.61")
    assert result is not None
    assert result.get("server_name") == "SRV01"
    assert "shares" not in result
    msgs = _debug_messages(caplog)
    assert any("список шар недоступен" in m for m in msgs)
