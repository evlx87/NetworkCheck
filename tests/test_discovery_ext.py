#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты обнаружения хостов (``ncheck/discovery.py``).

Сеть изолирована полностью: ``srp``/``sniff`` мокаются фейковыми
пакетами, ``nmap`` подменяется модулем-двойником. Тесты детерминированы
и кроссплатформенны (без живых сокетов и без зависимости от ОС CI).
Конкурентный ARP-скан покрыт отдельно в ``test_discovery.py``.
"""

import logging
import pathlib
import sys
import types

import pytest

from ncheck import discovery


# ---------- Фейковые пакеты для пассивных обработчиков ----------
class _Pkt:
    """Пакет с интерфейсом scapy: haslayer/getitem по словарю слоёв."""

    def __init__(self, layers):
        self._layers = layers

    def haslayer(self, layer):
        return layer in self._layers

    def __getitem__(self, layer):
        return self._layers[layer]


def _ip_pkt(src, dport=None, extra_layers=None):
    layers = {discovery.IP: type("L", (), {"src": src})()}
    if dport is not None:
        layers[discovery.UDP] = type("U", (), {"dport": dport})()
    if extra_layers:
        layers.update(extra_layers)
    return _Pkt(layers)


def _patch_sniff(monkeypatch, packets, error=None):
    """Подменяет sniff: прогоняет handler по готовым пакетам."""
    seen = {}

    def fake_sniff(iface=None, prn=None, timeout=None, store=None):
        seen["timeout"] = timeout
        if error:
            raise error
        for pkt in packets:
            prn(pkt)

    monkeypatch.setattr(discovery, "sniff", fake_sniff)
    return seen


# ---------- arp_scan: дефолты из настроек ----------
def test_arp_scan_defaults_from_settings(monkeypatch):
    asked = []

    def fake_get(dotted, default=None):
        asked.append(dotted)
        return {"limits.chunk_size": 8,
                "limits.chunk_timeout": 1.5,
                "limits.arp_workers": 1}[dotted]

    class _Recv:
        def __init__(self, psrc, hwsrc):
            self._layer = type("L", (), {"psrc": psrc, "hwsrc": hwsrc})()

        def __getitem__(self, layer):
            return self._layer

    def fake_srp(pkt, timeout=None, verbose=False):
        assert timeout == 1.5
        ips = list(pkt[discovery.ARP].pdst)
        return [(None, _Recv(ips[0], "aa:bb:cc:dd:ee:ff"))], []

    monkeypatch.setattr(discovery.settings, "get", fake_get)
    monkeypatch.setattr(discovery, "srp", fake_srp)

    result = discovery.arp_scan("192.168.0.0/29")

    assert "limits.chunk_size" in asked
    assert "limits.arp_workers" in asked
    assert result == {"192.168.0.1": ["AA:BB:CC:DD:EE:FF"]}


# ---------- arp_probe_single ----------
def test_arp_probe_single_dedupes_sorts_and_uppercases(monkeypatch):
    class _Recv:
        def __init__(self, hwsrc):
            self._layer = type("L", (), {"hwsrc": hwsrc})()

        def __getitem__(self, layer):
            return self._layer

    replies = [_Recv("bb:bb:bb:bb:bb:bb"), _Recv("aa:aa:aa:aa:aa:aa"),
               _Recv("bb:bb:bb:bb:bb:bb")]

    def fake_srp(pkt, timeout=None, verbose=False):
        assert timeout == 3.0
        return [(None, r) for r in replies], []

    monkeypatch.setattr(discovery, "srp", fake_srp)

    assert discovery.arp_probe_single("10.0.0.9", timeout=3.0) == [
        "AA:AA:AA:AA:AA:AA", "BB:BB:BB:BB:BB:BB"]


def test_arp_probe_single_no_answers(monkeypatch):
    monkeypatch.setattr(discovery, "srp",
                        lambda pkt, timeout=None, verbose=False: ([], []))

    assert discovery.arp_probe_single("10.0.0.9") == []


# ---------- quick_arp_test ----------
def test_quick_arp_test_success_logs_mac(monkeypatch, caplog):
    class _Recv:
        def haslayer(self, layer):
            return True

        def __getitem__(self, layer):
            return type("L", (), {"hwsrc": "de:ad:be:ef:00:01"})()

    monkeypatch.setattr(
        discovery, "srp",
        lambda pkt, timeout=None, verbose=False: ([(None, _Recv())], []))
    caplog.set_level(logging.INFO, logger="ncheck.discovery")

    assert discovery.quick_arp_test("10.0.0.9") is True
    assert "ARP-ответ от 10.0.0.9" in caplog.text
    # MAC логируется как есть, без приведения регистра.
    assert "de:ad:be:ef:00:01" in caplog.text


def test_quick_arp_test_no_answer(monkeypatch, caplog):
    monkeypatch.setattr(
        discovery, "srp",
        lambda pkt, timeout=None, verbose=False: ([], []))
    caplog.set_level(logging.WARNING, logger="ncheck.discovery")

    assert discovery.quick_arp_test("10.0.0.9") is False
    assert "Нет ARP-ответа" in caplog.text


def test_quick_arp_test_exception_is_false(monkeypatch, caplog):
    def broken(pkt, timeout=None, verbose=False):
        raise OSError("L2-сокет недоступен")

    monkeypatch.setattr(discovery, "srp", broken)
    caplog.set_level(logging.WARNING, logger="ncheck.discovery")

    assert discovery.quick_arp_test("10.0.0.9") is False
    assert "ARP-тест не удался" in caplog.text


# ---------- passive_discovery ----------
def test_passive_discovery_zero_timeout(monkeypatch):
    assert discovery.passive_discovery("10.0.0.0/24", timeout=0) == set()


def test_passive_discovery_collects_subnet_hits(monkeypatch):
    packets = [
        _Pkt({}),                                        # без слоя IP
        _ip_pkt("192.168.1.5", dport=5353),              # вне подсети
        _ip_pkt("мусор", dport=5353),                    # битый src
        _ip_pkt("10.0.0.5", dport=5353),                 # mDNS — хит
        _ip_pkt("10.0.0.6", dport=1900),                 # SSDP — хит
        _ip_pkt("10.0.0.7", dport=5355),                 # LLMNR — хит
        _ip_pkt("10.0.0.8", dport=80),                   # не наши порты
        _ip_pkt("10.0.0.9", dport=5353),                 # второй mDNS-хост
    ]
    _patch_sniff(monkeypatch, packets)

    result = discovery.passive_discovery("10.0.0.0/24", timeout=1)

    assert result == {"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.9"}


def test_passive_discovery_netbios_layer_hit(monkeypatch):
    class _NBNSReq:
        pass

    class _NBNSResp:
        pass

    monkeypatch.setattr(discovery, "NBNSQueryRequest", _NBNSReq)
    monkeypatch.setattr(discovery, "NBNSQueryResponse", _NBNSResp)

    _patch_sniff(monkeypatch, [
        _ip_pkt("10.0.0.11", extra_layers={_NBNSReq: object()}),
        _ip_pkt("10.0.0.12", extra_layers={_NBNSResp: object()}),
    ])

    result = discovery.passive_discovery("10.0.0.0/24", timeout=1)

    assert result == {"10.0.0.11", "10.0.0.12"}


def test_passive_discovery_handler_errors_swallowed(monkeypatch):
    broken = _Pkt({discovery.IP: None})   # [IP] вернёт None -> AttributeError

    _patch_sniff(monkeypatch, [broken, _ip_pkt("10.0.0.13", dport=5353)])

    result = discovery.passive_discovery("10.0.0.0/24", timeout=1)

    assert result == {"10.0.0.13"}


def test_passive_discovery_sniff_failure_warns(monkeypatch, caplog):
    _patch_sniff(monkeypatch, [], error=OSError("интерфейс недоступен"))
    caplog.set_level(logging.WARNING, logger="ncheck.discovery")

    assert discovery.passive_discovery("10.0.0.0/24", timeout=1) == set()
    assert "Пассивное обнаружение не удалось" in caplog.text


# ---------- passive_watch_ip ----------
def test_passive_watch_ip_detects_target(monkeypatch):
    _patch_sniff(monkeypatch, [
        _ip_pkt("10.0.0.99"),          # чужой IP
        _ip_pkt("10.0.0.42"),          # цель
    ])

    assert discovery.passive_watch_ip("10.0.0.42", timeout=1) is True


def test_passive_watch_ip_without_match(monkeypatch):
    _patch_sniff(monkeypatch, [_ip_pkt("10.0.0.99")])

    assert discovery.passive_watch_ip("10.0.0.42", timeout=1) is False


def test_passive_watch_ip_errors_are_quiet(monkeypatch, caplog):
    _patch_sniff(monkeypatch, [_Pkt({discovery.IP: None})])
    assert discovery.passive_watch_ip("10.0.0.42", timeout=1) is False

    _patch_sniff(monkeypatch, [], error=OSError("нет интерфейса"))
    caplog.set_level(logging.WARNING, logger="ncheck.discovery")

    assert discovery.passive_watch_ip("10.0.0.42", timeout=1) is False
    assert "Пассивное прослушивание" in caplog.text


# ---------- _ndp_packet_source / ndp_passive_discovery ----------
def test_ndp_source_exception_returns_none():
    class _Broken:
        def haslayer(self, layer):
            return True

        def __getitem__(self, layer):
            raise ValueError("битый слой")

    assert discovery._ndp_packet_source(_Broken()) is None


def test_ndp_discovery_skips_invalid_addresses(monkeypatch):
    # _ndp_packet_source возвращает не-IPv6 строку — хост пропускается.
    monkeypatch.setattr(
        discovery, "_ndp_packet_source", lambda pkt: ("не-адрес", None))
    _patch_sniff(monkeypatch, [object()])

    assert discovery.ndp_passive_discovery("fe80::/64", timeout=1) == {}


def test_ndp_discovery_sniff_failure_warns(monkeypatch, caplog):
    _patch_sniff(monkeypatch, [], error=OSError("IPv6-приём не настроен"))
    caplog.set_level(logging.WARNING, logger="ncheck.discovery")

    assert discovery.ndp_passive_discovery("fe80::/64", timeout=1) == {}
    assert "IPv6-пассивное обнаружение не удалось" in caplog.text


# ---------- _scan_ports_impl / scan_ports ----------
class _HostResult:
    def __init__(self, protos):
        self._protos = protos

    def all_protocols(self):
        return list(self._protos)

    def __getitem__(self, proto):
        return self._protos[proto]


def _fake_nmap_module(state):
    class PortScanner:
        def __init__(self):
            self.data = state["hosts"]

        def scan(self, hosts, ports, arguments):
            state["calls"].append((hosts, ports, arguments))
            if state["error"]:
                raise state["error"]

        def all_hosts(self):
            return list(self.data)

        def __getitem__(self, ip):
            return self.data[ip]

    return type("nmap", (), {"PortScanner": PortScanner})


@pytest.fixture
def nmap_state():
    return {"hosts": {}, "error": None, "calls": []}


def test_scan_ports_requires_nmap(monkeypatch):
    monkeypatch.setattr(discovery, "nmap", None)

    assert discovery.scan_ports("10.0.0.5") == []


def test_scan_ports_parses_open_ports(monkeypatch, nmap_state):
    nmap_state["hosts"] = {
        "10.0.0.5": _HostResult({"tcp": {
            22: {"state": "open", "name": "ssh",
                 "product": "OpenSSH", "version": "9.6"},
            80: {"state": "open"},                      # ключей нет -> ""
            3306: {"state": "closed", "name": "mysql"},  # не open
        }}),
    }
    monkeypatch.setattr(discovery, "nmap", _fake_nmap_module(nmap_state))

    result = discovery.scan_ports("10.0.0.5", ports="22,80,3306",
                                  arguments="-T4")

    assert result == [
        {"port": 22, "service": "ssh", "product": "OpenSSH",
         "version": "9.6"},
        {"port": 80, "service": "", "product": "", "version": ""},
    ]
    assert nmap_state["calls"] == [("10.0.0.5", "22,80,3306", "-T4")]


def test_scan_ports_missing_host_returns_empty(monkeypatch, nmap_state):
    monkeypatch.setattr(discovery, "nmap", _fake_nmap_module(nmap_state))

    assert discovery.scan_ports("10.0.0.5", ports="80") == []


def test_scan_ports_scan_exception_is_quiet(monkeypatch, nmap_state):
    nmap_state["error"] = OSError("nmap упал")
    monkeypatch.setattr(discovery, "nmap", _fake_nmap_module(nmap_state))

    assert discovery.scan_ports("10.0.0.5") == []


def test_scan_ports_defaults_from_settings(monkeypatch):
    asked = {}

    def fake_get(dotted, default=None):
        asked[dotted] = True
        return {"scan.ports": "1-1024", "scan.nmap_args": "-sV"}[dotted]

    captured = {}

    def fake_impl(ip, ports, arguments):
        captured.update(ip=ip, ports=ports, arguments=arguments)
        return [{"port": 80}]

    monkeypatch.setattr(discovery.settings, "get", fake_get)
    monkeypatch.setattr(discovery, "_scan_ports_impl", fake_impl)

    assert discovery.scan_ports("10.0.0.5") == [{"port": 80}]
    assert asked == {"scan.ports": True, "scan.nmap_args": True}
    assert captured == {"ip": "10.0.0.5", "ports": "1-1024",
                        "arguments": "-sV"}


# ---------- scan_ports_batch ----------
def test_scan_ports_batch_without_nmap(monkeypatch):
    monkeypatch.setattr(discovery, "nmap", None)

    result = discovery.scan_ports_batch(["10.0.0.5", "10.0.0.6"])

    assert result == {"10.0.0.5": [], "10.0.0.6": []}
    assert discovery.scan_ports_batch([]) == {}


def test_scan_ports_batch_parallel_results(monkeypatch):
    def fake_impl(ip, ports, arguments):
        last = int(ip.rsplit(".", 1)[-1])
        return [{"port": last}]

    monkeypatch.setattr(discovery, "_scan_ports_impl", fake_impl)

    result = discovery.scan_ports_batch(
        ["10.0.0.5", "10.0.0.6", "10.0.0.7"], max_workers=2)

    assert result == {"10.0.0.5": [{"port": 5}],
                      "10.0.0.6": [{"port": 6}],
                      "10.0.0.7": [{"port": 7}]}


def test_scan_ports_batch_defaults_from_settings(monkeypatch):
    asked = []

    def fake_get(dotted, default=None):
        asked.append(dotted)
        return {"scan.ports": "80", "scan.nmap_args": "-T4"}[dotted]

    captured = {}

    def fake_impl(ip, ports, arguments):
        captured.update(ports=ports, arguments=arguments)
        return []

    monkeypatch.setattr(discovery.settings, "get", fake_get)
    monkeypatch.setattr(discovery, "_scan_ports_impl", fake_impl)

    discovery.scan_ports_batch(["10.0.0.5"])

    assert asked == ["scan.ports", "scan.nmap_args"]
    assert captured == {"ports": "80", "arguments": "-T4"}


def test_scan_ports_batch_executor_failure_keeps_defaults(monkeypatch,
                                                          caplog):
    def broken_impl(ip, ports, arguments):
        raise RuntimeError("поток упал")

    monkeypatch.setattr(discovery, "_scan_ports_impl", broken_impl)
    caplog.set_level(logging.WARNING, logger="ncheck.discovery")

    result = discovery.scan_ports_batch(["10.0.0.5", "10.0.0.6"])

    assert result == {"10.0.0.5": [], "10.0.0.6": []}
    assert "Параллельный nmap" in caplog.text


# ---------- format_ports ----------
def test_format_ports_contract():
    assert discovery.format_ports([]) == "—"
    assert discovery.format_ports(None) == "—"
    assert discovery.format_ports(
        [{"port": 80, "service": "http"}]) == "80(http)"
    assert discovery.format_ports([{"port": 22, "service": ""}]) == "22"
    assert discovery.format_ports([{"port": 443, "service": None}]) == "443"
    assert discovery.format_ports([
        {"port": 80, "service": "http"},
        {"port": 443, "service": "https"},
    ]) == "80(http), 443(https)"


# ================= РАУНД 4: ХВОСТЫ ПОКРЫТИЯ =================
# ===== ROUND-4 COV-TAILS =====
# Ветки except на уровне модуля (строки 35–36, 41–43): если слой
# scapy.layers.netbios или пакет nmap недоступны, импорт должен
# деградировать без падения. Проверяем повторным исполнением
# исходного текста модуля с «сломанными» записями в sys.modules.


def test_module_import_degrades_without_netbios_and_nmap(monkeypatch):
    """NBNS-классы и nmap становятся None при неудачном импорте."""
    source_path = pathlib.Path(discovery.__file__)
    code = compile(source_path.read_text(encoding="utf-8"),
                   str(source_path), "exec")
    module = types.ModuleType("ncheck._discovery_rerun")
    module.__file__ = str(source_path)

    # None в sys.modules имитирует отсутствие модуля: импорт падает
    # с ImportError, и срабатывает ветка except.
    monkeypatch.setitem(sys.modules, "scapy.layers.netbios", None)
    monkeypatch.setitem(sys.modules, "nmap", None)

    exec(code, module.__dict__)

    assert module.NBNSQueryRequest is None
    assert module.NBNSQueryResponse is None
    assert module.nmap is None
    assert module.HAS_NMAP is False


# ---------- Подстройка nmap-аргументов под привилегии ----------
def test_prepare_nmap_args_root_unchanged():
    # root (euid == 0) — аргументы не трогаем.
    args, changed = discovery.prepare_nmap_args("-T4 -sS", euid=0)
    assert args == "-T4 -sS"
    assert changed is False


def test_prepare_nmap_args_no_priv_tokens_unchanged():
    # -sT/-Pn не требуют raw-пакетов — не меняем даже без root.
    args, changed = discovery.prepare_nmap_args("-T4 -sT -Pn", euid=1000,
                                                has_cap=False)
    assert args == "-T4 -sT -Pn"
    assert changed is False


def test_prepare_nmap_args_no_cap_downgrades_sS_to_sT():
    args, changed = discovery.prepare_nmap_args("-T4 -sS -Pn", euid=1000,
                                                has_cap=False)
    assert args == "-T4 -sT -Pn"
    assert changed is True


def test_prepare_nmap_args_with_cap_adds_privileged():
    args, changed = discovery.prepare_nmap_args("-T4 -sS", euid=1000,
                                                has_cap=True)
    assert args == "--privileged -T4 -sS"
    assert changed is True


def test_prepare_nmap_args_with_cap_idempotent():
    # --privileged уже есть — не дублируем.
    args, changed = discovery.prepare_nmap_args("--privileged -T4 -sS",
                                                euid=1000, has_cap=True)
    assert args == "--privileged -T4 -sS"
    assert changed is False


def test_prepare_nmap_args_empty_and_none():
    assert discovery.prepare_nmap_args(None, euid=1000,
                                       has_cap=False) == (None, False)
    assert discovery.prepare_nmap_args("", euid=1000,
                                       has_cap=True) == ("", False)


def test_prepare_nmap_args_no_cap_other_priv_token_unchanged():
    # -O без -sS и без cap: аргументы не меняем (nmap откажет сам).
    args, changed = discovery.prepare_nmap_args("-T4 -O", euid=1000,
                                                has_cap=False)
    assert args == "-T4 -O"
    assert changed is False


def test_has_raw_capability_caches_result(monkeypatch):
    # На Windows-ранере os.name == "nt" и проба raw-сокета
    # намеренно пропускается: эмулируем POSIX-ветку,
    # чтобы проверялись сама проба и кэш (monkeypatch
    # восстановит os.name после теста).
    monkeypatch.setattr(discovery.os, "name", "posix")
    monkeypatch.setattr(discovery, "_cap_state",
                        {"checked": False, "has": False})
    calls = {"n": 0}

    class _Sock:
        def close(self):
            pass

    def fake_socket(*a, **k):
        calls["n"] += 1
        return _Sock()

    monkeypatch.setattr(discovery, "socket", types.SimpleNamespace(
        AF_INET=2, SOCK_RAW=3, IPPROTO_RAW=255, socket=fake_socket))
    assert discovery.has_raw_capability() is True
    assert discovery.has_raw_capability() is True
    assert calls["n"] == 1  # второй вызов — из кэша


def test_has_raw_capability_false_on_permission_error(monkeypatch):
    # Та же эмуляция POSIX-ветки: на nt проба не выполняется.
    monkeypatch.setattr(discovery.os, "name", "posix")
    monkeypatch.setattr(discovery, "_cap_state",
                        {"checked": False, "has": False})

    def fake_socket(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(discovery, "socket", types.SimpleNamespace(
        AF_INET=2, SOCK_RAW=3, IPPROTO_RAW=255, socket=fake_socket))
    assert discovery.has_raw_capability() is False


def test_warn_arp_permission_marks_warned_once(monkeypatch):
    state = {"warned": False}
    monkeypatch.setattr(discovery, "_arp_perm_state", state)
    discovery._warn_arp_permission(
        PermissionError(1, "Operation not permitted"))
    assert state["warned"] is True
    # повторный вызов не падает и состояние не меняет
    discovery._warn_arp_permission(OSError(1, "Operation not permitted"))
    assert state["warned"] is True


def test_warn_arp_permission_ignores_other_errors(monkeypatch):
    state = {"warned": False}
    monkeypatch.setattr(discovery, "_arp_perm_state", state)
    discovery._warn_arp_permission(ValueError("bad packet"))
    assert state["warned"] is False
