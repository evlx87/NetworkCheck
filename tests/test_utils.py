#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты вспомогательных утилит (``ncheck/utils.py``).

Внешние источники (ioctl, ``ip``, Scapy, /proc/version) изолированы
моками: тесты детерминированы и не зависят от сети и ОС CI.
"""

import builtins
import io
import signal
import sys
import types

from ncheck import utils


# ---------- Прогресс-бар и форматирование ----------
def test_progress_bar_half():
    # 128/254 -> 50%; заполнение 50% из 30 символов -> 15.
    assert utils._progress_bar(128, 254) == (
        "[" + "#" * 15 + "-" * 15 + "] 128/254 (50%)"
    )


def test_progress_bar_zero_total_is_full():
    bar = utils._progress_bar(0, 0)

    assert bar.endswith("(100%)")
    assert "#" * 30 in bar


def test_progress_bar_custom_width():
    assert utils._progress_bar(10, 10, width=4) == "[####] 10/10 (100%)"
    assert utils._progress_bar(1, 3, width=10) == "[###-------] 1/3 (33%)"


def test_safe_attr_returns_value_or_default():
    obj = types.SimpleNamespace(value=42, nothing=None)

    assert utils._safe_attr(obj, "value") == 42
    assert utils._safe_attr(obj, "nothing", "запас") == "запас"
    assert utils._safe_attr(obj, "absent", 0) == 0


def test_safe_attr_swallows_exceptions():
    class Boom:
        def __getattr__(self, item):
            raise RuntimeError("атрибут падает")

    assert utils._safe_attr(Boom(), "anything", "default") == "default"


def test_confidence_str_formats_numbers():
    assert utils._confidence_str(0.94) == "0.94"
    assert utils._confidence_str(1) == "1.00"
    assert utils._confidence_str(0) == "0.00"
    assert utils._confidence_str(None) == "—"
    assert utils._confidence_str("не число") == "—"


def test_install_signal_handler_registers_sigint(monkeypatch):
    registered = {}

    def fake_signal(sig, handler):
        registered[sig] = handler

    monkeypatch.setattr(utils.signal, "signal", fake_signal)

    utils._install_signal_handler()

    assert signal.SIGINT in registered
    assert callable(registered[signal.SIGINT])


def test_install_signal_handler_survives_failure(monkeypatch):
    def broken(sig, handler):
        raise ValueError("сигнал недоступен")

    monkeypatch.setattr(utils.signal, "signal", broken)

    # Исключение глотается: диагностика не должна падать из-а сигналов.
    utils._install_signal_handler()


# ---------- is_wsl ----------
def _patch_proc_version(monkeypatch, content=None, error=False):
    real_open = builtins.open

    def fake_open(file, *args, **kwargs):
        if str(file) == "/proc/version":
            if error:
                raise OSError("/proc отсутствует")
            return io.StringIO(content or "")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)


def test_is_wsl_detects_microsoft(monkeypatch):
    _patch_proc_version(monkeypatch, content="Linux version 5.15 #1 Microsoft")

    assert utils.is_wsl() is True


def test_is_wsl_detects_wsl_word(monkeypatch):
    _patch_proc_version(monkeypatch, content="6.6.0-wsl2-generic #1 SMP")

    assert utils.is_wsl() is True


def test_is_wsl_false_on_plain_linux(monkeypatch):
    _patch_proc_version(monkeypatch, content="Linux version 6.8 generic x86_64")

    assert utils.is_wsl() is False


def test_is_wsl_false_when_proc_missing(monkeypatch):
    _patch_proc_version(monkeypatch, error=True)

    assert utils.is_wsl() is False


# ---------- get_local_interfaces ----------
def _break_ioctl_method(monkeypatch):
    """Метод 1 (ioctl) недоступен — переходим к методу 2."""
    def broken_nameindex():
        raise OSError("if_nameindex недоступен")

    monkeypatch.setattr(utils.socket, "if_nameindex", broken_nameindex)


IP_OUTPUT = "\n".join([
    "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever",
    "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\\       valid_lft forever",
    "3: eth0    inet 10.0.0.6/24 brd 10.0.0.255 scope global eth0\\       valid_lft forever",
    "4: bad    inet 999.999.1.1/24 brd 999.999.1.255 scope global bad\\       valid_lft forever",
    "5: ll    inet 169.254.9.9/16 scope link ll\\       valid_lft forever",
    "короткая строка",
])


def test_get_local_interfaces_parses_ip_command(monkeypatch):
    _break_ioctl_method(monkeypatch)
    monkeypatch.setattr(
        utils.subprocess, "check_output",
        lambda args, **kw: IP_OUTPUT,
    )

    result = utils.get_local_interfaces()

    # Только eth0: lo — loopback, второй eth0 — дубликат,
    # 999.999.x — невалидный CIDR, 169.254.x — link-local.
    assert result == [{
        "name": "eth0",
        "ip": "10.0.0.5",
        "netmask": "255.255.255.0",
        "network": "10.0.0.0/24",
        "mac": "",
    }]


def test_get_local_interfaces_ip_command_failure(monkeypatch):
    _break_ioctl_method(monkeypatch)

    def broken_check_output(args, **kw):
        raise FileNotFoundError("ip не установлен")

    monkeypatch.setattr(utils.subprocess, "check_output", broken_check_output)
    # Scapy тоже недоступен (см. отдельный тест) — общий резерв ниже.
    monkeypatch.setitem(sys.modules, "scapy", None)
    monkeypatch.setitem(sys.modules, "scapy.all", None)

    assert utils.get_local_interfaces() == []


def _install_fake_scapy(monkeypatch, ifaces_obj, addrs):
    scapy_module = types.ModuleType("scapy")
    scapy_all = types.ModuleType("scapy.all")
    scapy_all.conf = types.SimpleNamespace(ifaces=ifaces_obj)
    scapy_all.get_if_list = lambda: list(addrs)
    scapy_all.get_if_addr = lambda name: addrs[name]
    scapy_module.all = scapy_all
    monkeypatch.setitem(sys.modules, "scapy", scapy_module)
    monkeypatch.setitem(sys.modules, "scapy.all", scapy_all)


def test_get_local_interfaces_scapy_fallback(monkeypatch):
    _break_ioctl_method(monkeypatch)

    def broken_check_output(args, **kw):
        raise FileNotFoundError("ip не установлен")

    monkeypatch.setattr(utils.subprocess, "check_output", broken_check_output)
    _install_fake_scapy(
        monkeypatch,
        ifaces_obj={
            "eth0": types.SimpleNamespace(netmask="255.255.0.0",
                                          mac="aa:bb:cc:dd:ee:ff"),
            "lo": types.SimpleNamespace(netmask="255.0.0.0",
                                        mac="00:00:00:00:00:00"),
        },
        addrs={"eth0": "10.0.0.5", "lo": "127.0.0.1", "zero": "0.0.0.0"},
    )

    result = utils.get_local_interfaces()

    assert result == [{
        "name": "eth0",
        "ip": "10.0.0.5",
        "netmask": "255.255.0.0",
        "network": "10.0.0.0/16",
        "mac": "aa:bb:cc:dd:ee:ff",
    }]


def test_get_local_interfaces_scapy_without_iface_details(monkeypatch):
    _break_ioctl_method(monkeypatch)

    def broken_check_output(args, **kw):
        raise FileNotFoundError("ip не установлен")

    monkeypatch.setattr(utils.subprocess, "check_output", broken_check_output)
    # conf.ifaces без метода .get -> iface None -> резервная маска /24.
    _install_fake_scapy(
        monkeypatch,
        ifaces_obj=object(),
        addrs={"eth0": "192.168.5.7"},
    )

    result = utils.get_local_interfaces()

    assert result[0]["netmask"] == "255.255.255.0"
    assert result[0]["network"] == "192.168.5.0/24"
    assert result[0]["mac"] == ""


def test_get_local_interfaces_all_methods_fail(monkeypatch):
    _break_ioctl_method(monkeypatch)

    def broken_check_output(args, **kw):
        raise FileNotFoundError("ip не установлен")

    monkeypatch.setattr(utils.subprocess, "check_output", broken_check_output)
    monkeypatch.setitem(sys.modules, "scapy", None)
    monkeypatch.setitem(sys.modules, "scapy.all", None)

    assert utils.get_local_interfaces() == []


# ---------- check_subnet_matches ----------
def test_check_subnet_matches_invalid_subnet():
    assert utils.check_subnet_matches("не-CIDR", []) == []


def test_check_subnet_matches_with_provided_interfaces():
    interfaces = [
        {"name": "eth0", "network": "10.0.0.0/24"},
        {"name": "wlan0", "network": "192.168.0.0/16"},
    ]

    matching = utils.check_subnet_matches("10.0.0.0/24", interfaces)

    assert [item["name"] for item in matching] == ["eth0"]


def test_check_subnet_matches_calls_get_local_interfaces(monkeypatch):
    monkeypatch.setattr(
        utils, "get_local_interfaces",
        lambda: [{"name": "eth0", "network": "172.30.96.0/20"}],
    )

    matching = utils.check_subnet_matches("172.30.96.0/20")

    assert len(matching) == 1


def test_check_subnet_matches_skips_broken_networks():
    interfaces = [
        {"name": "bad", "network": "мусор"},
        {"name": "good", "network": "10.0.0.0/8"},
    ]

    matching = utils.check_subnet_matches("10.1.2.0/24", interfaces)

    assert [item["name"] for item in matching] == ["good"]
