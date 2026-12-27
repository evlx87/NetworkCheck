#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты непокрытых ветвей ``ncheck/utils.py``.

Метод 1 (ioctl) эмулируется фейковыми socket/fcntl — тесты детерминированы
и не зависят от ОС CI и реальной сети. Плюс обработчик Ctrl+C и детали
scapy-резерва (дубликаты имён, отказ .get(), невалидная маска).
"""

import signal
import socket as real_socket
import sys
import types

import pytest

from ncheck import utils

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B
SIOCGIFHWADDR = 0x8927


# ---------- Обработчик Ctrl+C ----------
def test_signal_handler_exits_with_code_130(monkeypatch):
    registered = {}

    def fake_signal(sig, handler):
        registered[sig] = handler

    monkeypatch.setattr(utils.signal, "signal", fake_signal)
    utils._install_signal_handler()

    with pytest.raises(SystemExit) as excinfo:
        registered[signal.SIGINT](signal.SIGINT, None)

    assert excinfo.value.code == 130


# ---------- Метод 1: ioctl через socket + fcntl ----------
def _pack_ip(ip):
    """32-байтовый ответ ioctl с IPv4-адресом в смещении 20:24."""
    buf = bytearray(32)
    buf[20:24] = real_socket.inet_aton(ip)
    return bytes(buf)


def _pack_mac(mac_bytes):
    """32-байтовый ответ ioctl с MAC-адресом в смещении 18:24."""
    buf = bytearray(32)
    buf[18:24] = mac_bytes
    return bytes(buf)


class _FakeSocket:
    """Замена socket.socket: fileno() фиктивный, close() — no-op."""

    def __init__(self, family=0, type=0):
        self.family = family

    def fileno(self):
        return 3

    def close(self):
        pass


def _install_fake_ioctl(monkeypatch, behavior, fail_socket_at=None):
    """Фейковый fcntl.ioctl: ответ зависит от имени интерфейса и кода запроса.

    behavior: {имя: callable(code) -> bytes | Exception}.
    fail_socket_at: на N-м вызове socket.socket() (нумерация с 1)
    поднимается RuntimeError — проверка внутреннего except интерфейса.
    """
    module = types.ModuleType("fcntl")

    def ioctl(fd, code, arg):
        name = arg.split(b"\x00", 1)[0].decode()
        action = behavior[name]
        if isinstance(action, Exception):
            raise action
        return action(code)

    module.ioctl = ioctl
    monkeypatch.setitem(sys.modules, "fcntl", module)

    calls = {"n": 0}

    def fake_socket(*args, **kwargs):
        calls["n"] += 1
        if fail_socket_at == calls["n"]:
            raise RuntimeError("socket недоступен")
        return _FakeSocket()

    monkeypatch.setattr(utils.socket, "socket", fake_socket)


def test_get_local_interfaces_ioctl_method(monkeypatch):
    def normal(ip, mask, mac):
        def handler(code):
            if code == SIOCGIFADDR:
                return _pack_ip(ip)
            if code == SIOCGIFNETMASK:
                return _pack_ip(mask)
            return _pack_mac(mac)
        return handler

    zero_mac = b"\x00" * 6

    behavior = {
        "eth0": normal("10.0.0.5", "255.255.255.0",
                       bytes.fromhex("aabbccddeeff")),
        "lo": normal("127.0.0.1", "255.0.0.0", zero_mac),
        "ll": normal("169.254.1.1", "255.255.0.0", zero_mac),
        "badmask": normal("10.0.0.9", "255.0.255.0", zero_mac),
        "dup": normal("10.0.0.8", "255.255.255.0", zero_mac),
    }

    # eth1: SIOCGIFADDR -> OSError (интерфейс без IPv4).
    behavior["noaddr"] = OSError("нет адреса")

    # nomac: адрес и маска есть, SIOCGIFHWADDR падает -> mac = "".
    base_nomac = normal("10.0.0.7", "255.255.255.0", zero_mac)

    def nomac_handler(code):
        if code == SIOCGIFHWADDR:
            raise OSError("нет MAC")
        return base_nomac(code)

    behavior["nomac"] = nomac_handler

    monkeypatch.setattr(utils.socket, "if_nameindex", lambda: [
        ("1", "eth0"),
        ("2", "lo"),       # loopback — пропускается
        ("3", "ll"),       # link-local — пропускается
        ("4", "noaddr"),   # ioctl(ADDR) падает — интерфейс пропускается
        ("5", "nomac"),    # MAC не читается — mac=""
        ("6", "badmask"),  # невалидная маска — IPv4Network падает
        ("7", "dup"),
        ("8", "dup"),      # дубликат имени — пропускается
        ("9", "boom"),     # socket.socket() падает — интерфейс пропускается
    ])
    # "boom" — девятое обращение к socket(); до behavior он не доходит.
    _install_fake_ioctl(monkeypatch, behavior, fail_socket_at=9)

    result = utils.get_local_interfaces()

    assert result == [
        {"name": "eth0", "ip": "10.0.0.5", "netmask": "255.255.255.0",
         "network": "10.0.0.0/24", "mac": "aa:bb:cc:dd:ee:ff"},
        {"name": "nomac", "ip": "10.0.0.7", "netmask": "255.255.255.0",
         "network": "10.0.0.0/24", "mac": ""},
        # Первый "dup" добавлен, второй (тот же name) пропущен как дубликат.
        {"name": "dup", "ip": "10.0.0.8", "netmask": "255.255.255.0",
         "network": "10.0.0.0/24", "mac": "00:00:00:00:00:00"},
    ]


# ---------- Метод 3: детали Scapy-резерва ----------
def _break_methods_1_and_2(monkeypatch):
    """Методы 1 (ioctl) и 2 (`ip`) недоступны — переходим к Scapy."""

    def broken_nameindex():
        raise OSError("if_nameindex недоступен")

    monkeypatch.setattr(utils.socket, "if_nameindex", broken_nameindex)

    def broken_check_output(args, **kw):
        raise FileNotFoundError("ip не установлен")

    monkeypatch.setattr(utils.subprocess, "check_output", broken_check_output)


def _install_fake_scapy(monkeypatch, ifaces_obj, if_list, addrs):
    scapy_module = types.ModuleType("scapy")
    scapy_all = types.ModuleType("scapy.all")
    scapy_all.conf = types.SimpleNamespace(ifaces=ifaces_obj)
    scapy_all.get_if_list = lambda: list(if_list)
    scapy_all.get_if_addr = lambda name: addrs[name]
    scapy_module.all = scapy_all
    monkeypatch.setitem(sys.modules, "scapy", scapy_module)
    monkeypatch.setitem(sys.modules, "scapy.all", scapy_all)


class _RaisingIfaces:
    """conf.ifaces, у которого .get() падает — iface должен стать None."""

    def get(self, name):
        raise RuntimeError("ifaces повреждён")


def test_scapy_skips_duplicate_interface_names(monkeypatch):
    _break_methods_1_and_2(monkeypatch)
    _install_fake_scapy(
        monkeypatch,
        ifaces_obj={"eth0": types.SimpleNamespace(netmask="255.255.255.0",
                                                  mac="aa:bb:cc:dd:ee:ff")},
        if_list=["eth0", "eth0"],
        addrs={"eth0": "10.0.0.5"},
    )

    result = utils.get_local_interfaces()

    # Второй "eth0" уже в seen — пропускается.
    assert [iface["name"] for iface in result] == ["eth0"]


def test_scapy_iface_lookup_failure_falls_back(monkeypatch):
    _break_methods_1_and_2(monkeypatch)
    _install_fake_scapy(
        monkeypatch,
        ifaces_obj=_RaisingIfaces(),
        if_list=["eth0"],
        addrs={"eth0": "10.0.0.5"},
    )

    result = utils.get_local_interfaces()

    # .get() упал -> iface None -> резервная маска /24, MAC нет.
    assert result[0]["netmask"] == "255.255.255.0"
    assert result[0]["mac"] == ""


def test_scapy_invalid_netmask_falls_back_to_24(monkeypatch):
    _break_methods_1_and_2(monkeypatch)
    _install_fake_scapy(
        monkeypatch,
        ifaces_obj={"eth0": types.SimpleNamespace(netmask="мусор", mac="")},
        if_list=["eth0"],
        addrs={"eth0": "10.0.0.5"},
    )

    result = utils.get_local_interfaces()

    # IPv4Network(ip/мусор) падает -> резерв /24.
    assert result[0]["network"] == "10.0.0.0/24"


def test_scapy_skips_interfaces_that_raise(monkeypatch):
    _break_methods_1_and_2(monkeypatch)

    scapy_module = types.ModuleType("scapy")
    scapy_all = types.ModuleType("scapy.all")

    addrs = {"good": "10.0.0.5", "bad": "10.0.0.6"}

    def get_if_addr(name):
        if name == "bad":
            raise RuntimeError("интерфейс исчез")
        return addrs[name]

    scapy_all.conf = types.SimpleNamespace(ifaces={})
    scapy_all.get_if_list = lambda: ["bad", "good"]
    scapy_all.get_if_addr = get_if_addr
    scapy_module.all = scapy_all
    monkeypatch.setitem(sys.modules, "scapy", scapy_module)
    monkeypatch.setitem(sys.modules, "scapy.all", scapy_all)

    result = utils.get_local_interfaces()

    # Исключение внутри интерфейса глотается — следующий обрабатывается.
    assert [iface["name"] for iface in result] == ["good"]
