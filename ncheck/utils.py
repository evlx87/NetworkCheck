#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — вспомогательные утилиты.

Содержит:
  • _progress_bar          — прогресс-бар для ARP-скана
  • _safe_attr             — безопасное чтение атрибута объекта (hostlens и др.)
  • _confidence_str        — форматирование уверенности (0.94 → "0.94")
  • _install_signal_handler— graceful Ctrl+C
  • is_wsl                 — определение WSL
  • get_local_interfaces   — список локальных IPv4-интерфейсов (ioctl → ip → Scapy)
  • check_subnet_matches   — пересечение подсети с локальными интерфейсами
"""

import logging
import signal
import socket
import subprocess
import sys
from ipaddress import IPv4Network

logger = logging.getLogger(__name__)


# ---------- Прогресс и мелочи ----------
def _progress_bar(done: int, total: int, width: int = 30) -> str:
    """ASCII прогресс-бар для ARP-скана: [####----] 128/254 (50%)."""
    pct = done * 100 // total if total else 100
    filled = pct * width // 100
    return f"[{'#' * filled}{'-' * (width - filled)}] {done}/{total} ({pct}%)"


def _safe_attr(obj, name: str, default=""):
    """Безопасно читает атрибут из объекта (в т.ч. из hostlens-профиля).
    Возвращает default, если атрибута нет или он None."""
    try:
        v = getattr(obj, name, default)
        return v if v is not None else default
    except Exception:
        return default


def _confidence_str(c) -> str:
    """Форматирует уверенность: 0.94 → '0.94', None → '—'."""
    return f"{c:.2f}" if isinstance(c, (int, float)) else "—"


def _install_signal_handler():
    """Устанавливает обработчик Ctrl+C: печатает сообщение и выходит с кодом 130."""

    def handler(signum, frame):
        logger.warning("\n[!] Прервано пользователем (Ctrl+C).")
        sys.exit(130)

    try:
        signal.signal(signal.SIGINT, handler)
    except Exception:
        logger.debug("Обработчик SIGINT не установлен (сигнал недоступен "
                     "в этом контексте)")


# ---------- WSL / окружение ----------
def is_wsl() -> bool:
    """True, если код исполняется в WSL (любая версия)."""
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().lower()
        return "microsoft" in content or "wsl" in content
    except Exception:
        return False


def get_local_interfaces():
    """Список локальных IPv4-интерфейсов (без loopback / link-local).

    Три метода по очереди (первый успешный — используется):
      1. ioctl через socket + fcntl (Linux, stdlib, самый надёжный);
      2. разбор вывода `ip -4 -o addr show`;
      3. Scapy (кросс-платформенный резерв).

    Возвращает список словарей:
        [{"name": "eth0", "ip": "192.168.12.60",
          "netmask": "255.255.255.0", "network": "192.168.12.0/24",
          "mac": "da:7d:2e:00:03:55"}, ...]
    """
    result = []
    seen = set()

    # --- Метод 1: ioctl через socket + fcntl ---
    try:
        import struct
        import fcntl
        SIOCGIFADDR = 0x8915
        SIOCGIFNETMASK = 0x891B
        SIOCGIFHWADDR = 0x8927
        for _idx, name in socket.if_nameindex():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    ifreq = struct.pack("256s", name.encode()[:15])
                    try:
                        ip = socket.inet_ntoa(
                            fcntl.ioctl(s.fileno(), SIOCGIFADDR, ifreq)[20:24]
                        )
                    except OSError:
                        continue
                    mask = socket.inet_ntoa(
                        fcntl.ioctl(s.fileno(), SIOCGIFNETMASK, ifreq)[20:24]
                    )
                    try:
                        mac_bytes = fcntl.ioctl(s.fileno(), SIOCGIFHWADDR, ifreq)[18:24]
                        mac = ":".join(f"{b:02x}" for b in mac_bytes)
                    except OSError:
                        mac = ""
                finally:
                    s.close()
                try:
                    network = IPv4Network(f"{ip}/{mask}", strict=False)
                except Exception:
                    continue
                if network.is_loopback or network.is_link_local:
                    continue
                if name in seen:
                    continue
                seen.add(name)
                result.append({
                    "name": name,
                    "ip": ip,
                    "netmask": mask,
                    "network": str(network),
                    "mac": mac,
                })
            except Exception:
                continue
    except Exception:
        pass

    # --- Метод 2: разбор `ip -4 -o addr show` ---
    if not result:
        logger.debug("Метод ioctl не дал интерфейсов — пробуем разбор "
                     "вывода `ip -4 -o addr show`")
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show"],
                stderr=subprocess.DEVNULL, text=True, timeout=5,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4 or parts[2] != "inet":
                    continue
                name = parts[1].rstrip(":")
                if name in seen:
                    continue
                try:
                    addr = IPv4Network(parts[3], strict=False)
                    if addr.is_loopback or addr.is_link_local:
                        continue
                    ip_str = parts[3].split("/")[0]
                    seen.add(name)
                    result.append({
                        "name": name,
                        "ip": ip_str,
                        "netmask": str(addr.netmask),
                        "network": str(addr),
                        "mac": "",
                    })
                except Exception:
                    continue
        except Exception:
            pass

    # --- Метод 3: Scapy (кросс-платформенный резерв) ---
    if not result:
        logger.debug("Разбор вывода `ip addr` не дал интерфейсов — "
                     "используем резервный метод Scapy")
        try:
            from scapy.all import conf as scapy_conf, get_if_list, get_if_addr
            for name in get_if_list():
                if name in seen:
                    continue
                try:
                    ip = get_if_addr(name)
                    if not ip or ip == "0.0.0.0" or "." not in ip:
                        continue
                    iface = None
                    try:
                        iface = (scapy_conf.ifaces.get(name)
                                 if hasattr(scapy_conf.ifaces, "get") else None)
                    except Exception:
                        iface = None
                    mask = getattr(iface, "netmask", None) if iface else None
                    if not mask:
                        mask = "255.255.255.0"
                    try:
                        network = IPv4Network(f"{ip}/{mask}", strict=False)
                    except Exception:
                        network = IPv4Network(f"{ip}/24", strict=False)
                    if network.is_loopback or network.is_link_local:
                        continue
                    mac = getattr(iface, "mac", "") if iface else ""
                    seen.add(name)
                    result.append({
                        "name": name,
                        "ip": ip,
                        "netmask": str(network.netmask),
                        "network": str(network),
                        "mac": mac,
                    })
                except Exception:
                    continue
        except Exception:
            pass

    if not result:
        logger.warning("Локальные IPv4-интерфейсы не определены ни одним "
                       "из методов (ioctl / ip addr / Scapy)")

    return result


def check_subnet_matches(subnet, interfaces=None):
    """Возвращает интерфейсы, чья сеть пересекается с указанной подсетью.

    interfaces: опциональный список интерфейсов (если уже получен
                через get_local_interfaces() — чтобы не вызывать его повторно).
    """
    try:
        target = IPv4Network(subnet, strict=False)
    except Exception:
        logger.warning("Некорректная подсеть %r для сравнения с "
                       "локальными интерфейсами", subnet)
        return []
    if interfaces is None:
        interfaces = get_local_interfaces()
    matching = []
    for iface in interfaces:
        try:
            if target.overlaps(IPv4Network(iface["network"])):
                matching.append(iface)
        except Exception:
            continue
    return matching


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"is_wsl()          : {is_wsl()}")
    print("local interfaces  :")
    for i in get_local_interfaces():
        print(f"  {i['name']:<12} {i['ip']:<15} net={i['network']:<20} mac={i['mac']}")
    print(f"_progress_bar     : {_progress_bar(128, 254)}")
    print(f"_confidence_str   : {_confidence_str(0.94)} / {_confidence_str(None)}")
