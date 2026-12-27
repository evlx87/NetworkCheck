#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — диагностика окружения.

Проверяет:
  • WSL / root / доступность библиотек
  • локальные интерфейсы (ioctl → ip → Scapy)
  • совпадение целевой подсети с интерфейсом
  • работает ли ARP (тестовый запрос к первому хосту подсети)

Возвращает True, если окружение пригодно для сканирования.

⚠️ Главный индикатор — ARP-тест (ground truth). Перечисление интерфейсов —
вспомогательное: в WSL mirrored бывает, что интерфейсы не перечисляются
(или не все), но ARP реально ходит — тогда всё равно ГОТОВО.
"""

import logging
from ipaddress import IPv4Network

from ncheck import settings
from ncheck.utils import (
    is_wsl,
    get_local_interfaces,
    check_subnet_matches,
)
from ncheck.discovery import (
    HAS_NMAP,
    quick_arp_test,
)
from ncheck.enrichment import (
    HAS_HOSTLENS,
    HAS_MAC_VENDOR,
    HAS_SNMPGET,
    HAS_IMPACKET,
    _find_powershell,
)

logger = logging.getLogger(__name__)


def diagnose_environment(subnet=None, interface=None):
    """Полная диагностика окружения. Возвращает True при готовности к скану."""
    if subnet is None:
        subnet = settings.get("scan.subnet")

    logger.info("=" * 68)
    logger.info("ДИАГНОСТИКА ОКРУЖЕНИЯ")
    logger.info("=" * 68)

    import os
    in_wsl   = is_wsl()
    has_root = (os.name != "nt" and os.geteuid() == 0)

    # ---------- Возможности ----------
    logger.info("  WSL              : %s", "ДА" if in_wsl else "нет")
    logger.info("  Права root       : %s", "ДА" if has_root else "НЕТ")
    logger.info("  Scapy            : OK")
    logger.info("  nmap             : %s", "OK" if HAS_NMAP else "нет")
    logger.info("  hostlens         : %s", "OK" if HAS_HOSTLENS else "нет")
    logger.info("  mac-vendor-lookup: %s", "OK" if HAS_MAC_VENDOR else "нет")
    logger.info("  snmpget          : %s", "OK" if HAS_SNMPGET else "нет")
    logger.info("  impacket         : %s", "OK" if HAS_IMPACKET else "нет")
    ps_path = _find_powershell()
    logger.info("  PowerShell       : %s", ps_path if ps_path else "НЕ НАЙДЕН")

    # ---------- Локальные интерфейсы ----------
    logger.info("")
    logger.info("  Локальные интерфейсы:")
    interfaces = get_local_interfaces()
    logger.debug("Перечислено локальных интерфейсов: %d", len(interfaces))
    detection_ok = bool(interfaces)
    if not detection_ok:
        logger.warning("Перечисление интерфейсов не удалось — "
                       "проверю работоспособность через ARP-тест.")
    else:
        for i in interfaces:
            logger.info("    %-12s %-15s net=%-22s mac=%s",
                        i["name"], i["ip"], i["network"], i["mac"])

    # ---------- Целевая подсеть ----------
    logger.info("")
    logger.info("  Целевая подсеть: %s", subnet)
    matching = check_subnet_matches(subnet, interfaces) if interfaces else []

    if matching:
        logger.info("    [+] Совпадение с интерфейсом: %s (%s)",
                    matching[0]["name"], matching[0]["network"])
    elif detection_ok:
        logger.warning("Ни один локальный интерфейс не входит в %s", subnet)
    else:
        logger.info("    [i] Сверку с интерфейсами пропускаю (перечисление не удалось).")

    if interface:
        names = [i["name"] for i in interfaces] if interfaces else []
        if names and interface not in names:
            logger.warning("Интерфейс '%s' не найден. Доступные: %s",
                           interface, ", ".join(names))
        else:
            logger.info("    [+] Интерфейс '%s' указан явно.", interface)

    # ---------- ARP-тест ----------
    arp_ok = False
    if has_root:
        try:
            net = IPv4Network(subnet, strict=False)
            probe_ip = str(list(net.hosts())[0])
        except Exception as e:
            logger.warning("Подсеть %s не разобрана для ARP-теста: %s", subnet, e)
            probe_ip = None
        if probe_ip:
            logger.info("")
            logger.info("  Тестовый ARP-запрос к %s ...", probe_ip)
            arp_ok = quick_arp_test(probe_ip, timeout=2.0)
            if not arp_ok:
                logger.info("Устройство .1 может быть просто offline. Проверьте другой IP:")
                logger.info("        sudo arping -I eth0 %s -c 3",
                            f"{probe_ip.rsplit('.', 1)[0]}.20")
    else:
        logger.info("")
        logger.info("  [i] Тестовый ARP-запрос пропущен (нужен root).")

    # ---------- Вердикт ----------
    ok = arp_ok
    if not ok and in_wsl and has_root:
        for line in (
            "",
            "  ╔══════════════════════════════════════════════════════════════╗",
            "  ║ ARP-тест не прошёл. Возможные причины:                       ║",
            "  ║   • WSL2 всё ещё в NAT (mirrored не активировался);          ║",
            "  ║   • устройство .1 offline (проверьте другой IP);            ║",
            "  ║   • брандмауэр Hyper-V блокирует трафик WSL.                 ║",
            "  ║                                                              ║",
            "  ║ Проверьте ip a: eth0 должен иметь IP из вашей подсети.       ║",
            "  ╚══════════════════════════════════════════════════════════════╝",
        ):
            logger.info(line)

    logger.info("=" * 68)
    logger.info("  ИТОГ: %s", "ГОТОВО к сканированию" if ok else "ЕСТЬ ПРОБЛЕМЫ")
    logger.info("=" * 68)
    return ok


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_NMAP      = {HAS_NMAP}")
    print(f"HAS_HOSTLENS  = {HAS_HOSTLENS}")
    print(f"HAS_MAC_VENDOR= {HAS_MAC_VENDOR}")
    print(f"HAS_SNMPGET   = {HAS_SNMPGET}")
    print(f"HAS_IMPACKET  = {HAS_IMPACKET}")
    print(f"PowerShell    = {_find_powershell() or 'НЕ НАЙДЕН'}")
    print(f"is_wsl()      = {is_wsl()}")
    print("\nДля полной диагностики (с ARP-тестом) запустите:")
    print("  sudo .venv/bin/ncheck --check")
