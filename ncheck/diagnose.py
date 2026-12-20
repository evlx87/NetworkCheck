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


def diagnose_environment(subnet=None, interface=None):
    """Полная диагностика окружения. Возвращает True при готовности к скану."""
    if subnet is None:
        subnet = settings.get("scan.subnet")

    print("=" * 68)
    print("ДИАГНОСТИКА ОКРУЖЕНИЯ")
    print("=" * 68)

    import os
    in_wsl   = is_wsl()
    has_root = (os.name != "nt" and os.geteuid() == 0)

    # ---------- Возможности ----------
    print(f"  WSL              : {'ДА' if in_wsl else 'нет'}")
    print(f"  Права root       : {'ДА' if has_root else 'НЕТ'}")
    print("  Scapy            : OK")
    print(f"  nmap             : {'OK' if HAS_NMAP else 'нет'}")
    print(f"  hostlens         : {'OK' if HAS_HOSTLENS else 'нет'}")
    print(f"  mac-vendor-lookup: {'OK' if HAS_MAC_VENDOR else 'нет'}")
    print(f"  snmpget          : {'OK' if HAS_SNMPGET else 'нет'}")
    print(f"  impacket         : {'OK' if HAS_IMPACKET else 'нет'}")
    ps_path = _find_powershell()
    print(f"  PowerShell       : {ps_path if ps_path else 'НЕ НАЙДЕН'}")

    # ---------- Локальные интерфейсы ----------
    print("\n  Локальные интерфейсы:")
    interfaces = get_local_interfaces()
    detection_ok = bool(interfaces)
    if not detection_ok:
        print("    [!] Перечисление интерфейсов не удалось — "
              "проверю работоспособность через ARP-тест.")
    else:
        for i in interfaces:
            print(f"    {i['name']:<12} {i['ip']:<15} "
                  f"net={i['network']:<22} mac={i['mac']}")

    # ---------- Целевая подсеть ----------
    print(f"\n  Целевая подсеть: {subnet}")
    matching = check_subnet_matches(subnet, interfaces) if interfaces else []

    if matching:
        print(f"    [+] Совпадение с интерфейсом: "
              f"{matching[0]['name']} ({matching[0]['network']})")
    elif detection_ok:
        print(f"    [!] Ни один локальный интерфейс не входит в {subnet}")
    else:
        print("    [i] Сверку с интерфейсами пропускаю (перечисление не удалось).")

    if interface:
        names = [i["name"] for i in interfaces] if interfaces else []
        if names and interface not in names:
            print(f"    [!] Интерфейс '{interface}' не найден. "
                  f"Доступные: {', '.join(names)}")
        else:
            print(f"    [+] Интерфейс '{interface}' указан явно.")

    # ---------- ARP-тест ----------
    arp_ok = False
    if has_root:
        try:
            net = IPv4Network(subnet, strict=False)
            probe_ip = str(list(net.hosts())[0])
        except Exception:
            probe_ip = None
        if probe_ip:
            print(f"\n  Тестовый ARP-запрос к {probe_ip} ...")
            arp_ok = quick_arp_test(probe_ip, timeout=2.0)
            if not arp_ok:
                print("    [i] Устройство .1 может быть просто offline. "
                      "Проверьте другой IP:")
                print(f"        sudo arping -I eth0 "
                      f"{probe_ip.rsplit('.', 1)[0]}.20 -c 3")
    else:
        print("\n  [i] Тестовый ARP-запрос пропущен (нужен root).")

    # ---------- Вердикт ----------
    ok = arp_ok
    if not ok and in_wsl and has_root:
        print()
        print("  ╔══════════════════════════════════════════════════════════════╗")
        print("  ║ ARP-тест не прошёл. Возможные причины:                       ║")
        print("  ║   • WSL2 всё ещё в NAT (mirrored не активировался);          ║")
        print("  ║   • устройство .1 offline (проверьте другой IP);            ║")
        print("  ║   • брандмауэр Hyper-V блокирует трафик WSL.                 ║")
        print("  ║                                                              ║")
        print("  ║ Проверьте ip a: eth0 должен иметь IP из вашей подсети.       ║")
        print("  ╚══════════════════════════════════════════════════════════════╝")

    print("=" * 68)
    print(f"  ИТОГ: {'ГОТОВО к сканированию' if ok else 'ЕСТЬ ПРОБЛЕМЫ'}")
    print("=" * 68)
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
    print("  sudo .venv/bin/python run.py --check")