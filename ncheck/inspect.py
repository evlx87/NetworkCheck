#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — режим инспекции одного/нескольких IP.

Содержит:
  • inspect_one_ip   — полная инспекция одного IP (ARP → пассив → обогащение
                       → DNS/NetBIOS/LLMNR → порты → баннеры → SNMP → SMB
                       → классификация → история)
  • run_inspect_mode — обёртка для запуска по списку IP + сохранение отчёта

Этот модуль НЕ обновляет known_devices.json и scan_history.json — инспекция
диагностическая, не должна влиять на сравнение полных сканов.
"""

import json
import logging
import time
from ipaddress import IPv4Address, IPv4Network

from openpyxl import Workbook

from ncheck.timeutil import now_iso
from ncheck.utils import is_wsl
from ncheck.state import ip_history_stats
from ncheck.reports import write_inspect_sheet
from ncheck.classifier import classify_device
from ncheck.discovery import (
    HAS_NMAP,
    arp_probe_single,
    passive_watch_ip,
    scan_ports,
)
from ncheck.enrichment import (
    HAS_SNMPGET,
    HAS_IMPACKET,
    enrich_device,
    gather_banners,
    format_banners_for_excel,
    snmp_probe,
    smb_probe,
    llmnr_probe,
    resolve_hostnames_via_windows,
    resolve_hostnames_via_netbios,
)


logger = logging.getLogger(__name__)

def inspect_one_ip(ip, subnet, known_devices, history, passive_timeout,
                   interface, enrich_mode, ports_range, nmap_args):
    """Полная инспекция одного IP. Возвращает dict с полями для Excel-листа
    «Инспекция IP» (см. reports.write_inspect_sheet).

    При некорректном IP возвращает {"ip": ip, "error": "..."}.
    """
    try:
        ip_obj = IPv4Address(ip)
    except Exception:
        logger.error(f"\n[!] Некорректный IP: {ip}")
        return {"ip": ip, "error": "Некорректный IP-адрес"}

    network = IPv4Network(subnet, strict=False)
    in_subnet = ip_obj in network
    t_start = time.time()

    logger.info(f"\n{'=' * 64}")
    logger.info(f"Инспекция IP: {ip}" + ("" if in_subnet else "   (вне подсети!)"))
    logger.info(f"{'=' * 64}")

    # ---------- 1. ARP ----------
    logger.info("[*] 1/5: ARP-проверка")
    macs = arp_probe_single(ip)
    is_online = bool(macs)
    is_conflict = len(macs) > 1
    logger.info(f"    ARP-ответ     : {'ДА' if is_online else 'нет'}")
    for m in macs:
        logger.info(f"    MAC           : {m}")
    if is_conflict:
        logger.info(f"    [!] КОНФЛИКТ  : {len(macs)} MAC на один IP")

    # ---------- 2. Пассивное прослушивание ----------
    passive_seen = False
    if passive_timeout > 0:
        logger.info(f"[*] 2/5: Пассивное прослушивание ({passive_timeout} с)")
        passive_seen = passive_watch_ip(ip, interface=interface,
                                        timeout=passive_timeout)
        logger.info(f"    Замечен в трафике: {'ДА' if passive_seen else 'нет'}")
    else:
        logger.info("[i] 2/5: Пассивное прослушивание отключено (--passive-timeout 0)")

    # ---------- 3. Обогащение ----------
    logger.info(f"[*] 3/5: Обогащение профиля (режим: {enrich_mode})")
    info = enrich_device(ip, macs, mode=enrich_mode)

    # Fallback 1: Windows DNS (только WSL)
    if is_wsl() and not info.get("hostname"):
        win = resolve_hostnames_via_windows([ip])
        if win.get(ip):
            info["hostname"] = win[ip]
            logger.debug("Имя %s через Windows DNS: %s", ip, win[ip])

    # Fallback 2: NetBIOS (только WSL)
    if is_wsl() and not info.get("hostname"):
        nb = resolve_hostnames_via_netbios([ip])
        if nb.get(ip):
            info["hostname"] = nb[ip]
            logger.debug("Имя %s через NetBIOS: %s", ip, nb[ip])

    # Fallback 3: LLMNR (мультикаст — может не пройти в WSL, но пробуем)
    if not info.get("hostname"):
        llmnr_name = llmnr_probe(ip)
        if llmnr_name:
            info["hostname"] = llmnr_name
            logger.debug("Имя %s через LLMNR: %s", ip, llmnr_name)

    # ---------- 4. Порты ----------
    logger.info(f"[*] 4/5: Сканирование портов ({ports_range})")
    if not HAS_NMAP:
        logger.info("    nmap не установлен — пропущено")
        open_ports = []
    else:
        t0 = time.time()
        open_ports = scan_ports(ip, ports_range, nmap_args)
        if open_ports:
            for p in open_ports:
                desc = p.get("service") or ""
                extra = " ".join(x for x in (p.get("product"), p.get("version"))
                                 if x)
                logger.info(f"    {p['port']:<6} {desc:<12} {extra}")
        else:
            logger.info("    Открытых портов не обнаружено")
        logger.info(f"    Готово за {time.time() - t0:.1f} с")

    # Баннеры (имеют смысл только при открытых портах)
    banners = {}
    if open_ports:
        banners = gather_banners(ip, open_ports)
        b = format_banners_for_excel(banners)
        if b["http"]:
            logger.info(f"    HTTP     : {b['http']}")
        if b["tls"]:
            logger.info(f"    TLS      : {b['tls']}")
        if b["simple"]:
            logger.info(f"    Баннеры  : {b['simple']}")
        if b["ssdp"]:
            logger.info(f"    SSDP     : {b['ssdp']}")
        if b["ttl"]:
            logger.info(f"    TTL      : {b['ttl']} ({b['os_guess']})")

    # SNMP (v2c, community: public / private / пусто)
    snmp_data = None
    if HAS_SNMPGET:
        snmp_data = snmp_probe(ip)
        if snmp_data:
            logger.info(f"    SNMP sysDescr   : "
                  f"{snmp_data.get('sysDescr', '')[:120]}")
            if snmp_data.get("sysName"):
                logger.info(f"    SNMP sysName    : {snmp_data['sysName']}")
            if snmp_data.get("sysLocation"):
                logger.info(f"    SNMP sysLocation: {snmp_data['sysLocation']}")

    # SMB (только если 445 открыт)
    smb_data = None
    if HAS_IMPACKET and 445 in {p["port"] for p in open_ports
                                 if isinstance(p, dict)}:
        smb_data = smb_probe(ip)
        if smb_data:
            logger.info(f"    SMB NetBIOS     : {smb_data.get('server_name', '—')}")
            if smb_data.get("domain"):
                logger.info(f"    SMB Domain      : {smb_data['domain']}")
            if smb_data.get("os"):
                logger.info(f"    SMB OS          : {smb_data['os']}")
            if smb_data.get("shares"):
                logger.info(f"    SMB Shares      : {', '.join(smb_data['shares'])}")
            # SMB server_name может дать имя, если всё остальное не сработало
            if not info.get("hostname") and smb_data.get("server_name"):
                info["hostname"] = smb_data["server_name"]
                logger.debug("Имя %s через SMB server_name: %s", ip,
                             smb_data["server_name"])

    # Автоклассификация (порты + OUI-производитель)
    dtype, conf = classify_device(open_ports, info.get("manufacturer", ""))
    if dtype:
        cur_conf = info.get("confidence") or 0
        if not info.get("device_type") or conf >= cur_conf:
            info["device_type"] = dtype
            if conf > cur_conf:
                info["confidence"] = conf
        logger.info(f"    Тип (по портам/OUI): {dtype}  (уверенность: {conf:.2f})")

    # ---------- Итоговый профиль ----------
    logger.info("    Итоговый профиль:")
    printed = False
    for key, label in [
        ("manufacturer",  "Производитель "),
        ("device_type",   "Тип устройства"),
        ("model",         "Модель        "),
        ("os",            "ОС            "),
        ("hostname",      "Имя хоста     "),
        ("friendly_name", "Friendly name "),
    ]:
        if info.get(key):
            logger.info(f"      {label}: {info[key]}")
            printed = True
    if info.get("confidence") is not None:
        logger.info(f"      Уверенность   : {info['confidence']:.2f}")
        printed = True
    if not printed:
        logger.info("      Профиль пуст — устройство не ответило ни на один "
              "протокол обогащения")

    # ---------- 5. История ----------
    logger.info("[*] 5/5: История появлений")
    stats = ip_history_stats(ip, history)
    if stats["appeared"] == 0:
        logger.info(f"    В истории нет записей о {ip}")
    else:
        logger.info(f"    Сканов с этим IP : {stats['appeared']}")
        logger.info(f"    Первое появление : {stats['first_seen']}")
        logger.info(f"    Последнее        : {stats['last_seen']}")
        if stats["macs_seen"]:
            logger.info(f"    Все MAC          : {', '.join(stats['macs_seen'])}")
        if stats["hostnames_seen"]:
            logger.info(f"    Все имена        : "
                  f"{', '.join(stats['hostnames_seen'])}")
        if stats["conflict_count"]:
            logger.info(f"    Сканов с конфл.  : {stats['conflict_count']}")

    known_entry = known_devices.get(ip)
    if known_entry:
        logger.info(f"    В реестре        : да "
              f"(с {known_entry.get('first_seen', '?')})")
    else:
        logger.info("    В реестре        : нет (устройство новое для сканера)")

    logger.info("Инспекция %s завершена за %.1f с", ip,
                time.time() - t_start)
    return {
        "ip":            ip,
        "in_subnet":     in_subnet,
        "online":        is_online,
        "passive_seen":  passive_seen,
        "macs":          macs,
        "conflict":      is_conflict,
        "profile":       info,
        "open_ports":    open_ports,
        "banners":       banners,
        "snmp":          snmp_data,
        "smb":           smb_data,
        "history_stats": stats,
        "known_entry":   known_entry,
        "timestamp":     now_iso(),
    }


def run_inspect_mode(ips, args, known, history):
    """Режим инспекции: прогоняет inspect_one_ip по списку IP,
    сохраняет Excel-лист «Инспекция IP» и (опционально) JSON.

    Аргументы `args` — объект argparse с полями:
      subnet, passive_timeout, iface, enrich_mode, ports, nmap_args,
      output, json
    """
    logger.info(f"[*] Режим инспекции IP: {len(ips)} адрес(ов)")
    results = []
    for ip in ips:
        r = inspect_one_ip(
            ip=ip,
            subnet=args.subnet,
            known_devices=known,
            history=history,
            passive_timeout=args.passive_timeout,
            interface=args.iface,
            enrich_mode=args.enrich_mode,
            ports_range=args.ports,
            nmap_args=args.nmap_args,
        )
        results.append(r)

    # --- Excel ---
    wb = Workbook()
    wb.remove(wb.active)
    write_inspect_sheet(wb, results)
    try:
        wb.save(args.output)
    except Exception:
        logger.exception("Не удалось сохранить Excel-отчёт инспекции: %s",
                         args.output)
        raise
    logger.info(f"\n[+] Отчёт сохранён: {args.output}")

    # --- JSON (опционально) ---
    if getattr(args, "json", None):
        try:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(results, f, ensure_ascii=False, indent=2)
            logger.info(f"[+] JSON сохранён: {args.json}")
        except Exception as e:
            logger.warning("[!] Ошибка записи JSON: %s", e)

    errors = sum(1 for r in results if "error" in r)
    logger.info("Инспекция завершена: адресов %d, ошибок %d",
                len(results), errors)
    return results


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_NMAP      = {HAS_NMAP}")
    print(f"HAS_SNMPGET   = {HAS_SNMPGET}")
    print(f"HAS_IMPACKET  = {HAS_IMPACKET}")
    print(f"inspect_one_ip   = {callable(inspect_one_ip)}")
    print(f"run_inspect_mode = {callable(run_inspect_mode)}")

    # Проверка обработки некорректного IP (без сети)
    r = inspect_one_ip(
        "not_an_ip", "192.168.12.0/24", {}, [], 0, None, "fast", "1-1000", "-sT",
    )
    assert "error" in r
    print(f"[✓] Некорректный IP обрабатывается: {r['error']}")

    print("\nМодуль inspect.py готов к использованию.")
