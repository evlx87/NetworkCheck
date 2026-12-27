#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — оркестратор сканирования.

Содержит только build_snapshot() — функцию, которая выполняет полный
скан подсети и возвращает (snapshot, online_devices). Все «кирпичики»
(ARP, порты, баннеры, SNMP, SMB, классификация) живут в соседних модулях.

Фазы скана:
  1   ARP-сканирование
  1b  Пассивное обнаружение (mDNS/SSDP/NetBIOS/LLMNR) — если включено
  2   Обогащение профилей (hostlens + OUI + reverse DNS)
  2b  Резолвинг имён: Windows DNS → NetBIOS (только в WSL)
  3   Batch-скан портов + автоклассификация
  3b  Сбор баннеров (HTTP, TLS, SSH/FTP/VNC, SSDP, TTL)
  3c  SNMP, SMB, LLMNR
  Сборка: online-устройства + offline из реестра

IPv6 (этап 3.6): отдельная ветка build_snapshot — NDP/mDNS-пассивное
обнаружение вместо ARP, без обогащения и резолвинга имён; порты — nmap
с флагом -6; total_hosts = None (число адресов /64 не имеет смысла).
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Network, IPv4Address, IPv6Network, IPv6Address

from ncheck import settings
from ncheck.config import STATUS_CONFLICT, STATUS_OCCUPIED, STATUS_OFFLINE
from ncheck.timeutil import now_iso
from ncheck.utils import is_wsl
from ncheck.classifier import classify_device
from ncheck.discovery import (
    HAS_NMAP,
    arp_scan,
    ndp_passive_discovery,
    passive_discovery,
    scan_ports_batch,
    format_ports,
)
from ncheck.enrichment import (
    HAS_SNMPGET,
    HAS_IMPACKET,
    enrich_devices,
    gather_banners,
    snmp_probe,
    smb_probe,
    llmnr_probe,
    resolve_hostnames_via_windows,
    resolve_hostnames_via_netbios,
)

logger = logging.getLogger(__name__)


def _log_phase(phase, t0, **extra):
    """Логирует длительность фазы в машиночитаемом виде для логов/мониторинга.

    Формат: ``phase=<имя> duration=<сек> key=value ...`` (ровень DEBUG).
    """
    parts = " ".join(f"{k}={v}" for k, v in extra.items())
    logger.debug("phase=%s duration=%.2f%s", phase, time.time() - t0,
                 f" {parts}" if parts else "")


def _ipv6_sort_key(ip):
    """Числовая сортировка IPv6-адресов; нечитаемые значения — в конце."""
    try:
        return (0, IPv6Address(ip))
    except (TypeError, ValueError):
        return (1, str(ip))


def _build_snapshot_ipv6(network, known_devices, timestamp,
                         passive_timeout=None, interface=None,
                         enable_ports=False, ports_range=None,
                         nmap_args=None):
    """Скан IPv6-подсети (этап 3.6): пассивное NDP-обнаружение, без ARP.

    Отличия от IPv4:
    • активного обнаружения нет: NDP-перебор /64 (1.8·10^19 адресов)
      практически невыполним, хосты обнаруживаются по NDP/mDNS-трафику
      в окне прослушивания (``passive_timeout``);
    • ``total_hosts`` — None: число адресов префикса не имеет смысла,
      отчёты показывают «не оценивается»;
    • фазы обогащения и резолвинга имён пропускаются (hostlens/DNS/
      NetBIOS работают только для IPv4); при ``--enable-ports`` порты
      сканируются nmap с флагом -6.
    """
    if passive_timeout is None:
        passive_timeout = settings.get("scan.passive_timeout")
    if passive_timeout <= 0:
        passive_timeout = 15
        logger.info(
            "IPv6: passive_timeout не задан — использую %d с прослушивания NDP",
            passive_timeout,
        )

    logger.info("Фаза 1/4: IPv6 NDP-обнаружение (пассивное) %s", network)
    t0 = time.time()
    found = ndp_passive_discovery(
        str(network), interface=interface, timeout=passive_timeout
    )
    _log_phase("ndp", t0, devices=len(found))

    online_devices = []
    for ip in sorted(found, key=_ipv6_sort_key):
        mac = found[ip]
        online_devices.append({
            "ip":            ip,
            "macs":          [mac] if mac else [],
            "hostname":      "",
            "friendly_name": "",
            "manufacturer":  "",
            "device_type":   "",
            "model":         "",
            "os":            "",
            "confidence":    None,
            "open_ports":    [],
            "banners":       {},
            "snmp":          {},
            "smb":           None,
            "conflict":      False,
            "status":        STATUS_OCCUPIED,
            "online":        True,
            "passive_only":  True,
            "last_seen":     timestamp,
        })
    logger.info("По NDP замечено %d IPv6-хостов (%.1f с)",
                len(online_devices), time.time() - t0)
    if not online_devices:
        logger.warning(
            "IPv6 NDP-обнаружение вернуло 0 хостов. Проверьте: виден ли "
            "NDP/mDNS-трафик интерфейсу (passive_timeout), не слишком ли "
            "короткое окно прослушивания, есть ли IPv6-хосты в сети."
        )

    # Фаза 3 (IPv6-вариант): порты с -6, классификация, баннеры.
    if enable_ports and HAS_NMAP and online_devices:
        if ports_range is None:
            ports_range = settings.get("scan.ports")
        if nmap_args is None:
            nmap_args = settings.get("scan.nmap_args")
        if "-6" not in (nmap_args or ""):
            nmap_args = f"{nmap_args or ''} -6".strip()
        logger.info("Фаза 3/4: IPv6-сканирование портов (args: %s)", nmap_args)
        t0 = time.time()
        ips_for_ports = [d["ip"] for d in online_devices]
        ports_by_ip = scan_ports_batch(ips_for_ports, ports_range, nmap_args)
        for dev in online_devices:
            dev["open_ports"] = ports_by_ip.get(dev["ip"], [])
            dtype, conf = classify_device(dev["open_ports"],
                                          dev.get("manufacturer", ""))
            if dtype:
                cur_conf = dev.get("confidence") or 0
                prev_type = dev.get("device_type") or ""
                if not prev_type or conf >= cur_conf:
                    dev["device_type"] = dtype
                    if conf > cur_conf:
                        dev["confidence"] = conf
                    logger.debug("IPv6 %s: тип %s (было %s), уверенность %.2f",
                                 dev["ip"], dtype, prev_type or "—",
                                 conf)
                else:
                    logger.debug(
                        "IPv6 %s: класс %s не применён — уже есть %s "
                        "(уверенность %.2f ≥ %.2f)",
                        dev["ip"], dtype, prev_type, cur_conf, conf)
            dev["passive_only"] = not dev["open_ports"]
        _log_phase("ports6", t0, devices=len(online_devices))

        t0 = time.time()
        for dev in online_devices:
            dev["banners"] = gather_banners(
                dev["ip"], dev.get("open_ports", [])
            )
        _log_phase("banners6", t0)
    elif enable_ports and not HAS_NMAP:
        logger.warning("python-nmap не установлен — сканирование портов "
                       "пропущено.")

    # Offline: известные из реестра в текущем префиксе.
    online_ips = {d["ip"] for d in online_devices}
    offline_devices = []
    for ip, entry in known_devices.items():
        if ip in online_ips or not isinstance(entry, dict):
            continue
        try:
            ip_obj = IPv6Address(ip)
        except (TypeError, ValueError):
            logger.debug("IPv6: запись реестра %s пропущена (не IPv6)", ip)
            continue  # IPv4 в реестре — не часть этого снимка
        if ip_obj not in network:
            continue
        offline_devices.append({
            "ip":            ip,
            "macs":          entry.get("macs", []),
            "hostname":      entry.get("hostname", ""),
            "friendly_name": entry.get("friendly_name", ""),
            "manufacturer":  entry.get("manufacturer", ""),
            "device_type":   entry.get("device_type", ""),
            "model":         entry.get("model", ""),
            "os":            entry.get("os", ""),
            "confidence":    entry.get("confidence"),
            "open_ports":    entry.get("open_ports", []),
            "banners":       entry.get("banners", {}),
            "snmp":          entry.get("snmp", {}),
            "smb":           entry.get("smb"),
            "conflict":      False,
            "status":        STATUS_OFFLINE,
            "online":        False,
            "passive_only":  False,
            "last_seen":     entry.get("last_seen", ""),
        })
    offline_devices.sort(key=lambda d: _ipv6_sort_key(d["ip"]))

    if offline_devices:
        logger.info("Известных, но не отвечающих: %d", len(offline_devices))

    snapshot = {
        "timestamp":     timestamp,
        "subnet":        str(network),
        "ip_version":    6,
        "devices":       online_devices + offline_devices,
        "online_count":  len(online_devices),
        "offline_count": len(offline_devices),
        "passive_count": len(online_devices),
        # IPv6: число адресов префикса не имеет смысла (/64 — 1.8·10^19);
        # отчёты показывают «не оценивается».
        "total_hosts":   None,
    }
    logger.info(
        "phase=scan ipv6 online=%d offline=%d subnet=%s",
        len(online_devices), len(offline_devices), network,
    )
    return snapshot, online_devices


def build_snapshot(subnet, known_devices, enrich_mode=None,
                   passive_timeout=None, interface=None,
                   enable_ports=False, ports_range=None,
                   nmap_args=None):
    """Полный скан подсети. Возвращает (snapshot, online_devices).

    Параметры — как в исходном run.py, сигнатура не менялась.
    """
    if enrich_mode is None:
        enrich_mode = settings.get("scan.enrich_mode")
    if passive_timeout is None:
        passive_timeout = settings.get("scan.passive_timeout")
    if ports_range is None:
        ports_range = settings.get("scan.ports")
    if nmap_args is None:
        nmap_args = settings.get("scan.nmap_args")
    try:
        network = IPv4Network(subnet, strict=False)
    except ValueError:
        # IPv6-подсеть (этап 3.6): отдельная ветка без ARP и обогащения.
        logger.info("Подсеть %s — не IPv4, перехожу на IPv6-ветку сканирования",
                    subnet)
        network = IPv6Network(subnet, strict=False)
        return _build_snapshot_ipv6(
            network, known_devices, timestamp=now_iso(),
            passive_timeout=passive_timeout, interface=interface,
            enable_ports=enable_ports, ports_range=ports_range,
            nmap_args=nmap_args,
        )
    timestamp = now_iso()
    scan_start = time.time()

    # ---------- Фаза 1: ARP ----------
    logger.info("Фаза 1/4: ARP-сканирование %s", network)
    t0 = time.time()
    ip_macs = arp_scan(subnet)
    _log_phase("arp", t0, devices=len(ip_macs))
    logger.info("Отвечают на ARP: %d устройств (%.1f с)",
                len(ip_macs), time.time() - t0)

    if len(ip_macs) == 0:
        logger.warning(
            "ARP-скан вернул 0 устройств. Возможные причины: "
            "не та подсеть (проверьте --subnet); WSL2 в режиме NAT "
            "(запустите: ncheck --check); нет прав root; "
            "в сети действительно тишина."
        )

    # ---------- Фаза 1b: пассивное обнаружение ----------
    passive_count = 0
    if passive_timeout > 0:
        logger.info("Пассивное обнаружение (%s с) ...", passive_timeout)
        passive_ips = passive_discovery(
            subnet, interface=interface, timeout=passive_timeout
        )
        new_ips = [ip for ip in passive_ips if ip not in ip_macs]
        for ip in new_ips:
            ip_macs[ip] = []
        passive_count = len(new_ips)
        logger.info("Всего замечено в трафике: %d, из них не ответили на ARP: %d",
                    len(passive_ips), passive_count)

    # ---------- Фаза 2: обогащение профилей ----------
    ips_sorted = sorted(ip_macs.keys(), key=IPv4Address)
    total = len(ips_sorted)
    logger.info("Фаза 2/4: Обогащение профилей (%d шт., режим: %s)",
                total, enrich_mode)
    t0 = time.time()
    profiles = enrich_devices(ips_sorted, macs_by_ip=ip_macs,
                              mode=enrich_mode)
    online_devices = []
    for i, ip in enumerate(ips_sorted, 1):
        macs = ip_macs[ip]
        info = profiles[ip]
        is_conflict = len(macs) > 1
        passive_only = (not macs)
        online_devices.append({
            "ip":            ip,
            "macs":          macs,
            "hostname":      info["hostname"],
            "friendly_name": info["friendly_name"],
            "manufacturer":  info["manufacturer"],
            "device_type":   info["device_type"],
            "model":         info["model"],
            "os":            info["os"],
            "confidence":    info["confidence"],
            "open_ports":    [],
            "banners":       {},     # заполняется в Фазе 3b
            "snmp":          {},     # заполняется в Фазе 3c
            "smb":           None,   # заполняется в Фазе 3c
            "conflict":      is_conflict,
            "status":        STATUS_CONFLICT if is_conflict else STATUS_OCCUPIED,
            "online":        True,
            "passive_only":  passive_only,
            "last_seen":     timestamp,
        })
        name_display = (info["friendly_name"]
                        or info["hostname"]
                        or "(без имени)")
        extra = [x for x in (info["manufacturer"], info["device_type"]) if x]
        extra_str = f"  [{', '.join(extra)}]" if extra else ""
        tag_parts = []
        if is_conflict:
            tag_parts.append("КОНФЛИКТ")
        if passive_only:
            tag_parts.append("только в трафике")
        tag = f"  [{' / '.join(tag_parts)}]" if tag_parts else ""
        logger.debug("  [%3d/%d] %-15s -> %s%s%s",
                     i, total, ip, name_display, extra_str, tag)
    _log_phase("enrich", t0, devices=total)
    logger.info("Готово за %.1f с", time.time() - t0)

    # ---------- Фаза 2b: резолвинг имён (только в WSL) ----------
    if is_wsl():
        unresolved = [
            d["ip"] for d in online_devices
            if not d.get("hostname") and not d.get("friendly_name")
        ]
        if unresolved:
            logger.info("Фаза 2b: Резолвинг имён через Windows (%d устройств)",
                        len(unresolved))
            t0 = time.time()
            win_names = resolve_hostnames_via_windows(unresolved)
            resolved = 0
            for d in online_devices:
                ip = d["ip"]
                if ip in win_names and win_names[ip] and not d.get("hostname"):
                    d["hostname"] = win_names[ip]
                    resolved += 1
            logger.info("DNS: разрешено %d/%d (%.1f с)",
                        resolved, len(unresolved), time.time() - t0)

            still_unresolved = [
                d["ip"] for d in online_devices
                if not d.get("hostname") and not d.get("friendly_name")
            ]
            if still_unresolved:
                logger.info("NetBIOS: пробую %d оставшихся (параллельно, воркеров: %s)...",
                            len(still_unresolved),
                            settings.get("limits.netbios_max_workers"))
                t0 = time.time()
                nb_names = resolve_hostnames_via_netbios(still_unresolved)
                nb_resolved = 0
                for d in online_devices:
                    ip = d["ip"]
                    if ip in nb_names and not d.get("hostname"):
                        d["hostname"] = nb_names[ip]
                        nb_resolved += 1
                logger.info("NetBIOS: разрешено %d/%d (%.1f с)",
                            nb_resolved, len(still_unresolved), time.time() - t0)

    # ---------- Фаза 3: порты + баннеры + SNMP/SMB/LLMNR ----------
    if enable_ports and HAS_NMAP:
        logger.info("Фаза 3/4: Сканирование портов (batch, args: %s)", nmap_args)
        t0 = time.time()
        ips_for_ports = [d["ip"] for d in online_devices]
        ports_by_ip = scan_ports_batch(ips_for_ports, ports_range, nmap_args)
        for i, dev in enumerate(online_devices, 1):
            dev["open_ports"] = ports_by_ip.get(dev["ip"], [])
            # Автоклассификация с учётом производителя
            dtype, conf = classify_device(dev["open_ports"],
                                          dev.get("manufacturer", ""))
            if dtype:
                cur_conf = dev.get("confidence") or 0
                prev_type = dev.get("device_type") or ""
                if not prev_type or conf >= cur_conf:
                    dev["device_type"] = dtype
                    if conf > cur_conf:
                        dev["confidence"] = conf
                    logger.debug("%s: тип %s (было %s), уверенность %.2f",
                                 dev["ip"], dtype, prev_type or "—",
                                 conf)
                else:
                    logger.debug("%s: класс %s не применён — уже есть %s (уверенность %.2f ≥ %.2f)",
                                 dev["ip"], dtype, prev_type,
                                 cur_conf, conf)
            ports_str = format_ports(dev["open_ports"])
            tag = f"  [{dtype}]" if dtype else ""
            logger.debug("  [%3d/%d] %-15s -> %s%s", i, total, dev["ip"], ports_str, tag)
        _log_phase("ports", t0, devices=len(online_devices))
        logger.info("Готово за %.1f с", time.time() - t0)

        # --- Фаза 3b: баннеры ---
        logger.info("Фаза 3b: Сбор баннеров, TLS, SSDP, TTL")
        t0 = time.time()
        # Индекс ip -> устройство: фазы 3b/3c достают устройство за O(1)
        # вместо линейного прохода по online_devices на каждый результат (R16).
        by_ip = {d["ip"]: d for d in online_devices}

        def _gather(dev):
            banners = gather_banners(dev["ip"], dev.get("open_ports", []))
            logger.debug("%s: баннеры собраны (http=%d, tls=%d, simple=%d)",
                         dev["ip"], len(banners.get("http", {})),
                         len(banners.get("tls", {})),
                         len(banners.get("simple", {})))
            return dev["ip"], banners

        with ThreadPoolExecutor(max_workers=20) as ex:
            for ip, banners in ex.map(_gather, online_devices):
                by_ip[ip]["banners"] = banners

        n_http = sum(1 for d in online_devices
                     if d.get("banners", {}).get("http"))
        n_tls  = sum(1 for d in online_devices
                     if d.get("banners", {}).get("tls"))
        n_ssdp = sum(1 for d in online_devices
                     if d.get("banners", {}).get("ssdp"))
        n_ttl  = sum(1 for d in online_devices
                     if d.get("banners", {}).get("ttl"))
        _log_phase("banners", t0, http=n_http, tls=n_tls, ssdp=n_ssdp, ttl=n_ttl)
        logger.info("HTTP: %d · TLS: %d · SSDP: %d · ICMP TTL: %d (%.1f с)",
                    n_http, n_tls, n_ssdp, n_ttl, time.time() - t0)

        # --- Фаза 3c: SNMP, SMB, LLMNR ---
        logger.info("Фаза 3c: SNMP, SMB, LLMNR")
        t0 = time.time()

        def _snmp_smb_llmnr(dev):
            extra = {"snmp": None, "smb": None, "llmnr": ""}
            if HAS_SNMPGET:
                extra["snmp"] = snmp_probe(dev["ip"])
            if HAS_IMPACKET:
                ports_set = {p["port"] for p in dev.get("open_ports", [])
                             if isinstance(p, dict)}
                if 445 in ports_set:
                    extra["smb"] = smb_probe(dev["ip"])
            if not dev.get("hostname") and not dev.get("friendly_name"):
                extra["llmnr"] = llmnr_probe(dev["ip"])
            logger.debug("%s: проверки 3c — snmp=%s, smb=%s, llmnr=%s",
                         dev["ip"], "да" if extra["snmp"] else "нет",
                         "да" if extra["smb"] else "нет",
                         extra["llmnr"] or "—")
            return dev["ip"], extra

        with ThreadPoolExecutor(max_workers=20) as ex:
            for ip, extra in ex.map(_snmp_smb_llmnr, online_devices):
                dev = by_ip[ip]
                if extra["snmp"]:
                    dev["snmp"] = extra["snmp"]
                if extra["smb"]:
                    dev["smb"] = extra["smb"]
                if extra["llmnr"] and not dev.get("hostname"):
                    dev["hostname"] = extra["llmnr"]
                    logger.debug("%s: имя через LLMNR: %s", ip,
                                 extra["llmnr"])
                if (extra["smb"] and extra["smb"].get("server_name")
                        and not dev.get("hostname")):
                    dev["hostname"] = extra["smb"]["server_name"]
                    logger.debug("%s: имя через SMB: %s", ip,
                                 extra["smb"]["server_name"])

        n_snmp = sum(1 for d in online_devices if d.get("snmp"))
        n_smb  = sum(1 for d in online_devices if d.get("smb"))
        _log_phase("snmp_smb", t0, snmp=n_snmp, smb=n_smb)
        logger.info("SNMP: %d · SMB: %d (%.1f с)", n_snmp, n_smb, time.time() - t0)
    elif enable_ports and not HAS_NMAP:
        logger.warning("python-nmap не установлен — сканирование портов пропущено.")
    else:
        logger.info("Фаза 3/4: Сканирование портов отключено (--enable-ports).")

    # ---------- Сборка: online + offline ----------
    online_ips = {d["ip"] for d in online_devices}
    offline_devices = []
    for ip, entry in known_devices.items():
        if ip in online_ips or not isinstance(entry, dict):
            continue
        try:
            ip_obj = IPv4Address(ip)
        except (ValueError, TypeError):
            logger.debug("Реестровая запись %s пропущена: некорректный IPv4", ip)
            continue
        # Реестр общий для всех сканов. Устройства из другой подсети не
        # являются offline-устройствами текущего снимка: иначе они ломают
        # счётчик «свободно» и сравнение при смене --subnet.
        if ip_obj not in network:
            continue
        offline_devices.append({
            "ip":            ip,
            "macs":          entry.get("macs", []),
            "hostname":      entry.get("hostname", ""),
            "friendly_name": entry.get("friendly_name", ""),
            "manufacturer":  entry.get("manufacturer", ""),
            "device_type":   entry.get("device_type", ""),
            "model":         entry.get("model", ""),
            "os":            entry.get("os", ""),
            "confidence":    entry.get("confidence"),
            "open_ports":    entry.get("open_ports", []),
            "banners":       entry.get("banners", {}),
            "snmp":          entry.get("snmp", {}),
            "smb":           entry.get("smb"),
            "conflict":      False,
            "status":        STATUS_OFFLINE,
            "online":        False,
            "passive_only":  False,
            "last_seen":     entry.get("last_seen", ""),
        })
    offline_devices.sort(key=lambda d: IPv4Address(d["ip"]))

    if offline_devices:
        logger.info("Известных, но не отвечающих: %d", len(offline_devices))
        for d in offline_devices:
            name = d["friendly_name"] or d["hostname"] or "(без имени)"
            logger.info("  %-15s %-25s MAC: %s  (последний раз: %s)",
                        d["ip"], name, ", ".join(d["macs"]) or "—", d["last_seen"])

    snapshot = {
        "timestamp":     timestamp,
        "subnet":        str(network),
        "ip_version":    4,
        "devices":       online_devices + offline_devices,
        "online_count":  len(online_devices),
        "offline_count": len(offline_devices),
        "passive_count": passive_count,
        "total_hosts":   len(list(network.hosts())),
    }
    logger.info("phase=scan duration=%.2f online=%d offline=%d hosts=%d",
                time.time() - scan_start, len(online_devices),
                len(offline_devices), snapshot["total_hosts"])
    return snapshot, online_devices


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_NMAP      = {HAS_NMAP}")
    print(f"HAS_SNMPGET   = {HAS_SNMPGET}")
    print(f"HAS_IMPACKET  = {HAS_IMPACKET}")
    print("Импорт модуля успешен. build_snapshot готов к вызову.")
