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
"""

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from ipaddress import IPv4Network, IPv4Address

from ncheck import settings
from ncheck.config import STATUS_CONFLICT, STATUS_OCCUPIED, STATUS_OFFLINE
from ncheck.utils import is_wsl
from ncheck.classifier import classify_device
from ncheck.discovery import (
    HAS_NMAP,
    arp_scan,
    passive_discovery,
    scan_ports_batch,
    format_ports,
)
from ncheck.enrichment import (
    HAS_SNMPGET,
    HAS_IMPACKET,
    enrich_device,
    gather_banners,
    snmp_probe,
    smb_probe,
    llmnr_probe,
    resolve_hostnames_via_windows,
    resolve_hostnames_via_netbios,
)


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
    network = IPv4Network(subnet, strict=False)
    timestamp = datetime.now().isoformat(timespec="seconds")

    # ---------- Фаза 1: ARP ----------
    print(f"[*] Фаза 1/4: ARP-сканирование {network}")
    t0 = time.time()
    ip_macs = arp_scan(subnet)
    print(f"    Отвечают на ARP: {len(ip_macs)} устройств ({time.time() - t0:.1f} с)")

    if len(ip_macs) == 0:
        print("[!] ARP-скан вернул 0 устройств. Возможные причины:")
        print("    - вы не в той подсети (проверьте --subnet);")
        print("    - WSL2 в режиме NAT (запустите: run.py --check);")
        print("    - нет прав root;")
        print("    - в сети действительно тишина (маловероятно).")

    # ---------- Фаза 1b: пассивное обнаружение ----------
    passive_count = 0
    if passive_timeout > 0:
        print(f"[*] Пассивное обнаружение ({passive_timeout} с) ...")
        passive_ips = passive_discovery(
            subnet, interface=interface, timeout=passive_timeout
        )
        new_ips = [ip for ip in passive_ips if ip not in ip_macs]
        for ip in new_ips:
            ip_macs[ip] = []
        passive_count = len(new_ips)
        print(f"    Всего замечено в трафике: {len(passive_ips)}, "
              f"из них не ответили на ARP: {passive_count}")

    # ---------- Фаза 2: обогащение профилей ----------
    ips_sorted = sorted(ip_macs.keys(), key=IPv4Address)
    total = len(ips_sorted)
    print(f"[*] Фаза 2/4: Обогащение профилей ({total} шт., режим: {enrich_mode})")
    t0 = time.time()
    online_devices = []
    for i, ip in enumerate(ips_sorted, 1):
        macs = ip_macs[ip]
        info = enrich_device(ip, macs, mode=enrich_mode)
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
        print(f"    [{i:>3}/{total}] {ip:<15} -> {name_display}{extra_str}{tag}")
    print(f"    Готово за {time.time() - t0:.1f} с")

    # ---------- Фаза 2b: резолвинг имён (только в WSL) ----------
    if is_wsl():
        unresolved = [
            d["ip"] for d in online_devices
            if not d.get("hostname") and not d.get("friendly_name")
        ]
        if unresolved:
            print(f"[*] Фаза 2b: Резолвинг имён через Windows "
                  f"({len(unresolved)} устройств)")
            t0 = time.time()
            win_names = resolve_hostnames_via_windows(unresolved)
            resolved = 0
            for d in online_devices:
                ip = d["ip"]
                if ip in win_names and win_names[ip] and not d.get("hostname"):
                    d["hostname"] = win_names[ip]
                    resolved += 1
            print(f"    DNS: разрешено {resolved}/{len(unresolved)} "
                  f"({time.time() - t0:.1f} с)")

            still_unresolved = [
                d["ip"] for d in online_devices
                if not d.get("hostname") and not d.get("friendly_name")
            ]
            if still_unresolved:
                print(f"    NetBIOS: пробую {len(still_unresolved)} оставшихся "
                      f"(параллельно, воркеров: "
                      f"{settings.get('limits.netbios_max_workers')})...")
                t0 = time.time()
                nb_names = resolve_hostnames_via_netbios(still_unresolved)
                nb_resolved = 0
                for d in online_devices:
                    ip = d["ip"]
                    if ip in nb_names and not d.get("hostname"):
                        d["hostname"] = nb_names[ip]
                        nb_resolved += 1
                print(f"    NetBIOS: разрешено {nb_resolved}/{len(still_unresolved)} "
                      f"({time.time() - t0:.1f} с)")

    # ---------- Фаза 3: порты + баннеры + SNMP/SMB/LLMNR ----------
    if enable_ports and HAS_NMAP:
        print(f"[*] Фаза 3/4: Сканирование портов (batch, "
              f"args: {nmap_args})")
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
                if not dev.get("device_type") or conf >= cur_conf:
                    dev["device_type"] = dtype
                    if conf > cur_conf:
                        dev["confidence"] = conf
            ports_str = format_ports(dev["open_ports"])
            tag = f"  [{dtype}]" if dtype else ""
            print(f"    [{i:>3}/{total}] {dev['ip']:<15} -> {ports_str}{tag}")
        print(f"    Готово за {time.time() - t0:.1f} с")

        # --- Фаза 3b: баннеры ---
        print("[*] Фаза 3b: Сбор баннеров, TLS, SSDP, TTL")
        t0 = time.time()

        def _gather(dev):
            return dev["ip"], gather_banners(
                dev["ip"], dev.get("open_ports", [])
            )

        with ThreadPoolExecutor(max_workers=20) as ex:
            for ip, banners in ex.map(_gather, online_devices):
                for dev in online_devices:
                    if dev["ip"] == ip:
                        dev["banners"] = banners
                        break

        n_http = sum(1 for d in online_devices
                     if d.get("banners", {}).get("http"))
        n_tls  = sum(1 for d in online_devices
                     if d.get("banners", {}).get("tls"))
        n_ssdp = sum(1 for d in online_devices
                     if d.get("banners", {}).get("ssdp"))
        n_ttl  = sum(1 for d in online_devices
                     if d.get("banners", {}).get("ttl"))
        print(f"    HTTP: {n_http} · TLS: {n_tls} · SSDP: {n_ssdp} · ICMP TTL: {n_ttl} "
              f"({time.time() - t0:.1f} с)")

        # --- Фаза 3c: SNMP, SMB, LLMNR ---
        print("[*] Фаза 3c: SNMP, SMB, LLMNR")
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
            return dev["ip"], extra

        with ThreadPoolExecutor(max_workers=20) as ex:
            for ip, extra in ex.map(_snmp_smb_llmnr, online_devices):
                for dev in online_devices:
                    if dev["ip"] != ip:
                        continue
                    if extra["snmp"]:
                        dev["snmp"] = extra["snmp"]
                    if extra["smb"]:
                        dev["smb"] = extra["smb"]
                    if extra["llmnr"] and not dev.get("hostname"):
                        dev["hostname"] = extra["llmnr"]
                    if (extra["smb"] and extra["smb"].get("server_name")
                            and not dev.get("hostname")):
                        dev["hostname"] = extra["smb"]["server_name"]
                    break

        n_snmp = sum(1 for d in online_devices if d.get("snmp"))
        n_smb  = sum(1 for d in online_devices if d.get("smb"))
        print(f"    SNMP: {n_snmp} · SMB: {n_smb} "
              f"({time.time() - t0:.1f} с)")
    elif enable_ports and not HAS_NMAP:
        print("[!] python-nmap не установлен — сканирование портов пропущено.")
    else:
        print("[i] Фаза 3/4: Сканирование портов отключено (--enable-ports).")

    # ---------- Сборка: online + offline ----------
    online_ips = {d["ip"] for d in online_devices}
    offline_devices = []
    for ip, entry in known_devices.items():
        if ip in online_ips or not isinstance(entry, dict):
            continue
        try:
            ip_obj = IPv4Address(ip)
        except (ValueError, TypeError):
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
        print(f"[i] Известных, но не отвечающих: {len(offline_devices)}")
        for d in offline_devices:
            name = d["friendly_name"] or d["hostname"] or "(без имени)"
            print(f"    {d['ip']:<15} {name:<25} "
                  f"MAC: {', '.join(d['macs']) or '—'}  "
                  f"(последний раз: {d['last_seen']})")

    snapshot = {
        "timestamp":     timestamp,
        "subnet":        str(network),
        "devices":       online_devices + offline_devices,
        "online_count":  len(online_devices),
        "offline_count": len(offline_devices),
        "passive_count": passive_count,
        "total_hosts":   len(list(network.hosts())),
    }
    return snapshot, online_devices


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_NMAP      = {HAS_NMAP}")
    print(f"HAS_SNMPGET   = {HAS_SNMPGET}")
    print(f"HAS_IMPACKET  = {HAS_IMPACKET}")
    print("Импорт модуля успешен. build_snapshot готов к вызову.")