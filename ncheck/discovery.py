#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — обнаружение хостов и сервисов.

Содержит:
  • arp_scan            — ARP-скан подсети (чанками, с прогресс-баром)
  • arp_probe_single    — ARP-запрос к одному IP
  • quick_arp_test      — быстрый ARP-тест (используется в diagnose)
  • passive_discovery   — пассивное обнаружение (mDNS/SSDP/NetBIOS/LLMNR)
  • passive_watch_ip    — пассивное прослушивание одного IP
  • scan_ports          — скан портов одного IP (nmap)
  • scan_ports_batch    — параллельный скан портов нескольких IP
  • format_ports        — компактная строка «80(http), 443(https)»

Флаг:
  HAS_NMAP — установлен ли python-nmap
"""

import logging
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Network, IPv4Address

from scapy.all import ARP, Ether, srp, sniff, IP, UDP

try:
    from scapy.layers.netbios import NBNSQueryRequest, NBNSQueryResponse
except Exception:
    NBNSQueryRequest = NBNSQueryResponse = None

try:
    import nmap
    HAS_NMAP = True
except Exception:
    nmap = None
    HAS_NMAP = False

from ncheck import settings
from ncheck.utils import _progress_bar, _safe_attr

logger = logging.getLogger(__name__)


# ---------- ARP-скан ----------
def arp_scan(subnet, chunk_size=None, workers=None):
    """ARP-скан подсети. Отправляет запросы чанками по chunk_size адресов.

    При ``workers`` > 1 чанки обрабатываются параллельно через
    ``ThreadPoolExecutor``. Это безопасно: scapy-функция ``srp`` на каждый
    вызов создаёт собственный L2-сокет (``iface.l2socket()``) и закрывает его
    после, поэтому одновременные вызовы из разных потоков сокет не делят.
    ``workers <= 1`` — последовательный скан (прежнее поведение).

    Число воркеров по умолчанию берётся из ``limits.arp_workers``;
    значение 1 отключает параллелизм. Сбой отдельного чанка не прерывает
    скан — он логируется и пропускается.

    Возвращает dict {ip: [mac1, mac2, ...]} — отсортированные уникальные MAC.
    Несколько MAC на IP — признак конфликта.
    """
    if chunk_size is None:
        chunk_size = settings.get("limits.chunk_size")
    chunk_timeout = settings.get("limits.chunk_timeout")
    if workers is None:
        workers = settings.get("limits.arp_workers", 1)
    network = IPv4Network(subnet, strict=False)
    hosts = [str(ip) for ip in network.hosts()]
    total = len(hosts)
    chunks = [hosts[i:i + chunk_size] for i in range(0, total, chunk_size)]
    ip_to_macs = {}
    done = 0

    def _scan_chunk(chunk):
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=chunk)
        try:
            answered, _ = srp(pkt, timeout=chunk_timeout, verbose=False)
        except Exception as e:
            logger.warning("ARP-чанк %s… не удался: %s", chunk[0], e)
            return []
        return answered

    def _consume(answered):
        nonlocal done
        for _, received in answered:
            ip = received[ARP].psrc
            mac = received[ARP].hwsrc.upper()
            ip_to_macs.setdefault(ip, []).append(mac)
        done = min(done + chunk_size, total)
        logger.debug("ARP-скан: %s", _progress_bar(done, total))

    if workers > 1 and len(chunks) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(chunks))) as ex:
            for answered in ex.map(_scan_chunk, chunks):
                _consume(answered)
    else:
        for chunk in chunks:
            _consume(_scan_chunk(chunk))

    for ip in ip_to_macs:
        ip_to_macs[ip] = sorted(set(ip_to_macs[ip]))
    return ip_to_macs


def arp_probe_single(ip, timeout=2.0):
    """ARP-запрос к одному IP. Возвращает отсортированный список MAC."""
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    answered, _ = srp(pkt, timeout=timeout, verbose=False)
    macs = set()
    for _, received in answered:
        macs.add(received[ARP].hwsrc.upper())
    return sorted(macs)


def quick_arp_test(target_ip, timeout=2.0):
    """Быстрый ARP-тест для диагностики: печатает результат в stdout.

    Возвращает True, если получен хотя бы один ARP-ответ, иначе False.
    """
    try:
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_ip)
        answered, _ = srp(pkt, timeout=timeout, verbose=False)
        if answered:
            for _, recv in answered:
                mac = _safe_attr(recv[ARP], "hwsrc", "?") if recv.haslayer(ARP) else "?"
                logger.info("ARP-ответ от %s -> %s", target_ip, mac)
            return True
        logger.warning("Нет ARP-ответа от %s", target_ip)
        return False
    except Exception as e:
        logger.warning("ARP-тест не удался: %s", e)
        return False


# ---------- Пассивное обнаружение ----------
def passive_discovery(subnet, interface=None, timeout=15):
    """Пассивно слушает широковещательный трафик и собирает IP.

    Засекаются mDNS (5353), SSDP (1900), LLMNR (5355), NetBIOS (137).
    Возвращает множество IP-адресов, принадлежащих указанной подсети.

    ⚠️ В WSL mirrored broadcast часто не доходит до виртуального eth0 —
    функция может вернуть 0. Это ограничение платформы, не баг.
    """
    if timeout <= 0:
        return set()
    network = IPv4Network(subnet, strict=False)
    found_ips = set()

    def handler(pkt):
        try:
            if not pkt.haslayer(IP):
                return
            src = pkt[IP].src
            try:
                if IPv4Address(src) not in network:
                    return
            except Exception:
                return
            hit = False
            if pkt.haslayer(UDP):
                if pkt[UDP].dport in (5353, 1900, 5355):
                    hit = True
            if NBNSQueryRequest is not None and (
                pkt.haslayer(NBNSQueryRequest)
                or pkt.haslayer(NBNSQueryResponse)
            ):
                hit = True
            if hit:
                found_ips.add(src)
        except Exception:
            pass

    try:
        sniff(iface=interface, prn=handler, timeout=timeout, store=False)
    except Exception as e:
        logger.warning("Пассивное обнаружение не удалось: %s", e)
    return found_ips


def passive_watch_ip(ip, interface=None, timeout=5):
    """Слушает трафик и возвращает True, если пакеты от IP были замечены."""
    seen = {"hit": False}

    def handler(pkt):
        try:
            if pkt.haslayer(IP) and pkt[IP].src == ip:
                seen["hit"] = True
        except Exception:
            pass

    try:
        sniff(iface=interface, prn=handler, timeout=timeout, store=False)
    except Exception as e:
        logger.warning("Пассивное прослушивание: %s", e)
    return seen["hit"]


# ---------- Сканирование портов (nmap) ----------
def _scan_ports_impl(ip, ports, arguments):
    """Внутренняя: один nmap.PortScanner на IP. Возвращает список открытых портов.

    Использует по-хост-цикл (проверенно работает в mirrored WSL).
    """
    if nmap is None:
        return []
    result = []
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=ip, ports=ports, arguments=arguments)
        if ip not in nm.all_hosts():
            return result
        for proto in nm[ip].all_protocols():
            for port, info in nm[ip][proto].items():
                if info.get("state") == "open":
                    result.append({
                        "port":    port,
                        "service": info.get("name", "") or "",
                        "product": info.get("product", "") or "",
                        "version": info.get("version", "") or "",
                    })
    except Exception:
        pass
    result.sort(key=lambda x: x["port"])
    return result


def scan_ports(ip, ports=None, arguments=None):
    """Скан портов одного IP. Возвращает список [{port, service, product, version}].

    Используется в режиме инспекции (один IP).
    """
    if ports is None:
        ports = settings.get("scan.ports")
    if arguments is None:
        arguments = settings.get("scan.nmap_args")
    return _scan_ports_impl(ip, ports, arguments)


def scan_ports_batch(ips, ports=None, arguments=None, max_workers=20):
    """Параллельный скан портов нескольких IP.

    Каждый IP сканируется отдельным nmap.PortScanner, но все — параллельно
    через ThreadPoolExecutor. В 5–8 раз быстрее последовательного цикла.

    ⚠️ Почему не `nmap.scan(hosts='a,b,c')`: в mirrored WSL nmap молча
    возвращает пустой результат при списке хостов через запятую. По-хост-цикл
    этой проблемы не имеет.

    Возвращает {ip: [port_dict, ...]}.
    """
    if nmap is None or not ips:
        return {ip: [] for ip in ips}

    if ports is None:
        ports = settings.get("scan.ports")
    if arguments is None:
        arguments = settings.get("scan.nmap_args")

    def scan_one(ip):
        return ip, _scan_ports_impl(ip, ports, arguments)

    results = {ip: [] for ip in ips}
    workers = min(max_workers, max(1, len(ips)))
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for ip, ports_found in ex.map(scan_one, ips):
                results[ip] = ports_found
    except Exception as e:
        logger.warning("Параллельный nmap: %s", e)
    return results


def format_ports(ports):
    """Компактная строка вида «80(http), 443(https), 22(ssh)» или «—»."""
    if not ports:
        return "—"
    parts = []
    for p in ports:
        s = p.get("service") or ""
        parts.append(f"{p['port']}({s})" if s else str(p["port"]))
    return ", ".join(parts)


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_NMAP = {HAS_NMAP}")
    print("scapy    = OK (ARP, Ether, srp, sniff, IP, UDP импортированы)")

    # Формат портов
    assert format_ports([]) == "—"
    assert format_ports([{"port": 80, "service": "http"}]) == "80(http)"
    assert format_ports([{"port": 22, "service": ""}]) == "22"
    assert format_ports([
        {"port": 80, "service": "http"},
        {"port": 443, "service": "https"},
    ]) == "80(http), 443(https)"
    print("[✓] format_ports — OK")

    # ARP-функции доступны (не вызываем — нужна сеть)
    assert callable(arp_scan)
    assert callable(arp_probe_single)
    assert callable(quick_arp_test)
    print("[✓] ARP-функции доступны")

    # Пассив и порты
    assert callable(passive_discovery)
    assert callable(passive_watch_ip)
    assert callable(scan_ports)
    assert callable(scan_ports_batch)
    print("[✓] Функции пассива и порт-скана доступны")

    print("\nВсе проверки discovery.py пройдены.")
