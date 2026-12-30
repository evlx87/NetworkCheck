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
  • ndp_passive_discovery — пассивное обнаружение IPv6 по NDP/mDNS (3.6)
  • scan_ports          — скан портов одного IP (nmap)
  • scan_ports_batch    — параллельный скан портов нескольких IP
  • format_ports        — компактная строка «80(http), 443(https)»

Флаг:
  HAS_NMAP — установлен ли python-nmap
"""

import logging
import os
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from ipaddress import (
    IPv4Network, IPv4Address, IPv6Network, IPv6Address,
)

from scapy.all import (
    ARP, Ether, ICMPv6ND_INDAdv, ICMPv6ND_INDSol, ICMPv6ND_NA,
    ICMPv6ND_NS, ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6ND_Redirect,
    IPv6, srp, sniff, IP, UDP,
)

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
        workers = settings.get("limits.arp_workers")
    network = IPv4Network(subnet, strict=False)
    hosts = [str(ip) for ip in network.hosts()]
    total = len(hosts)
    chunks = [hosts[i:i + chunk_size] for i in range(0, total, chunk_size)]
    logger.info("ARP-скан %s: хостов %d, чанков %d по %d, воркеров %d",
                network, total, len(chunks), chunk_size, workers)
    ip_to_macs = {}
    done = 0

    def _scan_chunk(chunk):
        logger.debug("ARP-чанк %s…%s: адресов %d", chunk[0],
                     chunk[-1], len(chunk))
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=chunk)
        try:
            answered, _ = srp(pkt, timeout=chunk_timeout, verbose=False)
        except Exception as e:
            logger.warning("ARP-чанк %s… не удался: %s", chunk[0], e)
            _warn_arp_permission(e)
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
    conflict_ips = [ip for ip, macs in ip_to_macs.items()
                    if len(macs) > 1]
    for ip in conflict_ips:
        logger.warning("Конфликт ARP: на %s отвечает несколько MAC: %s",
                       ip, ", ".join(ip_to_macs[ip]))
    logger.info("ARP-скан завершён: отвечают %d хостов, конфликтов %d",
                len(ip_to_macs), len(conflict_ips))
    return ip_to_macs


def arp_probe_single(ip, timeout=2.0):
    """ARP-запрос к одному IP. Возвращает отсортированный список MAC."""
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    answered, _ = srp(pkt, timeout=timeout, verbose=False)
    macs = set()
    for _, received in answered:
        macs.add(received[ARP].hwsrc.upper())
    logger.debug("ARP-зонд %s: уникальных MAC %d", ip, len(macs))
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
    logger.info("Пассивное обнаружение %s: прослушивание %d с",
                network, timeout)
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
                if src not in found_ips:
                    logger.debug("Пассивно замечен новый хост: %s", src)
                found_ips.add(src)
        except Exception as e:
            logger.debug("Пакет в пассивном обнаружении обработать не удалось: %s", e)

    try:
        sniff(iface=interface, prn=handler, timeout=timeout, store=False)
    except Exception as e:
        logger.warning("Пассивное обнаружение не удалось: %s", e)
    logger.info("Пассивное обнаружение завершено: замечено IP %d",
                len(found_ips))
    return found_ips


def passive_watch_ip(ip, interface=None, timeout=5):
    """Слушает трафик и возвращает True, если пакеты от IP были замечены."""
    seen = {"hit": False}
    logger.debug("Прослушивание трафика от %s: окно %d с", ip, timeout)

    def handler(pkt):
        try:
            if pkt.haslayer(IP) and pkt[IP].src == ip:
                seen["hit"] = True
                logger.debug("Замечен трафик от %s", ip)
        except Exception as e:
            logger.debug("Пакет в прослушивании %s обработать не удалось: %s", ip, e)

    try:
        sniff(iface=interface, prn=handler, timeout=timeout, store=False)
    except Exception as e:
        logger.warning("Пассивное прослушивание: %s", e)
    logger.info("Прослушивание %s завершено: %s", ip,
                "трафик замечен" if seen["hit"] else "тишина")
    return seen["hit"]


# ---------- Пассивное обнаружение IPv6 (этап 3.6) ----------
# Классы ICMPv6 Neighbor Discovery (типы 133–137: RS/RA/NS/NA/Redirect +
# IND-сообщения). MLD и Echo не входят: они не являются признаком
# соседства хоста. В scapy 2.8 нет общего базового класса ICMPv6,
# поэтому проверка — по наличию конкретного ND-класса.
NDP_CLASSES = (
    ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6ND_RS, ICMPv6ND_RA,
    ICMPv6ND_Redirect, ICMPv6ND_INDAdv, ICMPv6ND_INDSol,
)

# mDNS поверх IPv6: UDP 5353 (ff02::fb).
MDNS_PORT = 5353


def _ndp_packet_source(pkt):
    """Из IPv6-пакета NDP/mDNS достаёт (ip, mac); иначе None.

    MAC берётся из слоя Ether (присутствует при прослушивании реального
    интерфейса) и может отсутствовать (туннели). Функция работает с любым
    «пакетом» с интерфейсом scapy (haslayer/getitem) — это позволяет
    тестировать разбор без живой сети.
    """
    try:
        if not pkt.haslayer(IPv6):
            return None
        src = str(pkt[IPv6].src)
        mac = None
        if pkt.haslayer(Ether):
            hwsrc = getattr(pkt[Ether], "src", None)
            if hwsrc:
                mac = str(hwsrc).upper()

        is_ndp = any(pkt.haslayer(cls) for cls in NDP_CLASSES)
        if not is_ndp and pkt.haslayer(UDP):
            dport = getattr(pkt[UDP], "dport", None)
            sport = getattr(pkt[UDP], "sport", None)
            if MDNS_PORT in (dport, sport):
                is_ndp = True
        if not is_ndp:
            return None
        return src, mac
    except Exception as e:
        logger.debug("Разбор IPv6-пакета не удался: %s", e)
        return None


def ndp_passive_discovery(prefix, interface=None, timeout=15):
    """Пассивно обнаруживает IPv6-хосты по NDP/mDNS-трафику (этап 3.6).

    Слушает ICMPv6 Neighbor Discovery (NS/NA/RS/RA/Redirect) и mDNS
    (UDP 5353), собирает исходные адреса, принадлежащие ``prefix``.
    Возвращает {адрес: MAC} (MAC может быть None — например, туннельный
    адрес).

    Ограничения (для приёмки плана 3.6):
    • метод только пассивный: активный NDP-перебор /64 (1.8·10^19 адресов)
    практически невыполним, в отличие от ARP в IPv4;
    • хосты, молчавшие всё окно прослушивания, не обнаруживаются;
    • link-local (fe80::/10) не уникальны между каналами — для сквозной
    идентификации устройств предпочитать глобальные адреса.
    """
    if timeout <= 0:
        return {}
    network = IPv6Network(prefix, strict=False)
    logger.info("IPv6 NDP-обнаружение %s: прослушивание %d с",
                network, timeout)
    found = {}

    def handler(pkt):
        result = _ndp_packet_source(pkt)
        if result is None:
            return
        src, mac = result
        try:
            address = IPv6Address(src)
        except (TypeError, ValueError):
            return
        if address in network and src not in found:
            found[src] = mac
            logger.debug("IPv6 NDP: замечен хост %s (MAC: %s)", src,
                         mac or "нет")

    try:
        sniff(iface=interface, prn=handler, timeout=timeout, store=False)
    except Exception as e:
        logger.warning("IPv6-пассивное обнаружение не удалось: %s", e)
    logger.info("IPv6 NDP-обнаружение завершено: хостов %d",
                len(found))
    return found


# ---------- Уровень привилегий: root / CAP_NET_RAW для nmap и ARP ----------
# nmap отказывает raw-сканам (-sS и т.п.) при geteuid != 0, даже если у
# процесса есть CAP_NET_RAW: нужны флаг --privileged (до флагов скана) или
# переменная окружения NMAP_PRIVILEGED. ARP (scapy/srp) требует CAP_NET_RAW
# либо root. Ниже — единая точка адаптации под уровень привилегий.

_NMAP_PRIV_RAW_TOKENS = (
    "-sS", "-sA", "-sN", "-sF", "-sX", "-sM", "-sW", "-sO", "-sI",
    "-O", "--traceroute",
)

_cap_lock = threading.Lock()
_cap_state = {"checked": False, "has": False}
_priv_log = {"cap": False, "nocap": False}
_arp_perm_state = {"warned": False}


def has_raw_capability():
    """Есть ли у процесса CAP_NET_RAW (проба raw-сокета; кэшируется)."""
    with _cap_lock:
        if _cap_state["checked"]:
            return _cap_state["has"]
        has = False
        try:
            if os.name != "nt" and hasattr(socket, "AF_INET"):
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                     socket.IPPROTO_RAW)
                sock.close()
                has = True
        except Exception:
            has = False
        _cap_state["checked"] = True
        _cap_state["has"] = has
        return has


def prepare_nmap_args(arguments, euid=None, has_cap=None):
    """Подстройка nmap-аргументов под уровень привилегий процесса.

    • root (euid == 0) — аргументы без изменений;
    • не-root с CAP_NET_RAW — добавляется --privileged (raw-сканы работают);
    • не-root без CAP_NET_RAW — -sS заменяется на -sT (TCP-connect, работает
      без привилегий) с предупреждением.

    Возвращает (arguments, changed).
    """
    if not arguments:
        return arguments, False
    if euid is None:
        if os.name == "nt" or not hasattr(os, "geteuid"):
            return arguments, False
        euid = os.geteuid()
    if euid == 0:
        return arguments, False
    if not any(tok in arguments for tok in _NMAP_PRIV_RAW_TOKENS):
        return arguments, False
    if has_cap is None:
        has_cap = has_raw_capability()
    if has_cap:
        if "--privileged" in arguments:
            return arguments, False
        if not _priv_log["cap"]:
            _priv_log["cap"] = True
            logger.info("Наличие CAP_NET_RAW: nmap получит --privileged "
                        "(raw-сканы без root).")
        return "--privileged " + arguments, True
    if not _priv_log["nocap"]:
        _priv_log["nocap"] = True
        logger.warning("Нет root и CAP_NET_RAW: SYN-скан (-sS) недоступен, "
                       "используется TCP-connect (-sT). Для SYN-скана выдайте "
                       "процессу CAP_NET_RAW (systemd: "
                       "AmbientCapabilities=CAP_NET_RAW).")
    if "-sS" in arguments:
        return arguments.replace("-sS", "-sT"), True
    return arguments, False


def _warn_arp_permission(err):
    """Один раз подсказать про root/CAP_NET_RAW при EPERM на raw-сокете ARP."""
    code = getattr(err, "errno", None)
    if not (isinstance(err, PermissionError) or code == 1
            or "not permitted" in str(err).lower()):
        return
    if _arp_perm_state["warned"]:
        return
    _arp_perm_state["warned"] = True
    logger.warning("ARP-скану не хватает прав на raw-сокет: нужен root или "
                   "CAP_NET_RAW (systemd: AmbientCapabilities=CAP_NET_RAW; "
                   "docker: cap_add: NET_RAW + network_mode: host). Без этого "
                   "устройства не обнаруживаются.")


# ---------- Сканирование портов (nmap) ----------
def _scan_ports_impl(ip, ports, arguments):
    """Внутренняя: один nmap.PortScanner на IP. Возвращает список открытых портов.

    Использует по-хост-цикл (проверенно работает в mirrored WSL).
    """
    if nmap is None:
        logger.debug("nmap недоступен — скан портов %s пропущен", ip)
        return []
    arguments, _ = prepare_nmap_args(arguments)
    result = []
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=ip, ports=ports, arguments=arguments)
        if ip not in nm.all_hosts():
            logger.debug("nmap не вернул данные для %s", ip)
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
    except Exception as e:
        logger.warning("Скан портов %s не удался: %s", ip, e)
    result.sort(key=lambda x: x["port"])
    logger.debug("Скан портов %s: открытых портов %d", ip,
                 len(result))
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
    logger.info("Batch-скан портов: IP %d, воркеров %d",
                len(ips), workers)
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for ip, ports_found in ex.map(scan_one, ips):
                results[ip] = ports_found
                logger.debug("Порты %s: открытых %d", ip,
                             len(ports_found))
    except Exception as e:
        logger.warning("Параллельный nmap: %s", e)
    logger.info("Batch-скан портов завершён: открытых портов суммарно %d",
                sum(len(v) for v in results.values()))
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
