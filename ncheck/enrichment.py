#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — обогащение данных о хостах.

Содержит:
  • enrich_device                      — hostlens + reverse DNS + OUI
  • resolve_hostnames_via_windows      — DNS PTR через PowerShell (WSL)
  • resolve_hostnames_via_netbios      — NetBIOS через nmblookup (параллельно)
  • llmnr_probe                        — LLMNR PTR-запрос (multicast)
  • grab_http_info / grab_tls_info / grab_banner_simple
  • grab_ssh_host_key                    — отпечаток SSH host-key (п. 2.4)
  • grab_ssdp / ping_ttl / ttl_to_os
  • gather_banners                     — собирает всё в один dict
  • format_banners_for_excel           — сжатые строки для Excel
  • snmp_probe / format_snmp_for_excel — SNMP v2c (snmpget)
  • smb_probe  / format_smb_for_excel  — SMB / CIFS (impacket)

Флаги (экспортируются для других модулей):
  HAS_HOSTLENS      — установлен ли hostlens
  HAS_MAC_VENDOR    — установлен ли mac-vendor-lookup
  HAS_SNMPGET       — есть ли системный snmpget
  HAS_IMPACKET      — установлен ли impacket

Все внешние зависимости опциональны: если чего-то нет —
соответствующие функции тихо возвращают пустой результат.
"""

import asyncio
import base64
import hashlib
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading

from ncheck import metrics, settings
from ncheck.utils import _safe_attr, is_wsl

logger = logging.getLogger(__name__)


# ---------- Опциональные зависимости ----------
try:
    from hostlens import HostLens as _HostLens
    HAS_HOSTLENS = True
except Exception:
    _HostLens = None
    HAS_HOSTLENS = False


def _run_coroutine(coro_func):
    """Запускает корутину в выделенном event loop.

    Обычно это ``asyncio.run``. Если в текущем потоке уже есть запущенный
    event loop (вызов из async-контекста), корутина выполняется в отдельном
    потоке со своим loop — так не возникает
    ``RuntimeError: asyncio.run() cannot be called from a running event loop``.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_func())
    box = {}

    def _target():
        try:
            box["result"] = asyncio.run(coro_func())
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _hl_identify(ip, mode="fast"):
    """Вызывает HostLens с поддержкой режима сканирования.

    Модульная функция hostlens.identify() не принимает mode, поэтому
    нужен клиент HostLens. Его асинхронный API запускаем из синхронного
    кода; батчем по многим IP занимается :func:`_hl_identify_batch`.
    """
    return _run_coroutine(lambda: _HostLens().identify(ip, mode=mode))


async def _hl_identify_many(ips, mode, max_concurrent):
    """hostlens.identify для всех IP в одном event loop.

    Число одновременных запросов ограничено семафором ``max_concurrent``.
    Возвращает {ip: результат_identify}; при ошибке конкретного хоста — None.
    """
    semaphore = asyncio.Semaphore(max_concurrent)
    client = _HostLens()
    results = {}

    async def _one(ip):
        async with semaphore:
            try:
                results[ip] = await client.identify(ip, mode=mode)
            except Exception as exc:
                logger.debug("hostlens: identify(%s) не удался: %s",
                             ip, exc)
                results[ip] = None

    await asyncio.gather(*(_one(ip) for ip in ips))
    return results


def _hl_identify_batch(ips, mode="fast", max_concurrent=32):
    """Пакетный вызов hostlens для набора IP в одном event loop."""
    if not ips:
        return {}
    return _run_coroutine(
        lambda: _hl_identify_many(ips, mode, max_concurrent)
    )

try:
    from mac_vendor_lookup import MacLookup as _MacLookup
    _mac_lookup = _MacLookup()
    try:
        _mac_lookup.lookup("00:00:00:00:00:00")
    except Exception:
        pass
    HAS_MAC_VENDOR = True
except Exception:
    _mac_lookup = None
    HAS_MAC_VENDOR = False

try:
    from impacket.smbconnection import SMBConnection as _SMBConnection
    HAS_IMPACKET = True
except Exception:
    _SMBConnection = None
    HAS_IMPACKET = False

HAS_SNMPGET = bool(shutil.which("snmpget"))


# ---------- Обогащение: hostlens + reverse DNS + OUI ----------
def _empty_profile():
    """Пустой профиль со всеми гарантированными ключами."""
    return {
        "hostname":      "",
        "friendly_name": "",
        "manufacturer":  "",
        "device_type":   "",
        "model":         "",
        "os":            "",
        "confidence":    None,
    }


def _apply_hostlens(profile, dev):
    """Переносит результат hostlens.identify в профиль (пропуская None)."""
    if dev is None:
        return
    profile["hostname"]      = _safe_attr(dev, "hostname", "")      or ""
    profile["friendly_name"] = _safe_attr(dev, "friendly_name", "") or ""
    profile["manufacturer"]  = _safe_attr(dev, "manufacturer", "")  or ""
    profile["device_type"]   = _safe_attr(dev, "device_type", "")   or ""
    profile["model"]         = _safe_attr(dev, "model", "")         or ""
    profile["os"]            = _safe_attr(dev, "os", "")            or ""
    conf = _safe_attr(dev, "confidence", None)
    profile["confidence"] = float(conf) if conf is not None else None


def _apply_dns_fallback(profile, ip):
    """reverse DNS — fallback для имени, если hostlens не дал."""
    if profile["hostname"]:
        return
    previous_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(settings.get("limits.hostname_timeout"))
        hostname, _, _ = socket.gethostbyaddr(ip)
        profile["hostname"] = hostname or ""
        if hostname:
            logger.debug("reverse DNS %s -> %s", ip, hostname)
    except Exception as e:
        logger.debug("reverse DNS %s не сработал: %s", ip, e)
    finally:
        # Не оставляем процессу изменённый глобальный таймаут сокетов.
        socket.setdefaulttimeout(previous_timeout)


def _apply_oui_fallback(profile, macs):
    """mac-vendor-lookup — fallback для производителя, если hostlens не дал."""
    if profile["manufacturer"] or not macs:
        return
    if not HAS_MAC_VENDOR:
        logger.debug("mac-vendor-lookup недоступен — OUI для %s пропущен", macs[0])
        return
    try:
        org = _mac_lookup.lookup(macs[0])
        if org:
            profile["manufacturer"] = org
            logger.debug("OUI %s -> %s", macs[0], org)
        else:
            logger.debug("OUI %s: производитель не найден", macs[0])
    except Exception as e:
        # Пункт 3.2: сбой OUI-lookup — ошибка обогащения в метриках.
        # (Отказ reverse DNS обычен и ошибкой не считается.)
        metrics.ENRICHMENT_ERRORS.inc(reason="oui")
        logger.debug("OUI-поиск по %s не удался: %s", macs[0], e)


def enrich_device(ip, macs, mode="fast"):
    """Базовое обогащение одного устройства.

    Источники (по порядку):
      1. hostlens (режим fast/normal/deep) — friendly_name, manufacturer,
         device_type, model, os, confidence, hostname
      2. reverse DNS через socket.gethostbyaddr — если hostlens не дал имени
      3. mac-vendor-lookup по MAC — если hostlens не дал производителя

    Возвращает dict с ключами:
        hostname, friendly_name, manufacturer, device_type, model, os, confidence
    Все поля гарантированно присутствуют (пустые строки / None).

    Для батча IP используйте :func:`enrich_devices` — она вызывает hostlens
    в одном event loop вместо ``asyncio.run`` на каждый хост.
    """
    profile = _empty_profile()
    if HAS_HOSTLENS:
        try:
            _apply_hostlens(profile, _hl_identify(ip, mode=mode))
            logger.debug("%s: hostlens применил профиль (hostname=%r, тип=%r)",
                         ip, profile["hostname"],
                         profile["device_type"])
        except Exception as e:
            # Пункт 3.2: сбой hostlens — ошибка обогащения в метриках.
            metrics.ENRICHMENT_ERRORS.inc(reason="hostlens")
            logger.debug("hostlens identify(%s) не удался: %s",
                         ip, e)
    else:
        logger.debug("hostlens не установлен — обогащение %s через DNS/OUI", ip)
    _apply_dns_fallback(profile, ip)
    _apply_oui_fallback(profile, macs)
    return profile


def enrich_devices(ips, macs_by_ip=None, mode="fast", max_concurrent=None):
    """Пакетное обогащение нескольких устройств.

    Отличие от цикла по :func:`enrich_device`: hostlens вызывается для всех
    IP в одном event loop (одновременность ограничена семафором
    ``max_concurrent``), тогда как ``enrich_device`` в цикле создавал бы
    ``asyncio.run`` на каждый хост. Reverse DNS и OUI применяются по
    каждому устройству как fallback.

    Возвращает {ip: profile} в том же формате, что и :func:`enrich_device`.
    """
    if macs_by_ip is None:
        macs_by_ip = {}
    if max_concurrent is None:
        max_concurrent = settings.get("limits.enrich_max_concurrent")
    ips = list(ips)
    profiles = {ip: _empty_profile() for ip in ips}

    if HAS_HOSTLENS and ips:
        try:
            hl_results = _hl_identify_batch(
                ips, mode=mode, max_concurrent=max_concurrent
            )
        except Exception as e:
            # Пункт 3.2: сбой батч-обогащения hostlens — в метриках.
            metrics.ENRICHMENT_ERRORS.inc(reason="hostlens")
            logger.warning("hostlens batch-обогащение не удалось: %s", e)
            hl_results = {}
        for ip in ips:
            _apply_hostlens(profiles[ip], hl_results.get(ip))
    elif ips:
        logger.debug("hostlens не установлен — батч-обогащение через DNS/OUI")

    for ip in ips:
        _apply_dns_fallback(profiles[ip], ip)
        _apply_oui_fallback(profiles[ip], macs_by_ip.get(ip))
    logger.debug("Обогащение профилей завершено: хостов %d (hostlens=%s)",
                 len(ips), HAS_HOSTLENS)
    return profiles


# ---------- Резолвинг имён: Windows DNS, NetBIOS, LLMNR ----------
_powershell_warned = False


def _find_powershell():
    """Ищет PowerShell, доступный из WSL.
    Под sudo PATH пересоздаётся, поэтому сначала ищем по абсолютным путям.
    """
    for name in ("powershell.exe", "pwsh.exe"):
        try:
            found = shutil.which(name)
            if found:
                return found
        except Exception as e:
            logger.debug("Поиск %s в PATH не удался: %s", name, e)
    for path in (
        "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
        "/mnt/c/Program Files/PowerShell/7/pwsh.exe",
        "/mnt/c/Program Files/PowerShell/7-preview/pwsh.exe",
        "/mnt/c/Program Files (x86)/PowerShell/7/pwsh.exe",
    ):
        import os
        if os.path.exists(path):
            return path
    return None


def resolve_hostnames_via_windows(ips, timeout=120):
    """Резолвит PTR-записи через Windows DNS (Resolve-DnsName).

    Быстро, но работает только если в сети есть зона обратного просмотра
    или DNS-сервер (AD) отвечает на PTR-запросы.

    Возвращает {ip: hostname}; пустой dict, если PowerShell недоступен
    или DNS ничего не вернул.
    """
    global _powershell_warned
    if not is_wsl() or not ips:
        return {}

    ps_exe = _find_powershell()
    if ps_exe is None:
        if not _powershell_warned:
            logger.warning("PowerShell не найден ни в PATH, ни в /mnt/c/...")
            _powershell_warned = True
        return {}

    ips_ps = ",".join(f"'{ip}'" for ip in ips)
    ps_script = (
        f"$ips = @({ips_ps});"
        f"$r = @{{}};"
        f"foreach ($ip in $ips) {{"
        f"  try {{"
        f"    $rec = Resolve-DnsName -Name $ip -Type PTR -DnsOnly "
        f"-QuickTimeout -ErrorAction Stop;"
        f"    if ($rec -and $rec[0].NameHost) {{ $r[$ip] = $rec[0].NameHost }}"
        f"  }} catch {{ }}"
        f"}};"
        f"if ($r.Count -gt 0) {{ $r | ConvertTo-Json -Compress }} else {{ '{{}}' }}"
    )
    try:
        out = subprocess.check_output(
            [ps_exe, "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            stderr=subprocess.DEVNULL, timeout=timeout, text=True,
        ).strip()
        if not out or out == "{}":
            logger.debug("Windows DNS: PTR-записи не получены")
            return {}
        import json
        data = json.loads(out)
        if isinstance(data, dict):
            logger.debug("Windows DNS: разрешено имён %d", len(data))
            return data
        logger.debug("Windows DNS: неожиданный формат ответа")
        return {}
    except subprocess.TimeoutExpired:
        logger.warning("Windows-резолвер: таймаут (%s с)", timeout)
        return {}
    except Exception as e:
        logger.warning("Windows-резолвер: %s", e)
        return {}


def resolve_hostnames_via_netbios(ips, timeout=2, max_workers=None):
    """Резолвит NetBIOS-имена через `nmblookup -A` (параллельно).

    Работает поверх UDP 137, не требует DNS. Покрывает Windows-ПК,
    контроллеры домена и большинство принтеров.

    Возвращает {ip: hostname}. Требует пакет `samba-common-bin`.
    """
    if not shutil.which("nmblookup"):
        logger.debug("nmblookup не найден — NetBIOS-резолвинг пропущен")
        return {}
    if not ips:
        return {}

    if max_workers is None:
        max_workers = settings.get("limits.netbios_max_workers")

    from concurrent.futures import ThreadPoolExecutor

    def probe_one(ip):
        try:
            proc = subprocess.run(
                ["nmblookup", "-A", ip],
                capture_output=True, text=True, timeout=timeout,
            )
            if proc.returncode != 0:
                return ip, None
            for line in proc.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) < 2:
                    continue
                # parts[0] = имя, parts[1] = тип (<00>, <20>, <1c>...)
                # Берём УНИКАЛЬНУЮ запись <00>, без <GROUP>
                if parts[1] == "<00>" and "<GROUP>" not in parts:
                    name = parts[0].strip()
                    if name and name != ip and "<" not in name:
                        logger.debug("NetBIOS %s -> %s", ip, name)
                        return ip, name
        except Exception as e:
            logger.debug("NetBIOS-опрос %s не удался: %s", ip, e)
            return ip, None
        return ip, None

    result = {}
    workers = min(max_workers, max(1, len(ips)))
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for ip, name in ex.map(probe_one, ips):
                if name:
                    result[ip] = name
    except Exception as e:
        logger.warning("Параллельный NetBIOS: %s", e)
    logger.debug("NetBIOS-резолвинг: разрешено %d из %d",
                 len(result), len(ips))
    return result


def llmnr_probe(ip, timeout=2):
    """LLMNR PTR-запрос (multicast 224.0.0.252:5355).

    В WSL mirrored может не работать (multicast через виртуальный интерфейс
    часто не проходит). Не критично — используется как третий fallback.
    """
    try:
        from scapy.all import IP, UDP, DNS, DNSQR, send, sniff
        from threading import Thread
    except Exception as e:
        logger.debug("scapy недоступен — LLMNR-проба %s пропущена: %s",
                     ip, e)
        return ""

    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    found = {"name": ""}

    def _listener():
        try:
            pkts = sniff(
                filter="udp port 5355", timeout=timeout, store=True,
                lfilter=lambda p: p.haslayer(DNS) and p[DNS].ancount > 0,
            )
            for pkt in pkts:
                try:
                    dns = pkt[DNS]
                    for i in range(dns.ancount):
                        ans = dns.an[i]
                        if ans.type == 12 and hasattr(ans, "rdata"):
                            found["name"] = str(ans.rdata).rstrip(".")
                            return
                except Exception as e:
                    logger.debug("LLMNR: разбор пакета не удался: %s", e)
                    continue
        except Exception as e:
            logger.debug("LLMNR-слушатель для %s не сработал: %s",
                         ip, e)

    listener = Thread(target=_listener, daemon=True)
    listener.start()
    try:
        pkt = (
            IP(dst="224.0.0.252", ttl=1)
            / UDP(sport=5355, dport=5355)
            / DNS(id=0, qr=0, opcode=0, rd=1,
                  qd=DNSQR(qname=rev, qtype="PTR"))
        )
        send(pkt, verbose=False)
        listener.join(timeout + 1)
    except Exception as e:
        logger.debug("LLMNR-запрос к %s не отправлен: %s", ip, e)
    if found["name"]:
        logger.debug("LLMNR %s -> %s", ip, found["name"])
    else:
        logger.debug("LLMNR %s: имени не получено", ip)
    return found["name"]


# ---------- Баннеры: HTTP, TLS, SSH/FTP/VNC, SSDP, TTL ----------
def grab_http_info(ip, port, timeout=2):
    """GET / → server, title, auth_realm (из первого 8 КБ ответа)."""
    info = {"server": "", "title": "", "auth_realm": ""}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(
                f"GET / HTTP/1.0\r\nHost: {ip}\r\n"
                f"User-Agent: NetworkCheck/1.0\r\n\r\n".encode()
            )
            data = b""
            while len(data) < 8192:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
        text = data.decode("utf-8", errors="replace")
        head, _, body = text.partition("\r\n\r\n")
        for line in head.splitlines():
            low = line.lower()
            if low.startswith("server:"):
                info["server"] = line.split(":", 1)[1].strip()[:200]
            elif low.startswith("www-authenticate:"):
                info["auth_realm"] = line.split(":", 1)[1].strip()[:200]
        m = re.search(r"<title[^>]*>(.*?)</title>", body,
                      re.IGNORECASE | re.DOTALL)
        if m:
            info["title"] = re.sub(r"\s+", " ", m.group(1).strip())[:200]
    except Exception as e:
        logger.debug("HTTP-баннер %s:%s не получен: %s", ip, port, e)
    return info


def grab_tls_info(ip, port, timeout=3):
    """Извлекает subject/issuer/SAN/notAfter из TLS-сертификата."""
    info = {"subject": "", "issuer": "", "san": [], "not_after": ""}

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

        if not der_cert:
            return info

        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID

            cert = x509.load_der_x509_certificate(der_cert)

            try:
                attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                if attrs:
                    info["subject"] = attrs[0].value
            except Exception as e:
                logger.debug("TLS %s:%s: subject не разобран: %s",
                             ip, port, e)

            try:
                attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                if attrs:
                    info["issuer"] = attrs[0].value
            except Exception as e:
                logger.debug("TLS %s:%s: issuer не разобран: %s",
                             ip, port, e)

            try:
                not_after = getattr(cert, "not_valid_after_utc", None)

                if not_after is None:
                    not_after = getattr(cert, "not_valid_after", None)

                if not_after:
                    info["not_after"] = not_after.strftime("%Y-%m-%d %H:%M:%S")
            except Exception as e:
                logger.debug("TLS %s:%s: срок действия не разобран: %s",
                             ip, port, e)

            try:
                ext = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                )
                info["san"] = ext.value.get_values_for_type(x509.DNSName)
            except Exception as e:
                logger.debug("TLS %s:%s: SAN не разобран: %s",
                             ip, port, e)

        except Exception as e:
            logger.debug("cryptography недоступен — сертификат %s:%s не разобран: %s", ip, port, e)

    except Exception as e:
        logger.debug("TLS %s:%s: соединение/рукопожатие не удалось: %s",
                     ip, port, e)

    return info


def grab_banner_simple(ip, port, timeout=2):
    """Баннер для SSH/FTP/SMTP/VNC — просто читаем что прислали."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            data = s.recv(1024)
        return data.decode("utf-8", errors="replace").strip()[:200]
    except Exception as e:
        logger.debug("Баннер %s:%s не прочитан: %s", ip, port, e)
        return ""


# ---------- SSH host keys (направление 2, п. 2.4) ----------

# RFC 3526, группа 14 (2048-bit MODP, генератор 2) — fallback для
# diffie-hellman-group14-sha256, когда cryptography недоступен.
_DH_GROUP14_P_HEX = (
    "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1"
    "29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD"
    "EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245"
    "E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED"
    "EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D"
    "C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F"
    "83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D"
    "670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B"
    "E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9"
    "DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510"
    "15728E5A 8AACAA68 FFFFFFFF FFFFFFFF"
)
_DH_GROUP14_P = int(_DH_GROUP14_P_HEX.replace(" ", ""), 16)
_DH_GROUP14_G = 2

_SSH_MSG_KEXINIT = 20
_SSH_MSG_KEXDH_INIT = 30
_SSH_MSG_KEXDH_REPLY = 31

_SSH_CLIENT_HOSTKEYS = ("ssh-ed25519,ssh-rsa,ecdsa-sha2-nistp256,"
                        "ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,ssh-dss")
_SSH_CLIENT_CIPHERS = "aes128-ctr,aes256-ctr,aes192-ctr,aes256-cbc"
_SSH_CLIENT_MACS = "hmac-sha2-256,hmac-sha2-512,hmac-sha1"
_SSH_CLIENT_BANNER = "SSH-2.0-NetworkCheck_0.1"


def _ssh_recv_exact(sock, count):
    """Читает ровно ``count`` байт из сокета."""
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("SSH: соединение закрыто")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _ssh_read_line(sock):
    """Читает строку до перевода строки (SSH IDENT-баннеры)."""
    buf = bytearray()
    while not buf.endswith(b"\n"):
        byte = sock.recv(1)
        if not byte:
            raise ConnectionError("SSH: соединение закрыто при чтении строки")
        buf.extend(byte)
        if len(buf) > 256:
            raise ValueError("SSH: слишком длинная строка")
    return bytes(buf).strip()


def _ssh_read_packet(sock):
    """Читает один бинарный пакет SSH (до NEWKEYS — без шифрования)."""
    header = _ssh_recv_exact(sock, 4)
    length = int.from_bytes(header, "big")
    if length < 5 or length > 262144:
        raise ValueError("SSH: некорректная длина пакета: %d" % length)
    body = _ssh_recv_exact(sock, length)
    padding_length = body[0]
    payload = body[1:length - padding_length]
    if not payload:
        raise ValueError("SSH: пустой пакет")
    return payload


def _ssh_write_packet(sock, payload):
    """Отправляет один нешифрованный пакет SSH (блок 8 байт, padding >= 4)."""
    padding_length = 8 - ((5 + len(payload)) % 8)
    if padding_length < 4:
        padding_length += 8
    padding = bytes((i * 7 + 3) % 251 for i in range(padding_length))
    packet = bytes([padding_length]) + payload + padding
    sock.sendall(len(packet).to_bytes(4, "big") + packet)


def _ssh_str(data):
    """Кодирует строку SSH (uint32 длина + байты)."""
    return len(data).to_bytes(4, "big") + data


def _ssh_mpint(value):
    """Кодирует неотрицательное целое как SSH mpint."""
    if value == 0:
        return (0).to_bytes(4, "big")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return _ssh_str(raw)


def _ssh_read_string(payload, offset):
    """Читает SSH-строку по смещению; возвращает (байты, новое смещение)."""
    if offset + 4 > len(payload):
        raise ValueError("SSH: обрезанная строка в пакете")
    length = int.from_bytes(payload[offset:offset + 4], "big")
    if length > 65536 or offset + 4 + length > len(payload):
        raise ValueError("SSH: некорректная строка в пакете")
    return payload[offset + 4:offset + 4 + length], offset + 4 + length


def _ssh_build_kexinit(kex_algorithms):
    """Собирает SSH_MSG_KEXINIT клиента."""
    payload = bytes([_SSH_MSG_KEXINIT]) + os.urandom(16)
    for text in (
        kex_algorithms,
        _SSH_CLIENT_HOSTKEYS,
        _SSH_CLIENT_CIPHERS,
        _SSH_CLIENT_CIPHERS,
        _SSH_CLIENT_MACS,
        _SSH_CLIENT_MACS,
        "none",
        "none",
        "",
        "",
    ):
        payload += _ssh_str(text.encode("ascii"))
    return payload + bytes([0]) + (0).to_bytes(4, "big")


def _ssh_parse_kexinit(payload):
    """Разбирает SSH_MSG_KEXINIT; возвращает список из 10 наборов алгоритмов."""
    if not payload or payload[0] != _SSH_MSG_KEXINIT:
        raise ValueError("SSH: ответ не KEXINIT")
    lists = []
    offset = 17
    for _ in range(10):
        text, offset = _ssh_read_string(payload, offset)
        names = text.decode("ascii", errors="replace").split(",")
        lists.append([name for name in names if name])
    return lists


def _ssh_pick_kex(client_kex, server_lists):
    """Первый kex-алгоритм клиента, присутствующий в списке сервера."""
    server_kex = server_lists[0] if server_lists else []
    for name in client_kex:
        if name in server_kex:
            return name
    return ""


def _ssh_host_key_info(k_s_blob):
    """Разбирает blob host-key: (key_type, key_bits)."""
    key_type, offset = _ssh_read_string(k_s_blob, 0)
    key_type = key_type.decode("ascii", errors="replace")
    bits = None
    try:
        if key_type == "ssh-rsa":
            n_blob, _ = _ssh_read_string(k_s_blob, offset)
            bits = int.from_bytes(n_blob, "big").bit_length()
        elif key_type == "ssh-ed25519":
            key_blob, _ = _ssh_read_string(k_s_blob, offset)
            bits = len(key_blob) * 8
        elif key_type.startswith("ecdsa-sha2-nistp"):
            bits = {"ecdsa-sha2-nistp256": 256,
                    "ecdsa-sha2-nistp384": 384,
                    "ecdsa-sha2-nistp521": 521}.get(key_type)
        elif key_type == "ssh-dss":
            bits = 1024
    except (ValueError, IndexError):
        bits = None
    return key_type, bits


def _ssh_fingerprint(k_s_blob):
    """SHA256-отпечаток host-key в формате ssh-keygen -lf."""
    digest = hashlib.sha256(k_s_blob).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return "SHA256:" + encoded


def grab_ssh_host_key(ip, port=22, timeout=3):
    """Отпечаток SSH host-key устройства (направление 2, п. 2.4).

    Выполняет минимальное рукопожатие SSH-2.0 (IDENT + KEXINIT + обмен
    ключами) без аутентификации сервера: для инвентаризации важен сам
    host-key как устойчивый отпечаток устройства (переживает смену MAC,
    сетевой карты и DHCP). Поддерживаются curve25519-sha256 (через
    cryptography — базовая зависимость) и fallback
    diffie-hellman-group14-sha256 (чистая арифметика Python).

    Возвращает dict:
        fingerprint   str     "SHA256:..." — формат ssh-keygen -lf
        key_type      str     "ssh-ed25519" / "ssh-rsa" / ...
        key_bits      int|None
        server_banner str     IDENT-строка SSH-сервера
        kex           str     согласованный алгоритм обмена ключами
    При любой ошибке возвращает пустой dict (тихий отказ, как у других
    зондов).
    """
    info = {}
    sock = None
    try:
        try:
            from cryptography.hazmat.primitives.asymmetric.x25519 import (
                X25519PrivateKey,
            )
            x25519_available = True
        except Exception:
            X25519PrivateKey = None
            x25519_available = False

        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.settimeout(timeout)

        # 1. IDENT-обмен.
        sock.sendall((_SSH_CLIENT_BANNER + "\r\n").encode("ascii"))
        server_banner = _ssh_read_line(sock).decode("utf-8", errors="replace")
        info["server_banner"] = server_banner[:120]
        if not server_banner.startswith("SSH-"):
            raise ValueError("SSH: ответ не SSH IDENT")

        # 2. KEXINIT-обмен и согласование алгоритмов.
        if x25519_available:
            client_kex = ["curve25519-sha256",
                          "curve25519-sha256@libssh.org",
                          "diffie-hellman-group14-sha256"]
        else:
            client_kex = ["diffie-hellman-group14-sha256"]
        _ssh_write_packet(sock, _ssh_build_kexinit(",".join(client_kex)))
        server_lists = _ssh_parse_kexinit(_ssh_read_packet(sock))
        kex = _ssh_pick_kex(client_kex, server_lists)
        if not kex:
            raise ValueError("SSH: нет общего алгоритма обмена ключами")
        info["kex"] = kex

        # 3. Обмен ключами; подпись сервера не проверяем — для отпечатка
        #    нужен только blob host-key.
        if kex.startswith("curve25519"):
            from cryptography.hazmat.primitives.serialization import (
                Encoding, PublicFormat,
            )
            private = X25519PrivateKey.generate()
            q_c = private.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw)
            _ssh_write_packet(
                sock, bytes([_SSH_MSG_KEXDH_INIT]) + _ssh_str(q_c))
            reply = _ssh_read_packet(sock)
            if reply[0] != _SSH_MSG_KEXDH_REPLY:
                raise ValueError("SSH: сервер не ответил KEXDH_REPLY")
            _q_s, offset = _ssh_read_string(reply, 1)
            k_s_blob, offset = _ssh_read_string(reply, offset)
            _ssh_read_string(reply, offset)  # подпись — не проверяем
        elif kex == "diffie-hellman-group14-sha256":
            private_value = int.from_bytes(os.urandom(32), "big") | (1 << 255)
            e_value = pow(_DH_GROUP14_G, private_value, _DH_GROUP14_P)
            _ssh_write_packet(
                sock, bytes([_SSH_MSG_KEXDH_INIT]) + _ssh_mpint(e_value))
            reply = _ssh_read_packet(sock)
            if reply[0] != _SSH_MSG_KEXDH_REPLY:
                raise ValueError("SSH: сервер не ответил KEXDH_REPLY")
            k_s_blob, offset = _ssh_read_string(reply, 1)
            f_blob, offset = _ssh_read_string(reply, offset)
            if not f_blob:
                raise ValueError("SSH: пустой публичный ключ сервера")
        else:
            raise ValueError("SSH: неподдерживаемый kex: %s" % kex)

        if not k_s_blob:
            raise ValueError("SSH: пустой host-key")
        key_type, bits = _ssh_host_key_info(k_s_blob)
        info["fingerprint"] = _ssh_fingerprint(k_s_blob)
        info["key_type"] = key_type
        info["key_bits"] = bits
    except Exception as e:
        logger.debug("SSH %s:%s: host-key не получен: %s", ip, port, e)
        return {}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return info


def grab_ssdp(ip, timeout=2):
    """SSDP M-SEARCH → парсим ответ (Location, Server, ST),
    затем GET Location (UPnP XML) — модель, friendlyName, serialNumber.
    """
    result = {
        "server": "", "location": "", "st": "",
        "model": "", "friendly_name": "", "manufacturer": "",
        "serial": "", "udn": "",
    }
    try:
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 2\r\n"
            "ST: upnp:rootdevice\r\n"
            "\r\n"
        ).encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(msg, (ip, 1900))
            data, _ = s.recvfrom(4096)
        finally:
            s.close()
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            low = line.lower()
            if low.startswith("server:"):
                result["server"] = line.split(":", 1)[1].strip()
            elif low.startswith("location:"):
                result["location"] = line.split(":", 1)[1].strip()
            elif low.startswith("st:"):
                result["st"] = line.split(":", 1)[1].strip()
    except Exception as e:
        logger.debug("SSDP-запрос к %s без ответа: %s", ip, e)
        return result

    if result["location"]:
        try:
            import urllib.request
            from urllib.parse import urlparse

            # Location приходит из недоверенного ответа устройства:
            # читать по нему локальные file:/// и подобные URL нельзя.
            if urlparse(result["location"]).scheme.lower() not in ("http", "https"):
                raise ValueError("SSDP Location: поддерживаются только HTTP(S)")

            with urllib.request.urlopen(result["location"],
                                        timeout=timeout) as resp:
                xml = resp.read(8192).decode("utf-8", errors="replace")
            for tag, key in [
                ("modelName",    "model"),
                ("friendlyName", "friendly_name"),
                ("manufacturer", "manufacturer"),
                ("serialNumber", "serial"),
                ("UDN",          "udn"),
            ]:
                m = re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", xml,
                              re.IGNORECASE | re.DOTALL)
                if m:
                    result[key] = m.group(1).strip()[:200]
        except Exception as e:
            logger.debug("SSDP Location %s не разобран: %s",
                         result["location"], e)
    logger.debug("SSDP %s: server=%r, st=%r, модель=%r", ip,
                 result["server"], result["st"], result["model"])
    return result


def ping_ttl(ip, timeout=1.0):
    """Возвращает TTL из ICMP-ответа (через Scapy). None при недоступности."""
    try:
        from scapy.all import IP, ICMP, sr1
        reply = sr1(IP(dst=ip) / ICMP(), timeout=timeout, verbose=False)
        if reply and reply.haslayer(IP):
            logger.debug("ICMP-эхо %s: TTL=%d", ip, reply[IP].ttl)
            return reply[IP].ttl
    except Exception as e:
        logger.debug("ICMP TTL для %s не получен: %s", ip, e)
    return None


def ttl_to_os(ttl):
    """Грубая оценка ОС по TTL (стандартные значения 64/128/255)."""
    if ttl is None:
        return ""
    if ttl <= 64:
        return "Linux/Unix"
    if ttl <= 128:
        return "Windows"
    if ttl <= 255:
        return "Network device / Unix"
    return ""


def gather_banners(ip, open_ports, timeout=2):
    """Собирает баннеры со всех открытых портов + SSDP + TTL.

    Возвращает dict:
        http    {port: {server, title, auth_realm}}
        tls     {port: {subject, issuer, san, not_after}}
        simple  {port: "строка баннера"}
        ssdp    {…} | None
        ttl     int | None
        os_guess str
    """
    banners = {
        "http":     {},
        "tls":      {},
        "ssh":      {},
        "simple":   {},
        "ssdp":     None,
        "ttl":      None,
        "os_guess": "",
    }
    ports = [p["port"] for p in open_ports if isinstance(p, dict)]

    # HTTP
    for port in ports:
        if port in (80, 8000, 8080, 8888):
            info = grab_http_info(ip, port, timeout)
            if any(info.values()):
                banners["http"][port] = info

    # HTTPS / TLS
    for port in ports:
        if port in (443, 8443, 9443):
            info = grab_tls_info(ip, port, timeout)
            if any(info.values()):
                banners["tls"][port] = info

    # SSH host keys (направление 2, п. 2.4): устойчивый отпечаток
    for port in ports:
        if port in (22, 2222):
            info = grab_ssh_host_key(ip, port, timeout)
            if info:
                banners["ssh"][port] = info

    # Простые баннеры (SSH/FTP/SMTP/VNC/MySQL)
    for port in ports:
        if port in (21, 22, 25, 110, 143, 587, 993, 995, 3306, 5900):
            b = grab_banner_simple(ip, port, timeout)
            if b:
                banners["simple"][port] = b

    # SSDP — независимо от портов
    try:
        ssdp = grab_ssdp(ip, timeout)
        if any(v for v in ssdp.values()):
            banners["ssdp"] = ssdp
    except Exception as e:
        logger.debug("SSDP для %s не сработал: %s", ip, e)

    # TTL (ICMP)
    try:
        ttl = ping_ttl(ip, timeout)
        banners["ttl"] = ttl
        banners["os_guess"] = ttl_to_os(ttl)
    except Exception as e:
        logger.debug("TTL для %s не определён: %s", ip, e)

    logger.debug("Баннеры %s: http=%d, tls=%d, ssh=%d, simple=%d, ssdp=%s, ttl=%s, ос=%r",
                 ip, len(banners["http"]), len(banners["tls"]),
                 len(banners["ssh"]),
                 len(banners["simple"]),
                 "да" if banners["ssdp"] else "нет",
                 banners["ttl"], banners["os_guess"])
    return banners


def format_banners_for_excel(banners):
    """Сжимает словарь баннеров в короткие строки для Excel-столбцов."""
    if not banners:
        return {
            "http": "", "tls": "", "ssh": "", "simple": "",
            "ssdp": "", "ttl": "", "os_guess": "",
        }
    out = {}

    http_parts = []
    for port, info in banners.get("http", {}).items():
        bits = []
        if info.get("server"):
            bits.append(f"Server={info['server']}")
        if info.get("title"):
            bits.append(f"Title={info['title']}")
        if info.get("auth_realm"):
            bits.append(f"Auth={info['auth_realm'][:60]}")
        http_parts.append(f"{port}: " + "; ".join(bits))
    out["http"] = " | ".join(http_parts)

    tls_parts = []
    for port, info in banners.get("tls", {}).items():
        bits = []
        if info.get("subject"):
            bits.append(f"CN={info['subject']}")
        if info.get("issuer"):
            bits.append(f"Issuer={info['issuer']}")
        if info.get("san"):
            bits.append("SAN=" + ",".join(info["san"][:3]))
        if info.get("not_after"):
            bits.append(f"до {info['not_after']}")
        tls_parts.append(f"{port}: " + "; ".join(bits))
    out["tls"] = " | ".join(tls_parts)

    ssh_parts = []
    for port, info in banners.get("ssh", {}).items():
        bits = []
        if info.get("key_type"):
            bits.append(str(info["key_type"]))
        if info.get("fingerprint"):
            bits.append(str(info["fingerprint"])[:31])
        if info.get("server_banner"):
            bits.append(str(info["server_banner"])[:40])
        ssh_parts.append(f"{port}: " + "; ".join(bits))
    out["ssh"] = " | ".join(ssh_parts)

    simple_parts = []
    for port, b in banners.get("simple", {}).items():
        line = b.replace("\r", "").replace("\n", " ")[:100]
        simple_parts.append(f"{port}: {line}")
    out["simple"] = " | ".join(simple_parts)

    ssdp = banners.get("ssdp")
    if ssdp:
        bits = []
        for key, label in [
            ("friendly_name", "Name"),
            ("model",         "Model"),
            ("manufacturer",  "Mfr"),
            ("server",        "Server"),
            ("serial",        "SN"),
            ("location",      "Location"),
        ]:
            if ssdp.get(key):
                bits.append(f"{label}={ssdp[key]}")
        out["ssdp"] = "; ".join(bits)
    else:
        out["ssdp"] = ""

    ttl = banners.get("ttl")
    out["ttl"] = str(ttl) if ttl is not None else ""
    out["os_guess"] = banners.get("os_guess", "")
    return out


# ---------- SNMP v2c ----------
_SNMP_OIDS = [
    (".1.3.6.1.2.1.1.1.0", "sysDescr"),
    (".1.3.6.1.2.1.1.5.0", "sysName"),
    (".1.3.6.1.2.1.1.2.0", "sysObjectID"),
    (".1.3.6.1.2.1.1.6.0", "sysLocation"),
    (".1.3.6.1.2.1.1.3.0", "sysUpTime"),
]


def snmp_probe(ip, communities=("public", "private", ""), timeout=2):
    """SNMP v2c через `snmpget` (subprocess).

    Пробует community по очереди. Возвращает dict с полями
        sysDescr, sysName, sysObjectID, sysLocation, sysUpTime, community
    или None, если snmpget недоступен / устройство не отвечает.
    """
    if not HAS_SNMPGET:
        logger.debug("snmpget не найден — SNMP-проба %s пропущена", ip)
        return None

    oids = [oid for oid, _ in _SNMP_OIDS]
    oid_map = dict(_SNMP_OIDS)

    for community in communities:
        if not community:
            continue
        try:
            proc = subprocess.run(
                ["snmpget", "-v2c", "-On",
                 f"-c{community}", f"-t{timeout}", "-r0",
                 ip] + oids,
                capture_output=True, text=True, timeout=timeout + 3,
                errors="replace",
            )
        except Exception as e:
            logger.debug("snmpget для %s не отработал: %s", ip, e)
            return None

        if proc.returncode != 0 or not proc.stdout:
            logger.debug("snmpget %s: пустой ответ (rc=%s)", ip,
                         proc.returncode)
            continue

        result = {}
        for line in proc.stdout.splitlines():
            if " = " not in line:
                continue
            key_part, _, value_part = line.partition(" = ")
            key_part = key_part.strip()
            if key_part not in oid_map:
                continue
            key = oid_map[key_part]

            value = value_part
            for prefix in ("STRING:", "Hex-STRING:", "INTEGER:", "Timeticks:",
                           "OID:", "Gauge32:", "Counter32:", "Counter64:",
                           "IpAddress:", "Network Address:", "Opaque:"):
                if value.startswith(prefix):
                    value = value[len(prefix):].strip()
                    break
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            if not value or "No Such Object" in value:
                continue
            result[key] = value[:200]

        if result:
            result["community"] = community
            logger.debug("SNMP %s: получены данные (ключей %d)", ip,
                         len(result))
            return result

    logger.debug("SNMP %s: данных не получено ни по одной community", ip)
    return None


def format_snmp_for_excel(snmp):
    """SNMP-данные → короткая строка для Excel-столбца «SNMP»."""
    if not snmp:
        return ""
    parts = []
    if snmp.get("sysDescr"):
        parts.append(f"Descr: {snmp['sysDescr'][:100]}")
    if snmp.get("sysName"):
        parts.append(f"Name: {snmp['sysName']}")
    if snmp.get("sysLocation"):
        parts.append(f"Loc: {snmp['sysLocation'][:60]}")
    if snmp.get("sysObjectID"):
        parts.append(f"OID: {snmp['sysObjectID']}")
    return "; ".join(parts)


# ---------- SMB / CIFS ----------
def smb_probe(ip, timeout=3):
    """SMB-проба через impacket (анонимно).

    Возвращает dict с полями:
        server_name  — NetBIOS-имя сервера
        domain       — домен (если удалось получить)
        os           — строка ОС (Windows 10, Server 2019…)
        shares       — список SMB-шар (часто пустой на анонимных)
    или None, если подключиться не удалось.
    """
    if not HAS_IMPACKET:
        logger.debug("impacket не установлен — SMB-проба %s пропущена", ip)
        return None

    result = {}
    conn = None
    try:
        conn = _SMBConnection("*SMBSERVER", ip, sess_port=445, timeout=timeout)

        for getter, key in [
            ("getServerName",   "server_name"),
            ("getServerDomain", "domain"),
            ("getServerOS",     "os"),
        ]:
            try:
                v = getattr(conn, getter)() or ""
                if v:
                    result[key] = str(v).strip()
            except Exception as e:
                logger.debug("SMB %s: свойство %s не получено: %s",
                             ip, getter, e)

        # Список шар — часто access denied на анонимных подключениях
        try:
            shares_raw = conn.listShares()
            share_list = []
            for share in shares_raw:
                try:
                    name = share["shi1_netname"]
                    if isinstance(name, bytes):
                        name = name.decode("utf-8", errors="ignore")
                    name = name.rstrip("\x00").strip()
                    remark = share.get("shi1_remark", "")
                    if isinstance(remark, bytes):
                        remark = remark.decode("utf-8", errors="ignore")
                    remark = remark.rstrip("\x00").strip()
                    if name:
                        share_list.append(
                            f"{name}" + (f" ({remark})" if remark else "")
                        )
                except Exception as e:
                    logger.debug("SMB %s: запись о шаре пропущена: %s",
                                 ip, e)
                    continue
            if share_list:
                result["shares"] = share_list[:15]
        except Exception as e:
            logger.debug("SMB %s: список шар недоступен: %s", ip, e)
    except Exception as e:
        logger.debug("SMB %s: подключение не удалось: %s", ip, e)
        return None
    finally:
        if conn is not None:
            try:
                conn.logoff()
            except Exception as e:
                logger.debug("SMB %s: logoff не выполнен: %s", ip, e)

    if result:
        logger.debug("SMB %s: сервер=%r, домен=%r, ОС=%r, шар %d", ip,
                     result.get("server_name"),
                     result.get("domain"), result.get("os"),
                     len(result.get("shares", [])))
    return result if result else None


def format_smb_for_excel(smb):
    """SMB-данные → короткая строка для Excel-столбца «SMB»."""
    if not smb:
        return ""
    parts = []
    if smb.get("server_name"):
        parts.append(f"NetBIOS: {smb['server_name']}")
    if smb.get("domain"):
        parts.append(f"Domain: {smb['domain']}")
    if smb.get("os"):
        parts.append(f"OS: {smb['os'][:60]}")
    if smb.get("shares"):
        shares_str = ", ".join(smb["shares"][:5])
        if len(smb["shares"]) > 5:
            shares_str += f" (+{len(smb['shares']) - 5})"
        parts.append(f"Shares: {shares_str}")
    return "; ".join(parts)


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_HOSTLENS      = {HAS_HOSTLENS}")
    print(f"HAS_MAC_VENDOR    = {HAS_MAC_VENDOR}")
    print(f"HAS_SNMPGET       = {HAS_SNMPGET}")
    print(f"HAS_IMPACKET      = {HAS_IMPACKET}")
    print(f"PowerShell        = {_find_powershell() or 'НЕ НАЙДЕН'}")

    # Форматтеры на пустых данных
    b = format_banners_for_excel({})
    assert b == {"http": "", "tls": "", "simple": "",
                 "ssdp": "", "ttl": "", "os_guess": ""}
    print("[✓] format_banners_for_excel({}) — OK")

    assert format_snmp_for_excel(None) == ""
    assert format_snmp_for_excel({}) == ""
    assert "Descr: Test" in format_snmp_for_excel(
        {"sysDescr": "Test Router", "sysName": "r1"}
    )
    print("[✓] format_snmp_for_excel — OK")

    assert format_smb_for_excel(None) == ""
    assert "NetBIOS: SRV01" in format_smb_for_excel(
        {"server_name": "SRV01", "shares": ["C$", "IPC$"]}
    )
    print("[✓] format_smb_for_excel — OK")

    # TTL → OS
    assert ttl_to_os(64) == "Linux/Unix"
    assert ttl_to_os(128) == "Windows"
    assert ttl_to_os(None) == ""
    print("[✓] ttl_to_os — OK")

    # Форматтеры баннеров на реалистичном примере
    demo = {
        "http": {"80": {"server": "nginx", "title": "Welcome",
                        "auth_realm": ""}},
        "tls":  {"443": {"subject": "example.local",
                         "issuer": "Example CA",
                         "san": ["example.local", "www.example.local"],
                         "not_after": "Dec 31 23:59:59 2027 GMT"}},
        "simple": {"22": "SSH-2.0-OpenSSH_9.6p1", "5900": "RFB 003.008"},
        "ssdp": {"friendly_name": "Printer", "model": "LaserJet 4100"},
        "ttl": 64,
        "os_guess": "Linux/Unix",
    }
    out = format_banners_for_excel(demo)
    assert "Server=nginx" in out["http"]
    assert "CN=example.local" in out["tls"]
    assert "SSH-2.0-OpenSSH_9.6p1" in out["simple"]
    assert "Model=LaserJet 4100" in out["ssdp"]
    assert out["ttl"] == "64"
    print("[✓] format_banners_for_excel (реалистичный пример) — OK")

    print("\nВсе проверки enrichment.py пройдены.")
