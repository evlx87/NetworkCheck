#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Кроссплатформенный сбор инвентаря агента (Linux и Windows).

Агент только читает системную информацию и не выполняет управляющих команд.
Сырые серийные идентификаторы не передаются: hardware_id — SHA-256.
"""

import hashlib
import json
import logging
import os
import platform
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address
from pathlib import Path

from ncheck import __version__
from ncheck.agent_schema import REPORT_SCHEMA_VERSION, validate_report_payload

logger = logging.getLogger(__name__)


def _read_text(path, default=""):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return default


def _sha256(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _safe_int(value, default=0):
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _normalize_mac(value):
    if not isinstance(value, str):
        return ""
    mac = value.strip().replace("-", ":").upper()
    parts = mac.split(":")
    if len(parts) == 6 and all(len(p) == 2 for p in parts):
        try:
            int("".join(parts), 16)
        except ValueError:
            return ""
        return mac
    return ""


def _run_command(args, timeout=5):
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )
    except Exception as exc:
        # Утилита отсутствует или не запускается — частая причина
        # неполных данных; деталь каждой попытки держим на DEBUG.
        logger.debug("команда не запускается (%s): %s", args[0], exc)
        return ""
    if proc.returncode != 0:
        logger.debug("команда %s вернула код %s", args[0], proc.returncode)
        return ""
    return (proc.stdout or "").strip()


def _run_powershell(script, timeout=10):
    prefix = (
        "$ErrorActionPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    )
    for executable in ("powershell.exe", "powershell", "pwsh.exe", "pwsh"):
        out = _run_command(
            [executable, "-NoProfile", "-NonInteractive", "-Command",
             prefix + script],
            timeout=timeout,
        )
        if out:
            return out
    # Ни один вариант PowerShell не дал вывода: данные Windows будут
    # неполными (частая причина пропусков в инвентаре).
    logger.warning("PowerShell недоступен: сбор данных Windows будет неполным")
    return ""


# ---------- Windows ----------
def _windows_summary():
    script = (
        "$cs=Get-CimInstance Win32_ComputerSystem;"
        "$os=Get-CimInstance Win32_OperatingSystem;"
        "$bios=@(Get-CimInstance Win32_BIOS)[0];"
        "$cpu=@(Get-CimInstance Win32_Processor)[0];"
        "$ifaces=@(Get-CimInstance Win32_NetworkAdapterConfiguration "
        "-Filter 'IPEnabled=True' | ForEach-Object {"
        "  [pscustomobject]@{"
        "    Name=$_.Description;"
        "    MAC=$_.MACAddress;"
        "    IPs=@($_.IPAddress | Where-Object { $_ -match '\\.' })"
        "  }"
        "});"
        "[pscustomobject]@{"
        "  Computer=[pscustomobject]@{"
        "    Manufacturer=$cs.Manufacturer; Model=$cs.Model;"
        "    Domain=$cs.Domain; PartOfDomain=[bool]$cs.PartOfDomain;"
        "    TotalPhysicalMemory=$cs.TotalPhysicalMemory;"
        "    OSName=$os.Caption; OSVersion=$os.Version;"
        "    UUID=$bios.UUID; CPUName=$cpu.Name;"
        "  };"
        "  Interfaces=$ifaces"
        "} | ConvertTo-Json -Depth 6 -Compress"
    )
    raw = _run_powershell(script)
    if not raw:
        logger.debug("PowerShell вернул пустой сводки Windows")
        return {}, []
    try:
        data = json.loads(raw)
    except ValueError as exc:
        logger.warning("вывод PowerShell не разобран как JSON: %s", exc)
        return {}, []
    if not isinstance(data, dict):
        return {}, []
    computer = data.get("Computer")
    if not isinstance(computer, dict):
        computer = {}
    interfaces = data.get("Interfaces") or []
    if isinstance(interfaces, dict):
        interfaces = [interfaces]
    if not isinstance(interfaces, list):
        interfaces = []
    result = []
    for item in interfaces:
        if not isinstance(item, dict):
            continue
        ips = item.get("IPs") or []
        if isinstance(ips, str):
            ips = [ips]
        if not isinstance(ips, list):
            ips = []
        result.append({
            "name": str(item.get("Name") or ""),
            "mac": _normalize_mac(item.get("MAC")),
            "ips": [str(ip) for ip in ips if isinstance(ip, str)],
        })
    return computer, result


def _windows_uptime():
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetTickCount64() / 1000)
    except Exception as exc:
        logger.debug("uptime Windows недоступен: %s", exc)
        return None


def _windows_disks():
    disks = []
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
        mount = f"{letter}:\\"
        try:
            if os.path.exists(mount):
                entry = _disk_entry(mount, mount)
                if entry:
                    disks.append(entry)
        except OSError as exc:
            logger.debug("диск %s пропущен: %s", mount, exc)
            continue
    return disks


# ---------- Linux ----------
def _linux_os_release():
    values = {}
    for line in _read_text("/etc/os-release").splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _linux_domain(fqdn):
    domain = ""
    part = False
    if shutil.which("realm"):
        out = _run_command(["realm", "list"], timeout=2)
        if not out:
            logger.debug("realm list не вернул вывода (нет прав или realm нет)")
        if out and not out.lower().startswith("no realm"):
            part = True
            for line in out.splitlines():
                line = line.strip()
                if "realm-name:" in line:
                    domain = line.split("realm-name:", 1)[1].strip()
                    break
                if line and line.lower() != "no realms to list" and not domain:
                    domain = line.split()[0]
    if not domain:
        env_domain = os.environ.get("USERDNSDOMAIN", "").strip()
        if env_domain:
            domain = env_domain
            part = True
    if not domain:
        clean = fqdn.rstrip(".")
        if "." in clean and clean.lower() != "localhost":
            domain = clean.split(".", 1)[1]
    return domain.lower(), part


def _linux_hardware_id():
    for path in ("/sys/class/dmi/id/product_uuid", "/etc/machine-id",
                 "/var/lib/dbus/machine-id"):
        value = _read_text(path)
        if value:
            return _sha256(value.lower())
    # Нет ни DMI, ни machine-id (часто не хватает прав): hardware_id
    # выводится из MAC-узла — он менее устойчив к переустановке ОС.
    logger.warning("источники hardware_id недоступны, резерв от MAC-узла")
    return _sha256("mac:" + _normalize_mac(uuid.getnode().to_bytes(6, "big").hex(":")))


def _linux_cpu_model():
    lines = _read_text("/proc/cpuinfo").splitlines()
    # Приоритет значений: модель CPU важнее номера процессора — на x86
    # первая строка /proc/cpuinfo обычно «processor : 0», и прежний
    # однопроходный поиск возвращал «0» вместо модели.
    for wanted in ("model name", "hardware", "processor"):
        for line in lines:
            key, _, value = line.partition(":")
            if key.strip().lower() == wanted:
                value = value.strip()
                if value:
                    return value
    return platform.processor() or platform.machine() or ""


def _linux_memory_total():
    try:
        return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"))
    except (ValueError, OSError, AttributeError) as exc:
        logger.debug("sysconf недоступен, читаем /proc/meminfo: %s", exc)
        for line in _read_text("/proc/meminfo").splitlines():
            if line.startswith("MemTotal:"):
                try:
                    return int(line.split()[1]) * 1024
                except (IndexError, ValueError):
                    break
    logger.warning("не удалось определить объём памяти")
    return 0


def _linux_uptime():
    try:
        return int(float(_read_text("/proc/uptime").split()[0]))
    except (IndexError, ValueError, OverflowError) as exc:
        logger.debug("uptime не прочитан из /proc/uptime: %s", exc)
        return None


def _linux_ip_map():
    mapping = {}
    try:
        import ifaddr
        for adapter in ifaddr.get_adapters():
            ips = [ip.ip for ip in adapter.ips if isinstance(ip.ip, str)
                   and ":" not in ip.ip]
            if ips:
                mapping[adapter.name] = ips
    except Exception as exc:
        logger.debug("ifaddr недоступен: %s", exc)
    if not mapping:
        try:
            from ncheck.utils import get_local_interfaces
            for item in get_local_interfaces():
                mapping.setdefault(item["name"], []).append(item["ip"])
        except Exception as exc:
            logger.debug("резервный источник интерфейсов не сработал: %s", exc)
    if not mapping:
        logger.warning("не удалось получить IP-адреса интерфейсов")
    return mapping


def _linux_interfaces():
    mapping = _linux_ip_map()
    names = []
    try:
        names = [name for _, name in socket.if_nameindex()]
    except Exception as exc:
        logger.debug("if_nameindex недоступен: %s", exc)
    if not names:
        for path in ("/sys/class/net",):
            try:
                names = sorted(os.listdir(path))
            except OSError as exc:
                logger.debug("каталог %s не прочитан: %s", path, exc)
                names = []
    result = []
    for name in names:
        mac = _normalize_mac(_read_text(f"/sys/class/net/{name}/address"))
        ips = mapping.get(name, [])
        if not mac and not ips:
            continue
        result.append({"name": name, "mac": mac, "ips": list(ips)})
    if not result:
        logger.debug("ни один интерфейс не дал ни MAC, ни IP")
    return result


def _fallback_interfaces(hostname):
    ips = []
    try:
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if isinstance(ip, str) and ":" not in ip:
                ips.append(ip)
    except Exception as exc:
        logger.warning("DNS-разрешение хоста %s не удалось: %s", hostname, exc)
    raw_node = uuid.getnode().to_bytes(6, "big").hex(":")
    return [{"name": "default", "mac": _normalize_mac(raw_node),
             "ips": ips}]


def _default_route_ipv4():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1)
        sock.connect(("192.0.2.1", 80))  # UDP connect не отправляет пакет
        ip = sock.getsockname()[0]
        IPv4Address(ip)
        return ip
    except Exception as exc:
        logger.debug("IP маршрута по умолчанию не определён: %s", exc)
        return ""
    finally:
        sock.close()


def _choose_primary_ip(interfaces):
    all_ips = []
    for iface in interfaces:
        all_ips.extend(iface.get("ips") or [])
    candidate = _default_route_ipv4()
    if candidate and (candidate in all_ips or all_ips):
        return candidate
    for value in all_ips:
        try:
            ip = ip_address(value)
            if not ip.is_loopback and not ip.is_link_local and not ip.is_unspecified:
                return str(ip)
        except ValueError:
            continue
    for value in all_ips:
        try:
            ip = ip_address(value)
            if not ip.is_unspecified:
                return str(ip)
        except ValueError:
            continue
    return ""


def _disk_entry(path, mountpoint):
    try:
        usage = shutil.disk_usage(path)
    except OSError as exc:
        logger.debug("диск %s недоступен: %s", path, exc)
        return None
    if usage.total <= 0:
        return None
    return {
        "mountpoint": str(mountpoint),
        "total_bytes": int(usage.total),
        "used_bytes": int(usage.used),
        "free_bytes": int(usage.free),
    }


def _finalize_network(interfaces, primary_ip):
    """Ставит интерфейс основного IP первым и собирает MAC в том же порядке."""
    ordered = list(interfaces)
    if primary_ip:
        ordered.sort(key=lambda iface: primary_ip not in (iface.get("ips") or []))
    macs = []
    for iface in ordered:
        mac = _normalize_mac(iface.get("mac"))
        if mac:
            iface["mac"] = mac
            if mac not in macs:
                macs.append(mac)
        else:
            iface["mac"] = ""
    return ordered, macs


def _timed_step(label, func, *args, **kwargs):
    """Выполняет шаг сбора данных и логирует его длительность (DEBUG)."""
    started = time.monotonic()
    result = func(*args, **kwargs)
    logger.debug("шаг сбора '%s' занял %.3f с", label,
                 time.monotonic() - started)
    return result


# ---------- Расширения инвентаря (направление 2, п. 2.6) ----------

# Префиксы MAC-OUI известных платформ виртуализации.
_VM_OUI_PLATFORMS = {
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:1C:14": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "00:16:3E": "Xen",
    "00:15:5D": "Hyper-V",
    "00:1C:42": "Parallels",
    "52:54:00": "QEMU/KVM",
}

# Подстроки строк DMI/CIM (Manufacturer/Model), указывающие на ВМ.
_VM_DMI_MARKERS = (
    ("vmware", "VMware"),
    ("virtualbox", "VirtualBox"),
    ("innotek", "VirtualBox"),
    ("qemu", "QEMU/KVM"),
    ("bochs", "Bochs"),
    ("xen", "Xen"),
    ("hyper-v", "Hyper-V"),
    ("virtual machine", "Hyper-V"),
    ("kvm", "KVM"),
)


def _detect_virtualization(manufacturer, model, macs, cpuinfo=""):
    """Детект виртуализации: строки DMI/CIM, флаг hypervisor, MAC-OUI.

    Каждый вывод фиксируется в ``evidence``; если признаков ВМ нет,
    ``platform`` пуст и ``is_vm`` ложен (честное «не определено»,
    а не догадка).
    """
    evidence = []
    platform = ""
    text = f"{manufacturer} {model}".lower()
    for marker, name in _VM_DMI_MARKERS:
        if marker in text:
            platform = name
            evidence.append(f"DMI/CIM: {marker}")
            break
    if not platform and "hypervisor" in (cpuinfo or "").lower():
        platform = "Hypervisor"
        evidence.append("CPU: флаг hypervisor")
    if not platform:
        for mac in macs or []:
            oui = str(mac)[:8].upper()
            name = _VM_OUI_PLATFORMS.get(oui)
            if name:
                platform = name
                evidence.append(f"MAC OUI {oui}")
                break
    return {
        "is_vm": bool(platform),
        "platform": platform,
        "evidence": evidence,
    }


def _normalize_ports(ports):
    """Дедупликация, сортировка и ограничение списка портов."""
    unique = {}
    for item in ports:
        key = (item.get("protocol"), item.get("port"))
        if key not in unique:
            unique[key] = {"port": int(item["port"]),
                           "protocol": str(item["protocol"])}
    result = sorted(unique.values(),
                    key=lambda item: (item["protocol"], item["port"]))
    return result[:256]


def _linux_listening_ports():
    """Порты LISTEN/UDP из /proc/net/{tcp,tcp6,udp,udp6} (без субпроцессов)."""
    ports = []
    for path, proto, states in (
        ("/proc/net/tcp", "tcp", ("0A",)),      # TCP LISTEN
        ("/proc/net/tcp6", "tcp", ("0A",)),
        ("/proc/net/udp", "udp", ("07",)),      # UDP: связанный сокет
        ("/proc/net/udp6", "udp", ("07",)),
    ):
        for line in _read_text(path).splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] not in states:
                continue
            try:
                port = int(parts[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            if 0 < port < 65536:
                ports.append({"port": port, "protocol": proto})
    return _normalize_ports(ports)


def _windows_listening_ports_netstat():
    """Резервный источник портов: netstat -ano (только TCP LISTENING)."""
    out = _run_command(["netstat", "-ano"], timeout=10)
    ports = []
    for line in out.splitlines():
        parts = line.split()
        if (len(parts) >= 5 and parts[0].upper() == "TCP"
                and parts[3].upper() == "LISTENING"):
            try:
                # parts[1] — местный адрес («0.0.0.0:445» или «[::]:135»).
                port = int(parts[1].rsplit(":", 1)[1])
            except (IndexError, ValueError):
                continue
            if 0 < port < 65536:
                ports.append({"port": port, "protocol": "tcp"})
    return ports


def _windows_listening_ports():
    """Порты прослушивания Windows: Get-NetTCPConnection/Get-NetUDPEndpoint."""
    script = (
        "$t=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue"
        " | Select-Object -ExpandProperty LocalPort -Unique);"
        "$u=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue"
        " | Select-Object -ExpandProperty LocalPort -Unique);"
        "[pscustomobject]@{Tcp=$t;Udp=$u} | ConvertTo-Json -Compress"
    )
    raw = _run_powershell(script)
    ports = []
    if raw:
        try:
            data = json.loads(raw)
        except ValueError as exc:
            logger.warning("вывод PowerShell о портах не разобран: %s", exc)
            data = {}
        if isinstance(data, dict):
            for proto, key in (("tcp", "Tcp"), ("udp", "Udp")):
                values = data.get(key) or []
                if isinstance(values, (str, int)) and not isinstance(values, bool):
                    values = [values]
                if not isinstance(values, list):
                    continue
                for value in values:
                    if isinstance(value, bool):
                        continue
                    try:
                        port = int(value)
                    except (TypeError, ValueError):
                        continue
                    if 0 < port < 65536:
                        ports.append({"port": port, "protocol": proto})
    if not ports:
        # cmdlet недоступен (старая ОС) или дал пустой вывод — netstat.
        ports = _windows_listening_ports_netstat()
    return _normalize_ports(ports)


def _windows_updates():
    """Установленные обновления Windows (Get-HotFix), не более 100."""
    script = (
        "$hx=@(Get-HotFix -ErrorAction SilentlyContinue | "
        "Sort-Object InstalledOn -Descending | Select-Object -First 100 | "
        "ForEach-Object {"
        "  [pscustomobject]@{"
        "    HotFixId=$_.HotFixId;"
        "    InstalledOn="
        "if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') }"
        "else { '' };"
        "    Description=$_.Description"
        "  }"
        "});"
        "$hx | ConvertTo-Json -Depth 4 -Compress"
    )
    raw = _run_powershell(script)
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError as exc:
        logger.warning("вывод PowerShell об обновлениях не разобран: %s", exc)
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    updates = []
    for item in data:
        if not isinstance(item, dict):
            continue
        hotfix_id = str(item.get("HotFixId") or "")[:32]
        if not hotfix_id:
            continue
        updates.append({
            "hotfix_id": hotfix_id,
            "installed_on": str(item.get("InstalledOn") or "")[:10],
            "description": str(item.get("Description") or "")[:255],
        })
    return updates[:100]


def _linux_logged_in_users():
    """Залогиненные пользователи Linux: ``who``, резерв — ``users``."""
    users = []
    out = _run_command(["who"], timeout=5)
    if out:
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0] not in users:
                users.append(parts[0])
    else:
        out = _run_command(["users"], timeout=5)
        for name in out.split():
            if name and name not in users:
                users.append(name)
    return users[:64]


def _windows_logged_in_users():
    """Залогиненные пользователи Windows: разбор вывода ``qwinsta``."""
    out = _run_command(["qwinsta"], timeout=5)
    users = []
    for line in out.splitlines()[1:]:  # первая строка — заголовок
        parts = line.split()
        # Строка с пользователем: ">console имя 2 Active"; у служебных
        # строк («services») имя пользователя пусто, а на месте имени
        # стоит ID сессии — такую строку отсеивает isdigit() по 3-й позиции.
        if (len(parts) >= 4 and parts[2].isdigit() and parts[1] not in users):
            users.append(parts[1])
    return users[:64]
def collect_inventory():
    """Собирает неинтрузивный инвентарь текущего компьютера."""
    started = time.monotonic()
    system = platform.system()
    hostname = socket.gethostname()
    try:
        fqdn = socket.getfqdn()
    except Exception as exc:
        logger.debug("getfqdn не удался, fqdn равна hostname: %s", exc)
        fqdn = hostname
    logger.info("сбор инвентаря начат: хост=%s, система=%s", hostname, system)

    if system == "Windows":
        computer, interfaces = _timed_step("windows-cim", _windows_summary)
        if not interfaces:
            logger.warning("сводка Windows не дала интерфейсов, "
                           "используем запасной источник")
            interfaces = _fallback_interfaces(hostname)
        domain = str(computer.get("Domain") or "")
        part_of_domain = bool(computer.get("PartOfDomain", False))
        os_family = "windows"
        os_name = str(computer.get("OSName") or platform.system())
        os_version = str(computer.get("OSVersion") or platform.release())
        manufacturer = str(computer.get("Manufacturer") or "")
        model = str(computer.get("Model") or "")
        raw_uuid = str(computer.get("UUID") or "").strip()
        cleaned_uuid = raw_uuid.replace("-", "").strip("0F").upper()
        hardware_id = (_sha256(raw_uuid.lower()) if cleaned_uuid
                       else _sha256("node:" + str(uuid.getnode())))
        cpu_model = str(computer.get("CPUName") or platform.processor() or "")
        cpu_count = os.cpu_count() or 0
        memory_total = _safe_int(computer.get("TotalPhysicalMemory"), 0)
        if memory_total <= 0:
            logger.debug("память из сводки Windows недоступна, "
                         "используем резервный источник")
            memory_total = _linux_memory_total()
        uptime = _timed_step("windows-uptime", _windows_uptime)
        disks = _timed_step("windows-disks", _windows_disks)
        listening_ports = _timed_step("windows-listening-ports",
                                      _windows_listening_ports)
        windows_updates = _timed_step("windows-updates", _windows_updates)
        logged_in_users = _timed_step("windows-logged-in-users",
                                      _windows_logged_in_users)
        architecture = platform.machine()
        kernel = platform.version()
        cpuinfo = ""
    else:
        release = _timed_step("linux-os-release", _linux_os_release)
        domain, part_of_domain = _timed_step("linux-domain", _linux_domain,
                                             fqdn)
        os_family = "linux" if system == "Linux" else system.lower() or "unknown"
        os_name = release.get("NAME") or platform.system() or system
        os_version = release.get("VERSION_ID") or platform.release()
        manufacturer = _read_text("/sys/class/dmi/id/sys_vendor")
        model = _read_text("/sys/class/dmi/id/product_name")
        hardware_id = _timed_step("linux-hardware-id", _linux_hardware_id)
        cpu_model = _timed_step("linux-cpu", _linux_cpu_model)
        cpu_count = os.cpu_count() or 0
        memory_total = _timed_step("linux-memory", _linux_memory_total)
        uptime = _timed_step("linux-uptime", _linux_uptime)
        disks = []
        root = _timed_step("linux-disks", _disk_entry, "/", "/")
        if root:
            disks.append(root)
        architecture = platform.machine()
        kernel = platform.release()
        interfaces = _timed_step("linux-interfaces", _linux_interfaces)
        if not interfaces:
            logger.warning("источники интерфейсов пусты, "
                           "используем запасной")
            interfaces = _fallback_interfaces(hostname)
        listening_ports = _timed_step("linux-listening-ports",
                                      _linux_listening_ports)
        windows_updates = []
        logged_in_users = _timed_step("linux-logged-in-users",
                                      _linux_logged_in_users)
        cpuinfo = _read_text("/proc/cpuinfo")

    primary_ip = _timed_step("primary-ip", _choose_primary_ip, interfaces)
    network_interfaces, macs = _finalize_network(interfaces, primary_ip)
    virtualization = _timed_step(
        "virtualization", _detect_virtualization,
        manufacturer, model, macs, cpuinfo,
    )

    logger.info(
        "инвентарь собран за %.2f с: хост=%s, ОС=%s %s, интерфейсов=%d, "
        "дисков=%d, основной IP=%s",
        time.monotonic() - started, hostname, os_name, os_version,
        len(network_interfaces), len(disks), primary_ip or "не определён",
    )
    return {
        "hostname": hostname,
        "fqdn": fqdn or hostname,
        "domain": domain,
        "part_of_domain": part_of_domain,
        "os_family": os_family,
        "os_name": os_name,
        "os_version": os_version,
        "kernel": kernel,
        "architecture": architecture,
        "manufacturer": manufacturer,
        "model": model,
        "hardware_id": hardware_id,
        "cpu_model": cpu_model,
        "cpu_logical_count": cpu_count,
        "memory_total_bytes": memory_total,
        "uptime_seconds": uptime,
        "primary_ip": primary_ip,
        "macs": macs,
        "network_interfaces": network_interfaces,
        "disks": disks,
        "listening_ports": listening_ports,
        "windows_updates": windows_updates,
        "virtualization": virtualization,
        "logged_in_users": logged_in_users,
    }


def build_report(inventory=None, collected_at=None):
    """Формирует и валидирует отчёт schema_version=1."""
    if inventory is None:
        inventory = collect_inventory()
    if collected_at is None:
        collected_at = datetime.now(timezone.utc).replace(
            microsecond=0
        ).isoformat(timespec="seconds")
    payload = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "agent_version": __version__,
        "collected_at": collected_at,
        "inventory": inventory,
    }
    validate_report_payload(payload)
    if logger.isEnabledFor(logging.DEBUG):
        # Сводку размера считаем только при включённом DEBUG, чтобы
        # рабочий режим не платил за лишнюю сериализацию.
        logger.debug(
            "отчёт сформирован: схема v%d, размер ~%d байт",
            REPORT_SCHEMA_VERSION,
            len(json.dumps(payload, ensure_ascii=False)),
        )
    return payload
