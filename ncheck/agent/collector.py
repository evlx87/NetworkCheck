#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Кроссплатформенный сбор инвентаря агента (Linux и Windows).

Агент только читает системную информацию и не выполняет управляющих команд.
Сырые серийные идентификаторы не передаются: hardware_id — SHA-256.
"""

import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import uuid
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address
from pathlib import Path

from ncheck import __version__
from ncheck.agent_schema import REPORT_SCHEMA_VERSION, validate_report_payload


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
    except Exception:
        return ""
    if proc.returncode != 0:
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
        return {}, []
    try:
        data = json.loads(raw)
    except ValueError:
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
    except Exception:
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
        except OSError:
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
    except (ValueError, OSError, AttributeError):
        for line in _read_text("/proc/meminfo").splitlines():
            if line.startswith("MemTotal:"):
                try:
                    return int(line.split()[1]) * 1024
                except (IndexError, ValueError):
                    break
    return 0


def _linux_uptime():
    try:
        return int(float(_read_text("/proc/uptime").split()[0]))
    except (IndexError, ValueError, OverflowError):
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
    except Exception:
        pass
    if not mapping:
        try:
            from ncheck.utils import get_local_interfaces
            for item in get_local_interfaces():
                mapping.setdefault(item["name"], []).append(item["ip"])
        except Exception:
            pass
    return mapping


def _linux_interfaces():
    mapping = _linux_ip_map()
    names = []
    try:
        names = [name for _, name in socket.if_nameindex()]
    except Exception:
        pass
    if not names:
        for path in ("/sys/class/net",):
            try:
                names = sorted(os.listdir(path))
            except OSError:
                names = []
    result = []
    for name in names:
        mac = _normalize_mac(_read_text(f"/sys/class/net/{name}/address"))
        ips = mapping.get(name, [])
        if not mac and not ips:
            continue
        result.append({"name": name, "mac": mac, "ips": list(ips)})
    return result


def _fallback_interfaces(hostname):
    ips = []
    try:
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if isinstance(ip, str) and ":" not in ip:
                ips.append(ip)
    except Exception:
        pass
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
    except Exception:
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
    except OSError:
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


def collect_inventory():
    """Собирает неинтрузивный инвентарь текущего компьютера."""
    system = platform.system()
    hostname = socket.gethostname()
    try:
        fqdn = socket.getfqdn()
    except Exception:
        fqdn = hostname

    if system == "Windows":
        computer, interfaces = _windows_summary()
        if not interfaces:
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
            memory_total = _linux_memory_total()
        uptime = _windows_uptime()
        disks = _windows_disks()
        architecture = platform.machine()
        kernel = platform.version()
    else:
        release = _linux_os_release()
        domain, part_of_domain = _linux_domain(fqdn)
        os_family = "linux" if system == "Linux" else system.lower() or "unknown"
        os_name = release.get("NAME") or platform.system() or system
        os_version = release.get("VERSION_ID") or platform.release()
        manufacturer = _read_text("/sys/class/dmi/id/sys_vendor")
        model = _read_text("/sys/class/dmi/id/product_name")
        hardware_id = _linux_hardware_id()
        cpu_model = _linux_cpu_model()
        cpu_count = os.cpu_count() or 0
        memory_total = _linux_memory_total()
        uptime = _linux_uptime()
        disks = []
        root = _disk_entry("/", "/")
        if root:
            disks.append(root)
        architecture = platform.machine()
        kernel = platform.release()
        interfaces = _linux_interfaces()
        if not interfaces:
            interfaces = _fallback_interfaces(hostname)

    primary_ip = _choose_primary_ip(interfaces)
    network_interfaces, macs = _finalize_network(interfaces, primary_ip)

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
    return payload
