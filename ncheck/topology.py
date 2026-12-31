#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — топология и локация (пункт 5.3 плана развития).

SNMP-опрос управляемых коммутаторов и привязка устройств к портам:

• ifTable (ifDescr/ifName/ifAlias) — список портов коммутатора;
• FDB-таблица моста (BRIDGE-MIB, dot1dTpFdbTable: MAC → порт моста) +
  dot1dBasePortIfIndex (порт моста → ifIndex) — какие MAC-адреса
  видны на каких портах;
• сопоставление с реестром устройств (mac_addresses): привязка
  «устройство ↔ коммутатор/порт» хранится в device_uplinks, сведения
  о коммутаторах — в topology_switches, порты — в switch_ports.

SNMP-реализация — та же, что у enrichment.snmp_probe: системные
утилиты net-snmp (snmpwalk/snmpget) через subprocess, без новых
Python-зависимостей. Опрос управляется конфигурацией (секция
``[topology]``); автоматический опрос после серверного скана
выключен по умолчанию (``topology.enabled``), ручной запуск —
``ncheck topology poll``.
"""

import logging
import shutil
import subprocess

from ncheck import settings
from ncheck.db import now_iso, record_event
from ncheck.enrichment import HAS_SNMPGET, snmp_probe

logger = logging.getLogger(__name__)

# Есть ли системный snmpwalk (по образцу HAS_SNMPGET в enrichment).
HAS_SNMPWALK = bool(shutil.which("snmpwalk"))

# ifTable (IF-MIB): индекс, описание, имя и алиас порта.
OID_IF_DESCR = ".1.3.6.1.2.1.2.2.1.2"
OID_IF_NAME = ".1.3.6.1.2.1.31.1.1.1.1"
OID_IF_ALIAS = ".1.3.6.1.2.1.31.1.1.1.18"

# BRIDGE-MIB: FDB-таблица (MAC → порт моста) и соответствие
# «порт моста → ifIndex» (dot1dBasePortIfIndex).
OID_FDB_ADDRESS = ".1.3.6.1.2.1.17.4.3.1.1"
OID_FDB_PORT = ".1.3.6.1.2.1.17.4.3.1.2"
OID_BASE_PORT_IFINDEX = ".1.3.6.1.2.1.17.1.4.1.2"

# Префиксы типов значений snmpwalk/snmpget (тот же набор, что в
# enrichment.snmp_probe): отбрасываются при разборе строки вывода.
_VALUE_PREFIXES = (
    "STRING:", "Hex-STRING:", "INTEGER:", "Timeticks:", "OID:",
    "Gauge32:", "Counter32:", "Counter64:", "IpAddress:",
    "Network Address:", "Opaque:",
)

# Событие смены привязки устройства к порту коммутатора.
UPLINK_CHANGED_EVENT = "UPLINK_CHANGED"


# ---------- разбор вывода snmpwalk ----------

def _strip_value_prefix(value):
    """Отбрасывает префикс типа значения и кавычки строкового значения."""
    for prefix in _VALUE_PREFIXES:
        if value.startswith(prefix):
            value = value[len(prefix):].strip()
            break
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value


def _parse_walk_output(text, base_oid):
    """Вывод ``snmpwalk -On`` → {суффикс OID: значение}.

    Суффикс — часть OID после базового OID таблицы (индекс строки:
    for ifTable это ifIndex, для FDB-таблицы — октеты MAC-адреса).
    """
    result = {}
    prefix = base_oid + "."
    for line in text.splitlines():
        if " = " not in line:
            continue
        key_part, _, value_part = line.partition(" = ")
        key_part = key_part.strip()
        if not key_part.startswith(prefix):
            continue
        suffix = key_part[len(prefix):]
        value = _strip_value_prefix(value_part.strip())
        if not value or "No Such" in value:
            continue
        result[suffix] = value
    return result


def _snmp_walk(ip, oid, communities, timeout):
    """Один SNMP-walk таблицы; community перебираются по очереди.

    Ответ с кодом возврата 0 означает, что community принята: даже
    пустая таблица (End of mib view) — валидный ответ, повторные
    переборы не требуются. Возвращает {суффикс: значение} (пустой
    словарь — таблица пуста или устройство не отвечает).
    """
    if not HAS_SNMPWALK:
        logger.debug("snmpwalk не найден — опрос %s %s пропущен", ip, oid)
        return {}

    for community in communities:
        if not community:
            continue
        try:
            proc = subprocess.run(
                ["snmpwalk", "-v2c", "-On",
                 f"-c{community}", f"-t{timeout}", "-r0",
                 ip, oid],
                capture_output=True, text=True, timeout=timeout + 10,
                errors="replace",
            )
        except Exception as exc:
            logger.debug("snmpwalk %s %s не отработал: %s", ip, oid, exc)
            continue

        if proc.returncode != 0 or not proc.stdout:
            logger.debug("snmpwalk %s %s: пустой ответ (rc=%s)",
                         ip, oid, proc.returncode)
            continue

        parsed = _parse_walk_output(proc.stdout, oid)
        if parsed:
            logger.debug("snmpwalk %s %s: строк %d (community %s)",
                         ip, oid, len(parsed), community)
        return parsed

    logger.debug("SNMP %s %s: данных не получено ни по одной community",
                 ip, oid)
    return {}


# ---------- разбор MAC-адресов FDB ----------

def _mac_from_hex(value):
    """Hex-STRING значения FDB ('00 08 77 28 09 7B') → '00:08:77:28:09:7B'."""
    parts = value.split()
    if len(parts) != 6:
        return None
    try:
        octets = [int(part, 16) for part in parts]
    except ValueError:
        return None
    if any(octet > 255 for octet in octets):
        return None
    return ":".join(f"{octet:02X}" for octet in octets)


def _mac_from_oid_suffix(suffix):
    """Суффикс OID FDB-адреса (десятичные октеты) → MAC.

    Запасной путь: некоторые агенты отдают адрес не как Hex-STRING,
    и тогда адрес берётся из десятичных октетов OID.
    """
    parts = suffix.split(".")
    if len(parts) != 6 or not all(part.isdigit() for part in parts):
        return None
    octets = [int(part) for part in parts]
    if any(octet > 255 for octet in octets):
        return None
    return ":".join(f"{octet:02X}" for octet in octets)


# ---------- опрос коммутатора ----------

def _walk_if_table(ip, communities, timeout):
    """ifTable коммутатора → {ifIndex: {if_index, if_descr, if_name, if_alias}}.

    None — устройство не ответило (ifDescr пуст: нет ни одного
    SNMP-ответа по таблице портов).
    """
    descr = _snmp_walk(ip, OID_IF_DESCR, communities, timeout)
    if not descr:
        return None
    # ifName/ifAlias есть не на всех прошивках: пустой ответ допустим.
    name = _snmp_walk(ip, OID_IF_NAME, communities, timeout)
    alias = _snmp_walk(ip, OID_IF_ALIAS, communities, timeout)
    ports = {}
    for if_index, if_descr in descr.items():
        try:
            index = int(if_index)
        except (TypeError, ValueError):
            logger.debug("%s: некорректный ifIndex %r — пропуск",
                         ip, if_index)
            continue
        ports[index] = {
            "if_index": index,
            "if_descr": if_descr[:200],
            "if_name": name.get(if_index, "")[:200],
            "if_alias": alias.get(if_index, "")[:200],
        }
    return ports or None


def _walk_fdb(ip, communities, timeout):
    """FDB-таблица коммутатора → список {mac, port, bridge_port}.

    ``port`` — ifIndex (через dot1dBasePortIfIndex, если таблица
    поддерживается) либо сам номер порта моста; ``bridge_port`` —
    номер порта моста из dot1dTpFdbPort.
    """
    addr_rows = _snmp_walk(ip, OID_FDB_ADDRESS, communities, timeout)
    if not addr_rows:
        return []
    port_rows = _snmp_walk(ip, OID_FDB_PORT, communities, timeout)
    ifindex_rows = _snmp_walk(ip, OID_BASE_PORT_IFINDEX,
                              communities, timeout)
    entries = []
    for suffix, value in addr_rows.items():
        mac = _mac_from_hex(value) or _mac_from_oid_suffix(suffix)
        if not mac:
            logger.debug("%s: FDB-запись без MAC (суффикс %s) — пропуск",
                         ip, suffix)
            continue
        try:
            bridge_port = int(port_rows.get(suffix, ""))
        except (TypeError, ValueError):
            logger.debug("%s: FDB %s без номера порта моста — пропуск",
                         ip, mac)
            continue
        raw_ifindex = ifindex_rows.get(str(bridge_port))
        try:
            port = int(raw_ifindex) if raw_ifindex is not None \
                else bridge_port
        except (TypeError, ValueError):
            port = bridge_port
        entries.append({"mac": mac, "port": port,
                        "bridge_port": bridge_port})
    return entries


def poll_switch(ip, communities=None, timeout=None):
    """SNMP-опрос одного управляемого коммутатора.

    Возвращает dict: ip, sys_name, sys_descr, community,
    ports ({ifIndex: описание порта}), fdb (список {mac, port,
    bridge_port}); None — если snmpwalk недоступен или устройство не
    ответило. Имя/описание системы (sysName/sysDescr) добавляются
    через enrichment.snmp_probe, если доступен snmpget.
    """
    ip = str(ip or "").strip()
    if not ip:
        return None
    if not HAS_SNMPWALK:
        logger.debug("snmpwalk не найден — опрос коммутатора %s пропущен",
                     ip)
        return None
    if communities is None:
        communities = settings.get("topology.communities") or ["public"]
    communities = [str(c) for c in communities if str(c).strip()] \
        or ["public"]
    if timeout is None:
        timeout = settings.get("topology.timeout") or 2

    ports = _walk_if_table(ip, communities, timeout)
    if ports is None:
        logger.info("Коммутатор %s не ответил по SNMP (пустая ifTable)", ip)
        return None
    fdb = _walk_fdb(ip, communities, timeout)

    result = {
        "ip": ip,
        "sys_name": "",
        "sys_descr": "",
        "community": communities[0],
        "ports": ports,
        "fdb": fdb,
    }
    if HAS_SNMPGET:
        probe = snmp_probe(ip, communities=tuple(communities),
                           timeout=timeout)
        if probe:
            result["sys_name"] = probe.get("sysName", "")
            result["sys_descr"] = probe.get("sysDescr", "")
            result["community"] = probe.get("community", communities[0])
    logger.info(
        "Коммутатор %s: портов %d, FDB-записей %d (sysName: %s)",
        ip, len(ports), len(fdb), result["sys_name"] or "—",
    )
    return result


# ---------- сохранение результатов в БД ----------

def save_switch_info(conn, switch, now=None):
    """Пишет сведения о коммутаторе в topology_switches (upsert)."""
    ts = now or now_iso()
    conn.execute(
        """
        INSERT INTO topology_switches (
            switch_ip, sys_name, sys_descr, community,
            ports_count, last_polled_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(switch_ip) DO UPDATE SET
            sys_name = excluded.sys_name,
            sys_descr = excluded.sys_descr,
            community = excluded.community,
            ports_count = excluded.ports_count,
            last_polled_at = excluded.last_polled_at
        """,
        (
            switch["ip"],
            switch.get("sys_name", ""),
            switch.get("sys_descr", ""),
            switch.get("community", ""),
            len(switch.get("ports") or {}),
            ts,
        ),
    )


def save_switch_ports(conn, switch_ip, ports, now=None):
    """Обновляет порты коммутатора в switch_ports (upsert по ifIndex)."""
    ts = now or now_iso()
    for info in (ports or {}).values():
        conn.execute(
            """
            INSERT INTO switch_ports (
                switch_ip, if_index, if_descr, if_name, if_alias,
                first_seen, last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(switch_ip, if_index) DO UPDATE SET
                if_descr = excluded.if_descr,
                if_name = excluded.if_name,
                if_alias = excluded.if_alias,
                last_seen = excluded.last_seen
            """,
            (
                switch_ip,
                info["if_index"],
                info["if_descr"],
                info["if_name"],
                info["if_alias"],
                ts,
                ts,
            ),
        )


def _find_device_by_mac(conn, mac):
    """Устройство реестра по MAC (mac_addresses, затем primary_mac)."""
    row = conn.execute(
        """
        SELECT d.id, d.current_ip
        FROM devices d
        JOIN mac_addresses m ON m.device_id = d.id
        WHERE m.mac = ?
        ORDER BY d.last_seen DESC
        LIMIT 1
        """,
        (mac,),
    ).fetchone()
    if row is None:
        row = conn.execute(
            """
            SELECT id, current_ip
            FROM devices
            WHERE primary_mac = ?
            ORDER BY last_seen DESC
            LIMIT 1
            """,
            (mac,),
        ).fetchone()
    return row


def save_uplinks(conn, switch_ip, fdb_entries, ports_info, now=None):
    """Сопоставляет FDB-таблицу коммутатора с реестром и пишет привязки.

    Для каждого MAC из FDB ищет устройство реестра; найденное —
    привязывается к порту коммутатора (device_uplinks, upsert).
    Смена привязки (другой коммутатор или порт) фиксируется событием
    UPLINK_CHANGED (дедупликация — стандартная, notifications).

    Возвращает (changes, matched): changes — список изменений
    {device_id, ip, mac, old, new} («коммутатор/порт», "" — привязки
    не было), matched — число сопоставленных MAC.
    """
    ts = now or now_iso()
    changes = []
    matched = 0
    for entry in fdb_entries or []:
        mac = str(entry.get("mac") or "").strip().upper()
        if not mac:
            continue
        device = _find_device_by_mac(conn, mac)
        if device is None:
            continue
        matched += 1
        device_id = device["id"]
        if_index = entry.get("port")
        info = (ports_info or {}).get(if_index) or {}
        port_name = (
            info.get("if_name")
            or info.get("if_alias")
            or info.get("if_descr")
            or f"порт {entry.get('bridge_port', if_index)}"
        )
        new_label = f"{switch_ip}/{port_name}"
        row = conn.execute(
            "SELECT switch_ip, port_name FROM device_uplinks"
            " WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        old_label = (
            f"{row['switch_ip']}/{row['port_name']}" if row else ""
        )
        conn.execute(
            """
            INSERT INTO device_uplinks (
                device_id, switch_ip, if_index, port_name, mac,
                first_seen, last_seen, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                switch_ip = excluded.switch_ip,
                if_index = excluded.if_index,
                port_name = excluded.port_name,
                mac = excluded.mac,
                last_seen = excluded.last_seen,
                updated_at = excluded.updated_at
            """,
            (device_id, switch_ip, if_index, port_name, mac,
             ts, ts, ts),
        )
        if old_label != new_label:
            changes.append({
                "device_id": device_id,
                "ip": device["current_ip"] or "",
                "mac": mac,
                "old": old_label,
                "new": new_label,
            })
            record_event(
                conn, UPLINK_CHANGED_EVENT,
                device_id=device_id,
                ip=device["current_ip"] or None,
                details=f"{old_label or '—'} → {new_label}",
            )
    if changes:
        conn.commit()
    logger.debug(
        "Привязки %s: сопоставлено %d MAC из %d FDB-записей,"
        " изменений %d",
        switch_ip, matched, len(fdb_entries or []), len(changes),
    )
    return changes, matched


def poll_topology(conn, switches=None, communities=None, timeout=None):
    """SNMP-опрос коммутаторов: порты, FDB, привязки устройств.

    switches — список IP коммутаторов (по умолчанию —
    ``topology.switches``). Ошибка опроса одного коммутатора не
    прерывает остальные: она попадает в ``errors`` сводки.

    Возвращает сводку: {switches, switches_polled, ports_total,
    bindings, changed, errors}.
    """
    if switches is None:
        switches = settings.get("topology.switches") or []
    switches = [str(item).strip() for item in switches
                if str(item).strip()]
    summary = {
        "switches": switches,
        "switches_polled": 0,
        "ports_total": 0,
        "bindings": 0,
        "changed": [],
        "errors": {},
    }
    for switch_ip in switches:
        try:
            switch = poll_switch(switch_ip, communities=communities,
                                 timeout=timeout)
        except Exception as exc:
            logger.warning("Опрос коммутатора %s не удался: %s",
                           switch_ip, exc)
            summary["errors"][switch_ip] = str(exc)
            continue
        if switch is None:
            summary["errors"][switch_ip] = "нет ответа SNMP"
            continue
        now = now_iso()
        save_switch_info(conn, switch, now=now)
        save_switch_ports(conn, switch_ip, switch["ports"], now=now)
        changes, matched = save_uplinks(
            conn, switch_ip, switch["fdb"], switch["ports"], now=now,
        )
        conn.commit()
        summary["switches_polled"] += 1
        summary["ports_total"] += len(switch["ports"])
        summary["bindings"] += matched
        summary["changed"].extend(changes)
    logger.info(
        "Опрос топологии: коммутаторов %d/%d, портов %d, привязок %d,"
        " изменений %d, ошибок %d",
        summary["switches_polled"], len(switches),
        summary["ports_total"], summary["bindings"],
        len(summary["changed"]), len(summary["errors"]),
    )
    return summary


# ---------- чтение привязок (CLI/API) ----------

def list_switches(conn, limit=None, offset=0):
    """Список известных коммутаторов (topology_switches), пагинация.

    Возвращает (items, total).
    """
    total = conn.execute(
        "SELECT COUNT(*) FROM topology_switches"
    ).fetchone()[0]
    sql = (
        "SELECT switch_ip, sys_name, sys_descr, community,"
        " ports_count, last_polled_at"
        " FROM topology_switches"
    )
    params = []
    if limit is not None:
        sql += " ORDER BY switch_ip LIMIT ? OFFSET ?"
        params = [int(limit), int(offset)]
    else:
        sql += " ORDER BY switch_ip"
    rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows], int(total)


def list_uplinks(conn, switch_ip=None, limit=None, offset=0):
    """Привязки устройств к портам коммутаторов, пагинация.

    switch_ip — необязательный фильтр по коммутатору.
    Возвращает (items, total).
    """
    conditions = []
    params = []
    if switch_ip:
        conditions.append("u.switch_ip = ?")
        params.append(str(switch_ip))
    where_sql = (
        " WHERE " + " AND ".join(conditions) if conditions else ""
    )
    total = conn.execute(
        "SELECT COUNT(*) FROM device_uplinks u" + where_sql, params
    ).fetchone()[0]
    sql = (
        "SELECT u.device_id, d.current_ip AS ip, d.hostname,"
        " d.friendly_name, u.switch_ip, u.if_index, u.port_name,"
        " u.mac, u.first_seen, u.last_seen, u.updated_at"
        " FROM device_uplinks u"
        " JOIN devices d ON d.id = u.device_id"
        + where_sql +
        " ORDER BY u.switch_ip, u.if_index, u.device_id"
    )
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
    rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows], int(total)


def get_uplink(conn, device_id):
    """Привязка устройства к порту коммутатора (None — привязки нет)."""
    row = conn.execute(
        """
        SELECT u.device_id, d.current_ip AS ip, u.switch_ip,
               u.if_index, u.port_name, u.mac,
               u.first_seen, u.last_seen, u.updated_at
        FROM device_uplinks u
        JOIN devices d ON d.id = u.device_id
        WHERE u.device_id = ?
        """,
        (int(device_id),),
    ).fetchone()
    return dict(row) if row else None


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print(f"HAS_SNMPWALK    = {HAS_SNMPWALK}")
    print(f"HAS_SNMPGET     = {HAS_SNMPGET}")
    print("Импорт модуля успешен. poll_topology готов к вызову.")
