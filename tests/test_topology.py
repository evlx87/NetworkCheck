#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты топологии и локации (пункт 5.3 плана развития).

Покрытие: разбор вывода snmpwalk (ifTable, FDB-таблица BRIDGE-MIB),
опрос коммутатора (community-перебор, sysName через snmpget),
сопоставление MAC реестра с портами, привязки device_uplinks и
события UPLINK_CHANGED, сводка poll_topology, пагинация списков;
миграция до актуальной (топология-таблицы + building/rack в assets)
с идемпотентным повтором; поля локации активов (set/get/list/search,
инвентаризационный отчёт); CLI-команды ``topology poll/list/show``
и ``assets edit --building/--rack``; контракт ``GET
/api/topology/switches`` и ``GET /api/topology/uplinks``; карточка
устройства (uplink + локация); интеграция с серверным сканом
(topology.enabled).

SNMP-ответы мокаются (реальных коммутаторов нет): subprocess.run
подменяется фикстурой, выдающей заготовленные таблицы snmpwalk.
БД — настоящая SQLite в ``tmp_path``; рабочая база не затрагивается.
"""

import json
import sqlite3
import subprocess
from types import SimpleNamespace

import pytest

from ncheck import admin_cli, assets, db, enrichment, settings, topology
from ncheck.server import notifications, scan_service, store

TS = "2026-01-01T00:00:00+00:00"
TS2 = "2026-01-02T00:00:00+00:00"
SWITCH_IP = "10.0.0.1"
MAC_A = "00:08:77:28:09:7B"
MAC_B = "00:01:02:03:04:05"
MAC_UNKNOWN = "DE:AD:BE:EF:00:01"


# ---------- фикстуры и хелперы ----------

@pytest.fixture
def conn(tmp_path):
    """Свежая клиентская БД с актуальной схемой."""
    path = str(tmp_path / "topology.db")
    db.init_db(path)
    connection = db.get_connection(path)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


@pytest.fixture
def db_path(monkeypatch, tmp_path):
    """Путь БД для CLI-команд (db.get_db_path подменяется)."""
    path = tmp_path / "topology-cli.db"
    monkeypatch.setattr(db, "get_db_path", lambda arg=None: path)
    return path


def add_device(conn, ip, mac, with_mac_row=True):
    """Строка устройства (+ опционально mac_addresses) для тестов."""
    cursor = conn.execute(
        """
        INSERT INTO devices (uid, primary_mac, current_ip, hostname,
                             friendly_name, status, first_seen, last_seen)
        VALUES (?, ?, ?, ?, '', 'occupied', ?, ?)
        """,
        (f"mac:{mac}", mac, ip, f"pc-{ip}", TS, TS),
    )
    device_id = cursor.lastrowid
    if with_mac_row:
        conn.execute(
            "INSERT INTO mac_addresses (device_id, mac, first_seen,"
            " last_seen) VALUES (?, ?, ?, ?)",
            (device_id, mac, TS, TS),
        )
    conn.commit()
    return device_id


class FakeSnmp:
    """Заглушка subprocess.run: таблицы snmpwalk и вывод snmpget.

    tables: {OID: [(суффикс, значение), ...]} или строка — готовый
    stdout (например, «End of mib view» для неподдерживаемой
    таблицы). Отсутствующий OID — таймаут (rc=1). errors: OID, на
    которых бросается исключение.
    """

    def __init__(self, tables=None, get_text="", errors=None):
        self.tables = tables or {}
        self.get_text = get_text
        self.errors = errors or set()
        self.calls = []

    def run(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        if cmd[0] == "snmpget":
            return subprocess.CompletedProcess(cmd, 0, self.get_text, "")
        oid = cmd[-1]
        if oid in self.errors:
            raise subprocess.TimeoutExpired(cmd, 1)
        rows = self.tables.get(oid)
        if rows is None:
            return subprocess.CompletedProcess(
                cmd, 1, "", "Timeout: No Response from 10.0.0.1")
        if isinstance(rows, str):
            return subprocess.CompletedProcess(cmd, 0, rows, "")
        text = "".join(
            f"{oid}.{suffix} = {value}\n" for suffix, value in rows
        )
        return subprocess.CompletedProcess(cmd, 0, text, "")


def standard_tables():
    """Типичный ответ управляемого коммутатора (ifTable + FDB)."""
    return {
        topology.OID_IF_DESCR: [
            ("1", 'STRING: "lo"'),
            ("2", 'STRING: "GigabitEthernet0/1"'),
            ("3", 'STRING: "GigabitEthernet0/2"'),
        ],
        topology.OID_IF_NAME: [
            ("1", 'STRING: "lo"'),
            ("2", 'STRING: "Gi0/1"'),
            ("3", 'STRING: "Gi0/2"'),
        ],
        topology.OID_FDB_ADDRESS: [
            ("0.8.119.40.9.123", "Hex-STRING: 00 08 77 28 09 7B"),
            ("0.1.2.3.4.5", "Hex-STRING: 00 01 02 03 04 05"),
        ],
        topology.OID_FDB_PORT: [
            ("0.8.119.40.9.123", "INTEGER: 513"),
            ("0.1.2.3.4.5", "INTEGER: 514"),
        ],
        topology.OID_BASE_PORT_IFINDEX: [
            ("513", "INTEGER: 2"),
            ("514", "INTEGER: 3"),
        ],
    }


def install_snmp(monkeypatch, fake):
    """Мок SNMP-стека: snmpwalk есть, snmpget нет, run — заглушка."""
    monkeypatch.setattr(topology, "HAS_SNMPWALK", True)
    monkeypatch.setattr(topology, "HAS_SNMPGET", False)
    monkeypatch.setattr(topology.subprocess, "run", fake.run)
    return fake


# ---------- разбор вывода snmpwalk ----------

def test_parse_walk_output_basic():
    text = (
        '.1.3.6.1.2.1.2.2.1.2.1 = STRING: "lo"\n'
        ".1.3.6.1.2.1.2.2.1.2.2 = INTEGER: 7\n"
        ".1.3.6.1.2.1.2.2.1.2.99 = No Such Object available on this agent\n"
        "garbage line without separator\n"
        '.9.9.9.9.1 = STRING: "other table"\n'
    )
    parsed = topology._parse_walk_output(
        text, ".1.3.6.1.2.1.2.2.1.2")
    assert parsed == {"1": "lo", "2": "7"}


def test_strip_value_prefix_variants():
    assert topology._strip_value_prefix('STRING: "abc"') == "abc"
    assert topology._strip_value_prefix("INTEGER: 42") == "42"
    assert topology._strip_value_prefix("Counter32: 7") == "7"
    assert topology._strip_value_prefix("plain") == "plain"


def test_mac_from_hex_valid_and_invalid():
    assert topology._mac_from_hex(
        "00 08 77 28 09 7B") == "00:08:77:28:09:7B"
    assert topology._mac_from_hex("00 08 77 28 09") is None
    assert topology._mac_from_hex("zz 08 77 28 09 7B") is None
    assert topology._mac_from_hex("100 08 77 28 09 7B") is None


def test_mac_from_oid_suffix_valid_and_invalid():
    assert topology._mac_from_oid_suffix(
        "0.8.119.40.9.123") == "00:08:77:28:09:7B"
    assert topology._mac_from_oid_suffix("0.8.119.40.9") is None
    assert topology._mac_from_oid_suffix("0.8.x.40.9.123") is None
    assert topology._mac_from_oid_suffix("300.8.119.40.9.123") is None


# ---------- snmpwalk / ifTable / FDB ----------

def test_snmp_walk_requires_snmpwalk(monkeypatch):
    monkeypatch.setattr(topology, "HAS_SNMPWALK", False)
    assert topology._snmp_walk(
        "10.0.0.1", topology.OID_IF_DESCR, ("public",), 2) == {}


def test_snmp_walk_skips_empty_community(monkeypatch):
    fake = install_snmp(
        monkeypatch,
        FakeSnmp({topology.OID_IF_DESCR: [("1", 'STRING: "lo"')]}),
    )
    result = topology._snmp_walk(
        "10.0.0.1", topology.OID_IF_DESCR, ("", "public"), 1)
    assert result == {"1": "lo"}
    assert len(fake.calls) == 1
    assert "-cpublic" in fake.calls[0]


def test_snmp_walk_tries_next_community_on_error(monkeypatch):
    class FallbackSnmp(FakeSnmp):
        def run(self, cmd, **kwargs):
            if "-cwrong" in cmd[3]:
                self.calls.append(list(cmd))
                return subprocess.CompletedProcess(
                    cmd, 1, "", "Timeout: No Response")
            return super().run(cmd, **kwargs)

    fake = install_snmp(
        monkeypatch,
        FallbackSnmp({topology.OID_IF_DESCR: [("2", 'STRING: "Gi0/1"')]}),
    )
    result = topology._snmp_walk(
        "10.0.0.1", topology.OID_IF_DESCR, ("wrong", "public"), 1)
    assert result == {"2": "Gi0/1"}
    assert len(fake.calls) == 2


def test_snmp_walk_timeout_exception_moves_on(monkeypatch):
    fake = install_snmp(
        monkeypatch,
        FakeSnmp({}, errors={topology.OID_IF_DESCR}),
    )
    result = topology._snmp_walk(
        "10.0.0.1", topology.OID_IF_DESCR, ("public", "private"), 1)
    assert result == {}
    assert len(fake.calls) == 2


def test_snmp_walk_empty_table_rc0_stops_communities(monkeypatch):
    fake = install_snmp(
        monkeypatch,
        FakeSnmp({topology.OID_IF_NAME: "End of mib view\n"}),
    )
    result = topology._snmp_walk(
        "10.0.0.1", topology.OID_IF_NAME, ("public", "private"), 1)
    assert result == {}
    # rc=0 — community принята, пустая таблица повторным перебором
    # не лечится.
    assert len(fake.calls) == 1


def test_walk_if_table_unreachable(monkeypatch):
    install_snmp(monkeypatch, FakeSnmp({}))
    assert topology._walk_if_table("10.0.0.1", ("public",), 1) is None


def test_walk_if_table_parses_names_and_skips_bad_index(monkeypatch):
    tables = standard_tables()
    tables[topology.OID_IF_DESCR].append(("abc", 'STRING: "bad"'))
    tables[topology.OID_IF_NAME] = "End of mib view\n"
    tables[topology.OID_IF_ALIAS] = "End of mib view\n"
    install_snmp(monkeypatch, FakeSnmp(tables))
    ports = topology._walk_if_table("10.0.0.1", ("public",), 1)
    assert set(ports) == {1, 2, 3}
    assert ports[2]["if_descr"] == "GigabitEthernet0/1"
    assert ports[2]["if_name"] == ""
    assert ports[2]["if_alias"] == ""


def test_walk_fdb_without_addresses(monkeypatch):
    install_snmp(monkeypatch, FakeSnmp({}))
    assert topology._walk_fdb("10.0.0.1", ("public",), 1) == []


def test_walk_fdb_maps_bridge_port_to_ifindex(monkeypatch):
    install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    entries = topology._walk_fdb("10.0.0.1", ("public",), 1)
    assert entries == [
        {"mac": MAC_A, "port": 2, "bridge_port": 513},
        {"mac": MAC_B, "port": 3, "bridge_port": 514},
    ]


def test_walk_fdb_without_base_port_table_uses_bridge_port(monkeypatch):
    tables = standard_tables()
    del tables[topology.OID_BASE_PORT_IFINDEX]
    install_snmp(monkeypatch, FakeSnmp(tables))
    entries = topology._walk_fdb("10.0.0.1", ("public",), 1)
    assert entries[0]["port"] == 513
    assert entries[1]["port"] == 514


def test_walk_fdb_skips_broken_entries_and_falls_back_to_oid(monkeypatch):
    tables = standard_tables()
    tables[topology.OID_FDB_ADDRESS] = [
        # битый Hex-STRING — адрес берётся из суффикса OID;
        ("0.8.119.40.9.123", "Hex-STRING: zz zz zz zz zz zz"),
        ("0.1.2.3.4.5", "Hex-STRING: 00 01 02 03 04 05"),
        # без записи в FDB-портах запись пропускается;
        ("0.9.9.9.9.9", "Hex-STRING: 00 01 02 03 04 05"),
    ]
    tables[topology.OID_FDB_PORT] = [
        ("0.8.119.40.9.123", "INTEGER: 513"),
        ("0.1.2.3.4.5", "INTEGER: 514"),
    ]
    install_snmp(monkeypatch, FakeSnmp(tables))
    entries = topology._walk_fdb("10.0.0.1", ("public",), 1)
    assert entries == [
        {"mac": MAC_A, "port": 2, "bridge_port": 513},
        {"mac": MAC_B, "port": 3, "bridge_port": 514},
    ]


# ---------- poll_switch ----------

def test_walk_fdb_skips_entry_without_mac(monkeypatch):
    tables = standard_tables()
    tables[topology.OID_FDB_ADDRESS] = [
        # Невалидный Hex-STRING и нечисловой суффикс: MAC не извлечь
        # ни оттуда, ни оттуда — запись пропускается.
        ("abc", "Hex-STRING: zz zz"),
        ("0.1.2.3.4.5", "Hex-STRING: 00 01 02 03 04 05"),
    ]
    tables[topology.OID_FDB_PORT] = [
        ("abc", "INTEGER: 513"),
        ("0.1.2.3.4.5", "INTEGER: 514"),
    ]
    install_snmp(monkeypatch, FakeSnmp(tables))
    entries = topology._walk_fdb("10.0.0.1", ("public",), 1)
    assert entries == [{"mac": MAC_B, "port": 3, "bridge_port": 514}]


def test_walk_fdb_garbage_ifindex_falls_back_to_bridge_port(monkeypatch):
    tables = standard_tables()
    # dot1dBasePortIfIndex вернул нечисловое значение — порт моста
    # используется как есть.
    tables[topology.OID_BASE_PORT_IFINDEX] = [
        ("513", "not-a-number"),
        ("514", "INTEGER: 3"),
    ]
    install_snmp(monkeypatch, FakeSnmp(tables))
    entries = topology._walk_fdb("10.0.0.1", ("public",), 1)
    assert entries[0]["port"] == 513
    assert entries[1]["port"] == 3


def test_poll_switch_requires_snmpwalk(monkeypatch):
    monkeypatch.setattr(topology, "HAS_SNMPWALK", False)
    assert topology.poll_switch("10.0.0.1") is None


def test_poll_switch_empty_ip():
    assert topology.poll_switch("   ") is None


def test_poll_switch_unreachable(monkeypatch):
    install_snmp(monkeypatch, FakeSnmp({}))
    assert topology.poll_switch("10.0.0.1") is None


def test_poll_switch_full(monkeypatch):
    fake = install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    result = topology.poll_switch("10.0.0.1", communities=("public",))
    assert result is not None
    assert result["ip"] == "10.0.0.1"
    assert result["sys_name"] == ""
    assert result["community"] == "public"
    assert len(result["ports"]) == 3
    assert len(result["fdb"]) == 2
    assert fake.calls, "должны быть вызовы snmpwalk"


def test_poll_switch_uses_config_defaults(monkeypatch):
    monkeypatch.setattr(
        settings, "_CONFIG",
        {"topology": {"communities": ["private"], "timeout": 3}},
    )
    fake = install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    result = topology.poll_switch("10.0.0.1")
    assert result is not None
    assert any("-cprivate" in cmd for cmd in fake.calls)
    assert any("-t3" in cmd for cmd in fake.calls)


def test_poll_switch_filters_empty_communities(monkeypatch):
    fake = install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    result = topology.poll_switch("10.0.0.1", communities=("",))
    assert result is not None
    assert all("-cpublic" in cmd for cmd in fake.calls)


def test_poll_switch_sysname_via_snmpget(monkeypatch):
    get_text = (
        '.1.3.6.1.2.1.1.1.0 = STRING: "Linux switch"\n'
        '.1.3.6.1.2.1.1.5.0 = STRING: "sw-core-01"\n'
    )
    fake = FakeSnmp(standard_tables(), get_text=get_text)
    monkeypatch.setattr(topology, "HAS_SNMPWALK", True)
    monkeypatch.setattr(topology, "HAS_SNMPGET", True)
    # snmp_probe проверяет собственный флаг модуля enrichment — на
    # раннерах без системного snmpget (Windows) он False, и проба
    # вернула бы None до обращения к подменённому subprocess.run.
    monkeypatch.setattr(enrichment, "HAS_SNMPGET", True)
    monkeypatch.setattr(topology.subprocess, "run", fake.run)
    result = topology.poll_switch("10.0.0.1", communities=("public",))
    assert result["sys_name"] == "sw-core-01"
    assert result["sys_descr"] == "Linux switch"


# ---------- сохранение и чтение привязок ----------

def test_save_switch_info_and_list_switches(conn):
    switch = {
        "ip": SWITCH_IP, "sys_name": "sw-core", "sys_descr": "d",
        "community": "public", "ports": {1: {}, 2: {}}, "fdb": [],
    }
    topology.save_switch_info(conn, switch, now=TS)
    conn.commit()
    items, total = topology.list_switches(conn)
    assert total == 1
    assert items[0]["switch_ip"] == SWITCH_IP
    assert items[0]["ports_count"] == 2
    # повторный опрос обновляет запись (upsert)
    switch["ports"] = {1: {}, 2: {}, 3: {}}
    topology.save_switch_info(conn, switch, now=TS2)
    conn.commit()
    items, total = topology.list_switches(conn, limit=1)
    assert total == 1 and len(items) == 1
    assert items[0]["ports_count"] == 3
    assert items[0]["last_polled_at"] == TS2


def test_save_switch_ports_upsert_keeps_first_seen(conn):
    ports = {2: {"if_index": 2, "if_descr": "Gi0/1",
                 "if_name": "Gi0/1", "if_alias": ""}}
    topology.save_switch_ports(conn, SWITCH_IP, ports, now=TS)
    conn.commit()
    ports[2]["if_descr"] = "updated"
    topology.save_switch_ports(conn, SWITCH_IP, ports, now=TS2)
    conn.commit()
    row = conn.execute(
        "SELECT * FROM switch_ports WHERE switch_ip = ?",
        (SWITCH_IP,),
    ).fetchone()
    assert row["if_descr"] == "updated"
    assert row["first_seen"] == TS
    assert row["last_seen"] == TS2
    count = conn.execute(
        "SELECT COUNT(*) FROM switch_ports").fetchone()[0]
    assert count == 1


def test_find_device_by_mac_prefers_mac_table(conn):
    dev_a = add_device(conn, "10.0.0.10", MAC_A)
    dev_b = add_device(conn, "10.0.0.11", MAC_B, with_mac_row=False)
    assert topology._find_device_by_mac(conn, MAC_A)["id"] == dev_a
    # запасной путь: только primary_mac, без строки mac_addresses
    assert topology._find_device_by_mac(conn, MAC_B)["id"] == dev_b
    assert topology._find_device_by_mac(conn, MAC_UNKNOWN) is None


def test_save_uplinks_matches_devices_and_reports_changes(conn):
    dev_a = add_device(conn, "10.0.0.10", MAC_A)
    add_device(conn, "10.0.0.11", MAC_UNKNOWN)
    ports = {2: {"if_index": 2, "if_descr": "Gi0/1",
                 "if_name": "Gi0/1", "if_alias": ""}}
    fdb = [
        {"mac": MAC_A, "port": 2, "bridge_port": 513},
        {"mac": "DE:AD:BE:EF:00:02", "port": 3, "bridge_port": 514},
    ]
    changes, matched = topology.save_uplinks(
        conn, SWITCH_IP, fdb, ports, now=TS)
    conn.commit()
    assert matched == 1
    assert len(changes) == 1
    assert changes[0]["device_id"] == dev_a
    assert changes[0]["old"] == ""
    assert changes[0]["new"] == f"{SWITCH_IP}/Gi0/1"
    uplink = topology.get_uplink(conn, dev_a)
    assert uplink["switch_ip"] == SWITCH_IP
    assert uplink["if_index"] == 2
    assert uplink["port_name"] == "Gi0/1"
    assert uplink["mac"] == MAC_A
    # повторный опрос с теми же данными — без изменений
    changes2, matched2 = topology.save_uplinks(
        conn, SWITCH_IP, fdb, ports, now=TS)
    conn.commit()
    assert matched2 == 1
    assert changes2 == []


def test_save_uplinks_port_name_fallback_and_skip_empty_mac(conn):
    dev = add_device(conn, "10.0.0.10", MAC_A)
    fdb = [
        {"mac": "", "port": 1, "bridge_port": 1},
        {"mac": MAC_A, "port": 7, "bridge_port": 7},
    ]
    changes, matched = topology.save_uplinks(
        conn, SWITCH_IP, fdb, {}, now=TS)
    conn.commit()
    assert matched == 1
    assert changes[0]["new"] == f"{SWITCH_IP}/порт 7"
    assert topology.get_uplink(conn, dev)["port_name"] == "порт 7"


def test_uplink_change_records_event(conn):
    dev = add_device(conn, "10.0.0.10", MAC_A)
    # прежняя привязка — к другому коммутатору
    conn.execute(
        """
        INSERT INTO device_uplinks (device_id, switch_ip, if_index,
         port_name, mac, first_seen, last_seen, updated_at)
        VALUES (?, '10.0.0.9', 9, 'old-port', ?, ?, ?, ?)
        """,
        (dev, MAC_A, TS, TS, TS),
    )
    conn.commit()
    ports = {2: {"if_index": 2, "if_descr": "Gi0/1",
                 "if_name": "Gi0/1", "if_alias": ""}}
    fdb = [{"mac": MAC_A, "port": 2, "bridge_port": 513}]
    changes, _matched = topology.save_uplinks(
        conn, SWITCH_IP, fdb, ports, now=TS)
    conn.commit()
    assert len(changes) == 1
    assert changes[0]["old"] == "10.0.0.9/old-port"
    assert changes[0]["new"] == f"{SWITCH_IP}/Gi0/1"
    event = conn.execute(
        "SELECT * FROM events WHERE event_type = ? AND device_id = ?",
        (topology.UPLINK_CHANGED_EVENT, dev),
    ).fetchone()
    assert event is not None
    assert "10.0.0.9/old-port" in event["details"]
    assert topology.get_uplink(conn, dev)["switch_ip"] == SWITCH_IP


class IpAwareSnmp(FakeSnmp):
    """FakeSnmp, не отвечающий конкретным IP (проверка ошибок опроса)."""

    def __init__(self, tables, dead_ips=()):
        super().__init__(tables)
        self.dead_ips = set(dead_ips)

    def run(self, cmd, **kwargs):
        if cmd[-2] in self.dead_ips:
            return subprocess.CompletedProcess(
                cmd, 1, "", "Timeout: No Response from host")
        return super().run(cmd, **kwargs)


def test_poll_topology_end_to_end(conn, monkeypatch):
    add_device(conn, "10.0.0.10", MAC_A)
    add_device(conn, "10.0.0.11", MAC_B)
    install_snmp(
        monkeypatch,
        IpAwareSnmp(standard_tables(), dead_ips={"10.0.0.254"}),
    )
    summary = topology.poll_topology(
        conn, switches=[SWITCH_IP, "10.0.0.254"])
    assert summary["switches_polled"] == 1
    assert summary["ports_total"] == 3
    assert summary["bindings"] == 2
    assert len(summary["changed"]) == 2
    assert "10.0.0.254" in summary["errors"]
    switches, _total = topology.list_switches(conn)
    assert [item["switch_ip"] for item in switches] == [SWITCH_IP]
    uplinks, total = topology.list_uplinks(conn)
    assert total == 2
    ports_count = conn.execute(
        "SELECT COUNT(*) FROM switch_ports WHERE switch_ip = ?",
        (SWITCH_IP,),
    ).fetchone()[0]
    assert ports_count == 3


def test_poll_topology_switch_exception_goes_to_errors(conn, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(topology, "HAS_SNMPWALK", True)
    monkeypatch.setattr(topology, "poll_switch", boom)
    summary = topology.poll_topology(conn, switches=[SWITCH_IP])
    assert summary["switches_polled"] == 0
    assert "boom" in summary["errors"][SWITCH_IP]


def test_poll_topology_uses_config_switches(conn, monkeypatch):
    monkeypatch.setattr(
        settings, "_CONFIG",
        {"topology": {"switches": ["10.0.0.77"]}},
    )
    install_snmp(monkeypatch, FakeSnmp({}))
    summary = topology.poll_topology(conn)
    assert summary["switches"] == ["10.0.0.77"]
    assert summary["switches_polled"] == 0


def test_list_uplinks_filter_and_pagination(conn):
    dev_a = add_device(conn, "10.0.0.10", MAC_A)
    dev_b = add_device(conn, "10.0.0.11", MAC_B)
    for device_id, switch_ip, if_index in (
        (dev_a, SWITCH_IP, 2), (dev_b, "10.0.0.2", 1),
    ):
        conn.execute(
            """
            INSERT INTO device_uplinks (device_id, switch_ip, if_index,
             port_name, mac, first_seen, last_seen, updated_at)
            VALUES (?, ?, ?, '', '00:00:00:00:00:00', ?, ?, ?)
            """,
            (device_id, switch_ip, if_index, TS, TS, TS),
        )
    conn.commit()
    items, total = topology.list_uplinks(conn)
    assert total == 2 and len(items) == 2
    filtered, total_filtered = topology.list_uplinks(
        conn, switch_ip=SWITCH_IP)
    assert total_filtered == 1
    assert filtered[0]["ip"] == "10.0.0.10"
    page, _total = topology.list_uplinks(conn, limit=1, offset=1)
    assert len(page) == 1


def test_get_uplink_missing(conn):
    dev = add_device(conn, "10.0.0.10", MAC_A)
    assert topology.get_uplink(conn, dev) is None


# ---------- локация активов (поля building/rack) ----------

def test_asset_location_fields_declared():
    assert "building" in assets.ASSET_FIELDS
    assert "rack" in assets.ASSET_FIELDS
    assert "building" in assets.LIST_FIELDS
    assert "rack" in assets.LIST_FIELDS


def test_asset_location_set_get_clear(conn):
    dev = add_device(conn, "10.0.0.10", MAC_A)
    assets.set_asset(conn, dev, {"building": "Корпус A", "rack": "A-12"})
    asset = assets.get_asset(conn, dev)
    assert asset["building"] == "Корпус A"
    assert asset["rack"] == "A-12"
    # пустое значение очищает поле
    assets.set_asset(conn, dev, {"building": ""})
    asset = assets.get_asset(conn, dev)
    assert asset["building"] == ""
    assert asset["rack"] == "A-12"


def test_list_assets_search_by_building(conn):
    dev = add_device(conn, "10.0.0.10", MAC_A)
    add_device(conn, "10.0.0.11", MAC_B)
    assets.set_asset(conn, dev, {"building": "Корпус A"})
    rows = assets.list_assets(conn, search="Корпус A")
    assert [row["id"] for row in rows] == [dev]
    rows = assets.list_assets(conn)
    assert len(rows) == 2


def test_inventory_report_includes_location(conn):
    dev = add_device(conn, "10.0.0.10", MAC_A)
    assets.set_asset(conn, dev, {
        "building": "A", "rack": "R-1", "purchase_date": "2025-01-10",
    })
    items, total = assets.inventory_report(conn, kind="purchased")
    assert total == 1
    assert items[0]["building"] == "A"
    assert items[0]["rack"] == "R-1"


# ---------- миграция схемы ----------

def _build_prev_db(path):
    """База на одну миграцию ниже актуальной, с живыми данными."""
    previous = db.MIGRATIONS[:-1]
    connection = sqlite3.connect(path)
    try:
        for _version, sql in previous:
            connection.executescript(sql)
        connection.execute(
            "INSERT INTO devices (uid, hostname)"
            " VALUES ('mac:AA:BB:CC:DD:EE:FF', 'old-host')"
        )
        connection.execute(
            "INSERT INTO assets (device_id, inventory_number)"
            " VALUES (1, 'INV-1')"
        )
        connection.execute(
            f"PRAGMA user_version = {previous[-1][0]}"
        )
        connection.commit()
    finally:
        connection.close()


def test_migration_to_current_keeps_data(tmp_path):
    path = str(tmp_path / "vprev.db")
    _build_prev_db(path)
    applied = db.init_db(path)
    assert applied == [db.SCHEMA_VERSION]
    conn = db.get_connection(path)
    try:
        for table in ("topology_switches", "switch_ports",
                      "device_uplinks"):
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
                " AND name = ?", (table,),
            ).fetchone()
            assert row is not None, table
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(assets)")
        }
        assert {"building", "rack"} <= columns
        row = conn.execute(
            "SELECT d.hostname, a.inventory_number FROM devices d"
            " JOIN assets a ON a.device_id = d.id"
        ).fetchone()
        assert row["hostname"] == "old-host"
        assert row["inventory_number"] == "INV-1"
    finally:
        conn.close()


def test_fresh_db_has_topology_schema(tmp_path):
    path = str(tmp_path / "fresh.db")
    applied = db.init_db(path)
    assert applied == list(range(1, db.SCHEMA_VERSION + 1))
    conn = db.get_connection(path)
    try:
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(assets)")
        }
        assert {"building", "rack", "room", "location"} <= columns
    finally:
        conn.close()


def test_migrate_schema_reapply_idempotent(tmp_path):
    path = str(tmp_path / "reapply.db")
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        # «Откат» маркера версии: схема (таблицы и колонки) уже есть —
        # повторное применение ALTER не должно ломать миграцию.
        conn.execute(
            f"PRAGMA user_version = {db.SCHEMA_VERSION - 1}")
        conn.commit()
        applied = db.migrate_schema(conn, db_path=path)
        assert applied == [db.SCHEMA_VERSION]
    finally:
        conn.close()


# ---------- CLI ----------

def test_cli_topology_switches_from_args_and_config(monkeypatch):
    args = SimpleNamespace(switch=[" 10.0.0.1 ", ""])
    assert admin_cli._topology_switches(args) == ["10.0.0.1"]
    monkeypatch.setattr(
        settings, "_CONFIG",
        {"topology": {"switches": ["10.0.0.2"]}},
    )
    assert admin_cli._topology_switches(
        SimpleNamespace(switch=None)) == ["10.0.0.2"]


def test_cli_topology_poll_requires_switches(db_path, capsys):
    assert admin_cli.main(["topology", "poll"]) == 1
    assert "не заданы" in capsys.readouterr().out


def _cli_init_with_devices(db_path):
    db.init_db()
    conn = db.get_connection(db_path)
    try:
        add_device(conn, "10.0.0.10", MAC_A)
        add_device(conn, "10.0.0.11", MAC_B)
        conn.commit()
    finally:
        conn.close()


def test_cli_topology_poll_json(db_path, monkeypatch, capsys):
    _cli_init_with_devices(db_path)
    install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    rc = admin_cli.main(["topology", "poll", "--switch", SWITCH_IP,
                         "--format", "json"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["switches_polled"] == 1
    assert summary["bindings"] == 2
    assert len(summary["changed"]) == 2


def test_cli_topology_poll_table_output(db_path, monkeypatch, capsys):
    _cli_init_with_devices(db_path)
    install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    rc = admin_cli.main(["topology", "poll", "--switch", SWITCH_IP])
    assert rc == 0
    out = capsys.readouterr().out
    assert "1/1" in out
    assert SWITCH_IP in out
    assert MAC_A in out


def test_cli_topology_poll_unreachable(db_path, monkeypatch, capsys):
    _cli_init_with_devices(db_path)
    install_snmp(monkeypatch, FakeSnmp({}))
    rc = admin_cli.main(["topology", "poll", "--switch", SWITCH_IP])
    assert rc == 0
    out = capsys.readouterr().out
    assert "нет ответа SNMP" in out
    assert "0/1" in out


def test_cli_topology_list_and_show(db_path, monkeypatch, capsys):
    _cli_init_with_devices(db_path)
    install_snmp(monkeypatch, FakeSnmp(standard_tables()))
    assert admin_cli.main(
        ["topology", "poll", "--switch", SWITCH_IP]) == 0
    capsys.readouterr()

    rc = admin_cli.main(["topology", "list"])
    assert rc == 0
    out = capsys.readouterr().out
    assert SWITCH_IP in out
    assert "Всего привязок: 2" in out

    rc = admin_cli.main(["topology", "list", "--format", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["total"] == 2

    rc = admin_cli.main(["topology", "list", "--switch", "10.0.0.2"])
    assert rc == 0
    assert "Нет данных." in capsys.readouterr().out

    rc = admin_cli.main(["topology", "show", "10.0.0.10"])
    assert rc == 0
    uplink = json.loads(capsys.readouterr().out)
    assert uplink["switch_ip"] == SWITCH_IP

    conn = db.get_connection(db_path)
    try:
        add_device(conn, "10.0.0.12", "00:11:22:33:44:55")
        conn.commit()
    finally:
        conn.close()
    rc = admin_cli.main(["topology", "show", "10.0.0.12"])
    assert rc == 0
    assert "не найдена" in capsys.readouterr().out

    rc = admin_cli.main(["topology", "show", "no-such-device"])
    assert rc == 1


def test_cli_assets_edit_building_rack(db_path, capsys):
    _cli_init_with_devices(db_path)
    rc = admin_cli.main(["assets", "edit", "10.0.0.10",
                         "--building", "A", "--rack", "R-1"])
    assert rc == 0
    conn = db.get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT building, rack FROM assets").fetchone()
        assert row["building"] == "A"
        assert row["rack"] == "R-1"
    finally:
        conn.close()


# ---------- API ----------

def _api_seed_device(tmp_db_path, ip, mac):
    conn = store.get_server_connection(tmp_db_path)
    try:
        cursor = conn.execute(
            """
            INSERT INTO devices (uid, primary_mac, current_ip, hostname,
             status, first_seen, last_seen)
            VALUES (?, ?, ?, ?, 'occupied', ?, ?)
            """,
            (f"mac:{mac}", mac, ip, f"pc-{ip}", TS, TS),
        )
        device_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO mac_addresses (device_id, mac, first_seen,"
            " last_seen) VALUES (?, ?, ?, ?)",
            (device_id, mac, TS, TS),
        )
        conn.commit()
        return device_id
    finally:
        conn.close()


def test_topology_switches_endpoint(api_client, tmp_db_path):
    response = api_client.get("/api/topology/switches")
    assert response.status_code == 200
    data = response.get_json()
    assert data["items"] == []
    assert data["total"] == 0

    conn = store.get_server_connection(tmp_db_path)
    try:
        conn.execute(
            """
            INSERT INTO topology_switches (switch_ip, sys_name, sys_descr,
             community, ports_count, last_polled_at)
            VALUES (?, 'sw-core', '', 'public', 3, ?)
            """,
            (SWITCH_IP, TS),
        )
        conn.commit()
    finally:
        conn.close()

    data = api_client.get("/api/topology/switches").get_json()
    assert data["total"] == 1
    assert data["items"][0]["switch_ip"] == SWITCH_IP
    assert data["items"][0]["ports_count"] == 3
    assert data["limit"] == store.DEFAULT_PAGE_LIMIT

    assert api_client.get(
        "/api/topology/switches?limit=0").status_code == 400
    assert api_client.get(
        "/api/topology/switches?offset=-1").status_code == 400


def test_topology_uplinks_endpoint(api_client, tmp_db_path):
    device_id = _api_seed_device(tmp_db_path, "10.0.0.10", MAC_A)
    conn = store.get_server_connection(tmp_db_path)
    try:
        conn.execute(
            """
            INSERT INTO device_uplinks (device_id, switch_ip, if_index,
             port_name, mac, first_seen, last_seen, updated_at)
            VALUES (?, ?, 2, 'Gi0/1', ?, ?, ?, ?)
            """,
            (device_id, SWITCH_IP, MAC_A, TS, TS, TS),
        )
        conn.commit()
    finally:
        conn.close()

    data = api_client.get("/api/topology/uplinks").get_json()
    assert data["total"] == 1
    item = data["items"][0]
    assert item["switch_ip"] == SWITCH_IP
    assert item["port_name"] == "Gi0/1"
    assert item["ip"] == "10.0.0.10"

    filtered = api_client.get(
        "/api/topology/uplinks?switch_ip=10.0.0.2").get_json()
    assert filtered["total"] == 0

    assert api_client.get(
        "/api/topology/uplinks?limit=x").status_code == 400


def test_topology_endpoints_roles(anon_client, viewer_client):
    assert anon_client.get("/api/topology/switches").status_code == 401
    assert anon_client.get("/api/topology/uplinks").status_code == 401
    assert viewer_client.get(
        "/api/topology/switches").status_code == 200
    assert viewer_client.get(
        "/api/topology/uplinks").status_code == 200


def test_device_card_uplink_and_location(api_client, tmp_db_path):
    device_id = _api_seed_device(tmp_db_path, "10.0.0.10", MAC_A)
    conn = store.get_server_connection(tmp_db_path)
    try:
        conn.execute(
            """
            INSERT INTO assets (device_id, building, rack, room,
             inventory_number)
            VALUES (?, 'Корпус A', 'A-12', '101', 'INV-1')
            """,
            (device_id,),
        )
        conn.execute(
            """
            INSERT INTO device_uplinks (device_id, switch_ip, if_index,
             port_name, mac, first_seen, last_seen, updated_at)
            VALUES (?, ?, 2, 'Gi0/1', ?, ?, ?, ?)
            """,
            (device_id, SWITCH_IP, MAC_A, TS, TS, TS),
        )
        conn.commit()
    finally:
        conn.close()

    data = api_client.get(f"/api/devices/{device_id}").get_json()
    assert data["device"]["building"] == "Корпус A"
    assert data["device"]["rack"] == "A-12"
    assert data["device"]["room"] == "101"
    assert data["uplink"]["switch_ip"] == SWITCH_IP
    assert data["uplink"]["port_name"] == "Gi0/1"

    listing = api_client.get("/api/devices").get_json()
    item = listing["items"][0]
    assert item["building"] == "Корпус A"
    assert item["uplink_switch"] == SWITCH_IP
    assert item["uplink_port"] == "Gi0/1"


# ---------- интеграция с серверным сканом ----------

SCAN_SETTINGS = {
    "scan.subnet": "10.10.0.0/24",
    "scan.enrich_mode": "fast",
    "scan.passive_timeout": 0,
    "scan.ports": "22,80",
    "scan.nmap_args": [],
}


def _install_scan_fakes(monkeypatch, settings_values, record):
    """Мокает скан целиком; settings — по образцу test_scan_service_ext."""
    values = dict(SCAN_SETTINGS)
    values.update(settings_values)
    monkeypatch.setattr(
        scan_service, "settings",
        SimpleNamespace(
            get=lambda dotted, default=None: values[dotted]),
    )
    snapshot = {
        "timestamp": TS, "online_count": 0, "offline_count": 0,
    }
    monkeypatch.setattr(
        scan_service, "build_snapshot",
        lambda subnet, known, **kwargs: (snapshot, []),
    )
    monkeypatch.setattr(scan_service, "load_known_devices_from_db",
                        lambda path: {})
    monkeypatch.setattr(scan_service, "cleanup_known_devices",
                        lambda known: known)
    monkeypatch.setattr(scan_service, "load_previous_snapshot_from_db",
                        lambda path: None)
    monkeypatch.setattr(
        scan_service, "update_known_devices",
        lambda known, online, ts: list(online),
    )
    monkeypatch.setattr(
        scan_service, "save_snapshot_to_db",
        lambda snap, db_path=None, mode=None: record.setdefault(
            "saved", []).append(mode),
    )
    monkeypatch.setattr(
        notifications, "notify_pending_events",
        lambda db_path: {"events": 0, "delivered": 0, "failed": 0},
    )
    return snapshot


def test_topology_poll_after_scan_when_enabled(monkeypatch, tmp_path):
    record = {}
    _install_scan_fakes(monkeypatch, {"topology.enabled": True}, record)

    class FakeConn:
        def close(self):
            record["closed"] = True

    polls = []

    def fake_poll(conn):
        polls.append(conn)
        return {
            "switches": [SWITCH_IP], "switches_polled": 1,
            "ports_total": 3, "bindings": 1, "changed": [],
        }

    monkeypatch.setattr(
        scan_service, "db",
        SimpleNamespace(get_connection=lambda path: FakeConn()),
    )
    monkeypatch.setattr(
        scan_service, "topology_mod",
        SimpleNamespace(HAS_SNMPWALK=True, poll_topology=fake_poll),
    )

    result = scan_service.run_network_scan(
        db_path=str(tmp_path / "scan.db"))
    assert result["timestamp"] == TS
    assert len(polls) == 1
    assert record["closed"] is True


def test_topology_disabled_skips_poll(monkeypatch, tmp_path):
    record = {}
    _install_scan_fakes(monkeypatch, {"topology.enabled": False}, record)
    polls = []
    monkeypatch.setattr(
        scan_service, "topology_mod",
        SimpleNamespace(
            HAS_SNMPWALK=True,
            poll_topology=lambda conn: polls.append(conn),
        ),
    )
    result = scan_service.run_network_scan(
        db_path=str(tmp_path / "scan.db"))
    assert result["timestamp"] == TS
    assert polls == []


def test_topology_missing_snmpwalk_warns(monkeypatch, tmp_path, caplog):
    record = {}
    _install_scan_fakes(monkeypatch, {"topology.enabled": True}, record)
    polls = []
    monkeypatch.setattr(
        scan_service, "topology_mod",
        SimpleNamespace(
            HAS_SNMPWALK=False,
            poll_topology=lambda conn: polls.append(conn),
        ),
    )
    with caplog.at_level("WARNING"):
        scan_service.run_network_scan(
            db_path=str(tmp_path / "scan.db"))
    assert polls == []
    assert "snmpwalk не найден" in caplog.text


def test_topology_settings_error_does_not_break_scan(
        monkeypatch, tmp_path):
    """Фиктивные settings без ключа topology.enabled: ошибка глотается."""
    record = {}
    _install_scan_fakes(monkeypatch, {}, record)
    polls = []
    monkeypatch.setattr(
        scan_service, "topology_mod",
        SimpleNamespace(
            HAS_SNMPWALK=True,
            poll_topology=lambda conn: polls.append(conn),
        ),
    )
    result = scan_service.run_network_scan(
        db_path=str(tmp_path / "scan.db"))
    assert result["timestamp"] == TS
    assert polls == []
