#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Точечные тесты покрытия целевых строк ncheck/server/store.py.

Покрывают: предупреждение «Тяжёлый запрос устройств» при нулевом пороге
(1013), пропуск битого raw_json в _load_run_devices/compare_scans
(1083–1084) и get_scan_snapshot (1178–1179), ключ сортировки не-IPv4
(1097), агрегацию ОС агентов в build_stats (1427–1432), разбор смешанных
raw_json в истории device_detail (1515–1516, 1518) и отказ set_event_state
при неизвестном состоянии (1579). БД — только временные (tmp_path).
"""

import json
import logging
import sqlite3

import pytest

from ncheck import db
from ncheck.server import store


@pytest.fixture
def server_conn(tmp_db_path):
    """Подключение к серверной БД со применёнными миграциями."""
    store.init_server_db(tmp_db_path)
    conn = db.get_connection(tmp_db_path)
    try:
        yield conn
    finally:
        conn.close()


def _insert_run(conn, started_at="2026-01-01T00:00:00+00:00"):
    """Одна строка scan_runs; возвращает id."""
    cur = conn.execute(
        "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
        " total_hosts, online_count, offline_count, conflict_count,"
        " duration_sec)"
        " VALUES (?, ?, '', 'scan', 0, 0, 0, 0, NULL)",
        (started_at, started_at),
    )
    conn.commit()
    return cur.lastrowid


def _insert_scan_device(conn, run_id, ip, raw_json, device_id=None):
    """Одна строка scan_devices; возвращает id."""
    cur = conn.execute(
        "INSERT INTO scan_devices (run_id, device_id, ip, status, raw_json)"
        " VALUES (?, ?, ?, '', ?)",
        (run_id, device_id, ip, raw_json),
    )
    conn.commit()
    return cur.lastrowid


class TestHeavyDeviceQuery:
    """Строка 1013: warning при превышении порога тяжёлого запроса."""

    def test_zero_threshold_always_warns(self, server_conn, monkeypatch,
                                         caplog):
        monkeypatch.setattr(store, "_SLOW_QUERY_MS", 0)
        caplog.set_level(logging.WARNING, logger="ncheck.server.store")
        items, total = store.query_devices(server_conn)
        assert items == []
        assert total == 0
        assert any("Тяжёлый запрос устройств" in record.getMessage()
                   for record in caplog.records)


class TestRunDevicesLoading:
    """Строки 1083–1084 и 1178–1179: битый raw_json пропускается."""

    def test_load_run_devices_skips_broken_json(self, server_conn):
        run_a = _insert_run(server_conn)
        run_b = _insert_run(server_conn)
        _insert_scan_device(server_conn, run_a, "10.0.0.1",
                            json.dumps({"ip": "10.0.0.1"}))
        _insert_scan_device(server_conn, run_b, "10.0.0.2", "{bit")
        _insert_scan_device(server_conn, run_b, "10.0.0.3",
                            json.dumps({"ip": "10.0.0.3"}))
        devices = store._load_run_devices(server_conn, run_b)
        assert sorted(devices) == ["10.0.0.3"]

        result = store.compare_scans(server_conn, run_a, run_b)
        assert result is not None
        assert [dev["ip"] for dev in result["added"]] == ["10.0.0.3"]
        assert [dev["ip"] for dev in result["removed"]] == ["10.0.0.1"]
        assert result["changed"] == []

    def test_get_scan_snapshot_skips_broken_json(self, server_conn):
        run_id = _insert_run(server_conn)
        _insert_scan_device(server_conn, run_id, "10.0.0.1", "{бит")
        _insert_scan_device(server_conn, run_id, "10.0.0.2",
                            json.dumps({"ip": "10.0.0.2", "hostname": "ok"}))
        snapshot = store.get_scan_snapshot(server_conn, run_id)
        assert snapshot is not None
        assert [dev.get("ip") for dev in snapshot["devices"]] == ["10.0.0.2"]


class TestIpSortKey:
    """Строка 1097: не-IPv4 сортируется лексикой после IPv4."""

    def test_non_ipv4_keys(self):
        assert store._ip_sort_key("fe80::1") == (1, "fe80::1")
        assert store._ip_sort_key("") == (1, "")
        assert store._ip_sort_key(None) == (1, "")
        assert store._ip_sort_key("10.0.0.1") == (0, (10, 0, 0, 1), "")


def _insert_agent(conn, agent_id, inventory_json):
    """Прямая строка agents с заданным latest_inventory_json."""
    conn.execute(
        "INSERT INTO agents (agent_id, token_hash, hostname, agent_version,"
        " created_at, latest_inventory_json)"
        " VALUES (?, ?, '', '1.0', '2026-01-01T00:00:00+00:00', ?)",
        (agent_id, "hash-" + agent_id, inventory_json),
    )
    conn.commit()


class TestAgentsOsAggregation:
    """Строки 1427–1432: распределение агентов по ОС в build_stats."""

    def test_broken_and_empty_inventories_are_normalized(self, server_conn):
        # Колонка latest_inventory_json объявлена NOT NULL, поэтому вместо
        # NULL используется пустая строка — та же ветка `or "{}"`.
        _insert_agent(server_conn, "broken", "{бит")   # битый JSON -> пропуск
        _insert_agent(server_conn, "empty", "")        # '' -> {} -> Неизвестно
        _insert_agent(server_conn, "ubuntu", '{"os_name": "Ubuntu"}')
        _insert_agent(server_conn, "no-os", '{"other": 1}')  # нет os_name
        stats = store.build_stats(server_conn)
        by_os = {item["name"]: item["count"]
                 for item in stats["agents"]["by_os"]}
        assert by_os == {"Неизвестно": 2, "Ubuntu": 1}

    def test_null_inventory_is_impossible_by_schema(self, server_conn):
        with pytest.raises(sqlite3.IntegrityError):
            _insert_agent(server_conn, "null-agent", None)


class TestDeviceDetailHistory:
    """Строки 1515–1516 и 1518: смешанные raw_json в истории устройства."""

    @staticmethod
    def _seed_history(conn):
        device_cur = conn.execute(
            "INSERT INTO devices (uid, current_ip, hostname, status)"
            " VALUES ('cov:hist', '10.9.0.7', 'hist-host', 'occupied')")
        conn.commit()
        device_id = device_cur.lastrowid
        run_id = _insert_run(conn)
        old = {"ip": "10.9.0.7", "hostname": "old-name",
               "macs": ["AA:BB:CC:DD:EE:01"], "status": "occupied"}
        new = {"ip": "10.9.0.7", "hostname": "new-name",
               "macs": ["FF:EE:DD:CC:BB:00"], "status": "offline"}
        # Порядок вставки = возрастание id; чтение идёт ORDER BY id DESC:
        # новые -> старые, поэтому два валидных dict остаются последними
        # для сравнения, а битые/NULL/список стоят ниже.
        _insert_scan_device(conn, run_id, "10.9.0.7", "{бит",   # битый JSON
                            device_id=device_id)
        _insert_scan_device(conn, run_id, "10.9.0.7", None,     # NULL
                            device_id=device_id)
        _insert_scan_device(conn, run_id, "10.9.0.7", "[1, 2]",  # не dict
                            device_id=device_id)
        _insert_scan_device(conn, run_id, "10.9.0.7", json.dumps(old),
                            device_id=device_id)
        _insert_scan_device(conn, run_id, "10.9.0.7", json.dumps(new),
                            device_id=device_id)
        return device_id

    def test_changes_computed_between_last_valid_rows(self, server_conn):
        device_id = self._seed_history(server_conn)
        detail = store.device_detail(server_conn, device_id)
        assert detail is not None
        assert len(detail["history"]) == 5
        assert detail["appearances"] == 5
        changes = {item["field"]: item for item in detail["changes"]}
        assert changes["hostname"]["old"] == "old-name"
        assert changes["hostname"]["new"] == "new-name"
        assert changes["mac"]["old"] == "AA:BB:CC:DD:EE:01"
        assert changes["mac"]["new"] == "FF:EE:DD:CC:BB:00"
        assert changes["status"]["old"] == "occupied"
        assert changes["status"]["new"] == "offline"
        assert "os" not in changes  # ОС не менялась


class TestSetEventState:
    """Строка 1579: неизвестное состояние — ValueError."""

    def test_bogus_state_raises_value_error(self, server_conn):
        with pytest.raises(ValueError, match="state должен быть одним из"):
            store.set_event_state(server_conn, 1, "bogus")
