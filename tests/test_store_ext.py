#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дополнительные тесты хранилища сервера (ncheck/server/store.py).

Файл поднимает покрытие store.py: ветки ошибок SQL и защитного разбора
времени, редкие условия миграций schema_meta, регистратура токенов,
пагинация/фильтры/сортировка API-запросов, агрегации дашборда.

Все базы — только SQLite во временных каталогах (tmp_path); рабочие файлы
БД и реальные вызовы OS/сети не затрагиваются. Тесты детерминированы:
время фиксируется явным параметром now.
"""

import sqlite3

import pytest

from ncheck import db
from ncheck.agent_schema import ReportValidationError
from ncheck.config import STATUS_OCCUPIED
from ncheck.server import store


NOW = "2026-12-20T09:00:00+00:00"


@pytest.fixture
def db_file(tmp_path):
    """Путь к временной БД (схема ещё не инициализирована)."""
    return str(tmp_path / "server.db")


@pytest.fixture
def conn(db_file):
    """Инициализированное серверное подключение к временной БД."""
    store.init_server_db(db_file)
    connection = store.get_server_connection(db_file)
    try:
        yield connection
    finally:
        connection.close()


def make_payload(**overrides):
    """Минимальный валидный отчёт агента с переопределениями полей."""
    inventory = {
        "hostname": "agent-host",
        "primary_ip": "192.168.0.10",
        "macs": ["AA:BB:CC:DD:EE:10"],
        "os_family": "linux",
        "os_name": "Ubuntu",
        "os_version": "24.04",
    }
    inventory.update(overrides.pop("inventory", None) or {})
    payload = {
        "schema_version": 1,
        "collected_at": "2026-12-20T09:00:00+00:00",
        "agent_version": "1.0.0",
        "inventory": inventory,
    }
    payload.update(overrides)
    return payload


def enroll(conn, token_ttl_days=None, **token_kwargs):
    """Создаёт токен регистрации и сразу обменивает его на агента."""
    raw, _ = store.create_enrollment_token(conn, now=NOW, **token_kwargs)
    return store.enroll_agent(conn, raw, now=NOW,
                              token_ttl_days=token_ttl_days)


def agent_record(conn, agent):
    """Полная запись агента из БД (enroll_agent отдаёт только публичные поля)."""
    return conn.execute(
        "SELECT * FROM agents WHERE agent_id = ?", (agent["agent_id"],)
    ).fetchone()


def test_migrate_server_schema_rejects_newer_schema(conn):
    """Серверная схема новее программы — обновление отказано, база цела."""
    conn.execute("UPDATE schema_meta SET version = 99 WHERE key = 'server'")
    conn.commit()
    with pytest.raises(db.SchemaVersionError):
        store.migrate_server_schema(conn)
    # Версия не понижена и список ожидающих миграций пуст.
    assert store.server_schema_version(conn) == 99
    assert store.pending_server_migrations(conn) == []


def test_create_enrollment_token_validates_arguments(conn):
    """ttl_minutes <= 0 и max_uses < 1 — ValueError, токен не создаётся."""
    with pytest.raises(ValueError):
        store.create_enrollment_token(conn, ttl_minutes=0, now=NOW)
    with pytest.raises(ValueError):
        store.create_enrollment_token(conn, ttl_minutes=-5, now=NOW)
    with pytest.raises(ValueError):
        store.create_enrollment_token(conn, max_uses=0, now=NOW)
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agent_enrollment_tokens"
    ).fetchone()["n"] == 0


def test_list_enrollment_tokens_marks_broken_expiry_as_expired(conn):
    """Нечитаемый expires_at трактуется как состояние expired."""
    conn.execute(
        "INSERT INTO agent_enrollment_tokens"
        " (token_hash, label, created_at, expires_at, max_uses, used_count)"
        " VALUES ('h-broken', 'broken', ?, 'not-a-date', 1, 0)",
        (NOW,),
    )
    conn.commit()
    items = store.list_enrollment_tokens(conn, now=NOW)
    assert len(items) == 1
    assert items[0]["state"] == "expired"
    assert items[0]["label"] == "broken"


def test_enroll_agent_rejects_bad_registration_tokens(conn):
    """Пустой/нестроковый/неизвестный токен регистрации — EnrollmentError."""
    for bad in ("", None, 123, "enr_does_not_exist"):
        with pytest.raises(store.EnrollmentError):
            store.enroll_agent(conn, bad, now=NOW)
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agents"
    ).fetchone()["n"] == 0


def test_enroll_agent_treats_unparseable_expiry_as_expired(conn):
    """expires_at без корректной даты означает истёкший токен."""
    raw = "enr_broken_expiry"
    conn.execute(
        "INSERT INTO agent_enrollment_tokens"
        " (token_hash, label, created_at, expires_at, max_uses, used_count)"
        " VALUES (?, '', ?, 'garbage', 1, 0)",
        (store._token_hash(raw), NOW),
    )
    conn.commit()
    with pytest.raises(store.EnrollmentError):
        store.enroll_agent(conn, raw, now=NOW)
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agents"
    ).fetchone()["n"] == 0


def test_enroll_agent_raises_when_used_count_race_is_lost(db_file, conn):
    """Условный UPDATE проиграл гонку (rowcount != 1) — отказ и откат."""
    raw, _ = store.create_enrollment_token(conn, max_uses=2, now=NOW)

    class LostCursor:
        """Курсор с навсегда нулевым rowcount (проигранная гонка)."""

        rowcount = 0

        def __init__(self, cursor):
            self._cursor = cursor

        def __getattr__(self, name):
            return getattr(self._cursor, name)

    class RacingConnection(sqlite3.Connection):
        """Подключение, имитиющее параллельное изменение таблицы."""

        def execute(self, sql, parameters=()):
            cursor = super().execute(sql, parameters)
            if sql.lstrip().upper().startswith(
                    "UPDATE AGENT_ENROLLMENT_TOKENS"):
                return LostCursor(cursor)
            return cursor

    race_conn = sqlite3.connect(db_file, factory=RacingConnection)
    race_conn.row_factory = sqlite3.Row
    try:
        with pytest.raises(store.EnrollmentError):
            store.enroll_agent(race_conn, raw, now=NOW)
    finally:
        race_conn.close()

    # Транзакция откачена: токен не израсходован, агент не создан.
    row = conn.execute(
        "SELECT used_count FROM agent_enrollment_tokens"
    ).fetchone()
    assert row["used_count"] == 0
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agents"
    ).fetchone()["n"] == 0


def test_enroll_agent_rolls_back_on_unexpected_error(conn, monkeypatch):
    """Неожиданная ошибка внутри транзакции — rollback и проброс."""
    raw, _ = store.create_enrollment_token(conn, now=NOW)

    def boom(count):
        raise RuntimeError("сбой генератора токенов")

    monkeypatch.setattr(store.secrets, "token_hex", boom)
    with pytest.raises(RuntimeError):
        store.enroll_agent(conn, raw, now=NOW)

    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agents"
    ).fetchone()["n"] == 0
    row = conn.execute(
        "SELECT used_count FROM agent_enrollment_tokens"
    ).fetchone()
    assert row["used_count"] == 0


def test_authenticate_agent_rejects_invalid_and_expired_tokens(conn):
    """Невалидный токен и токен с битым сроком действия — None."""
    assert store.authenticate_agent(conn, "", now=NOW) is None
    assert store.authenticate_agent(conn, None, now=NOW) is None
    assert store.authenticate_agent(conn, "agnt_unknown", now=NOW) is None

    agent = enroll(conn)
    assert store.authenticate_agent(conn, agent["agent_token"],
                                    now=NOW) is not None

    record = agent_record(conn, agent)
    conn.execute(
        "UPDATE agents SET token_expires_at = 'garbage' WHERE id = ?",
        (record["id"],),
    )
    conn.commit()
    assert store.authenticate_agent(conn, agent["agent_token"],
                                    now=NOW) is None


def test_agent_token_status_reports_all_states(conn):
    """Статусы токена агента: unknown/ok/revoked/expired."""
    assert store.agent_token_status(conn, "", now=NOW) == "unknown"
    assert store.agent_token_status(conn, None, now=NOW) == "unknown"
    assert store.agent_token_status(conn, "agnt_unknown", now=NOW) == "unknown"

    live = enroll(conn, token_ttl_days=1)
    assert store.agent_token_status(conn, live["agent_token"],
                                    now=NOW) == "ok"

    revoked = enroll(conn)
    conn.execute(
        "UPDATE agents SET revoked_at = ? WHERE id = ?",
        (NOW, agent_record(conn, revoked)["id"]),
    )
    conn.commit()
    assert store.agent_token_status(conn, revoked["agent_token"],
                                    now=NOW) == "revoked"

    broken = enroll(conn)
    conn.execute(
        "UPDATE agents SET token_expires_at = 'not-a-date' WHERE id = ?",
        (agent_record(conn, broken)["id"],),
    )
    conn.commit()
    assert store.agent_token_status(conn, broken["agent_token"],
                                    now=NOW) == "expired"


def test_valid_ipv4_helper_branches():
    """_valid_ipv4: не-строка/пусто -> '', мусор -> '', корректный IP."""
    assert store._valid_ipv4(None) == ""
    assert store._valid_ipv4("") == ""
    assert store._valid_ipv4("   ") == ""
    assert store._valid_ipv4(12345) == ""
    assert store._valid_ipv4("999.1.1.1") == ""
    assert store._valid_ipv4("not-an-ip") == ""
    assert store._valid_ipv4(" 192.168.0.10 ") == "192.168.0.10"
    assert store._valid_ipv4("192.168.0.10") == "192.168.0.10"


def test_record_agent_report_rejects_bad_history_limit(conn):
    """history_limit < 1 — ValueError до каких-либо записей в базу."""
    agent = enroll(conn)
    with pytest.raises(ValueError):
        store.record_agent_report(conn, agent, make_payload(),
                                  history_limit=0, now=NOW)
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agent_reports"
    ).fetchone()["n"] == 0


def test_record_agent_report_propagates_validation_error(conn):
    """Ошибка схемы отчёта пробрасывается как есть (без обёртки)."""
    agent = enroll(conn)
    bad = make_payload()
    bad["schema_version"] = 99
    with pytest.raises(ReportValidationError):
        store.record_agent_report(conn, agent, bad, now=NOW)
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agent_reports"
    ).fetchone()["n"] == 0


def test_record_agent_report_collects_interface_macs(conn):
    """MAC из network_interfaces дополняют macs, дубликаты отбрасываются."""
    agent = enroll(conn)
    payload = make_payload(inventory={
        "macs": [],
        "network_interfaces": [
            {"name": "eth0", "mac": "AA:BB:CC:DD:EE:21"},
            {"name": "eth0", "mac": "AA:BB:CC:DD:EE:21"},
            {"name": "wlan0", "mac": "AA:BB:CC:DD:EE:22"},
        ],
    })
    result = store.record_agent_report(conn, agent_record(conn, agent),
                                       payload, remote_ip="192.168.0.10",
                                       now=NOW)
    assert result["device_id"] is not None
    macs = {
        row["mac"]
        for row in conn.execute(
            "SELECT mac FROM mac_addresses WHERE device_id = ?",
            (result["device_id"],),
        )
    }
    assert macs == {"AA:BB:CC:DD:EE:21", "AA:BB:CC:DD:EE:22"}


def test_record_agent_report_windows_family_sets_device_type(conn):
    """os_family=windows даёт device_type windows_pc и уверенность 0.95."""
    agent = enroll(conn)
    payload = make_payload(inventory={"os_family": "Windows"})
    result = store.record_agent_report(conn, agent_record(conn, agent),
                                       payload, remote_ip="192.168.0.10",
                                       now=NOW)
    row = conn.execute(
        "SELECT device_type, confidence FROM devices WHERE id = ?",
        (result["device_id"],),
    ).fetchone()
    assert row["device_type"] == "windows_pc"
    assert row["confidence"] == 0.95


def test_record_agent_report_rolls_back_on_storage_failure(conn, monkeypatch):
    """Сбой сохранения устройства — откат транзакции и проброс ошибки."""
    agent = enroll(conn)
    record = agent_record(conn, agent)

    def boom(*args, **kwargs):
        raise RuntimeError("сбой upsert_device")

    monkeypatch.setattr(db, "upsert_device", boom)
    with pytest.raises(RuntimeError):
        store.record_agent_report(conn, record, make_payload(), now=NOW)

    assert conn.execute(
        "SELECT COUNT(*) AS n FROM agent_reports"
    ).fetchone()["n"] == 0
    row = conn.execute(
        "SELECT last_seen FROM agents WHERE id = ?", (record["id"],)
    ).fetchone()
    assert row["last_seen"] is None


def test_list_agents_survives_corrupt_inventory_and_last_seen(conn):
    """Битый JSON инвентаря и нечитаемая last_seen не роняют список."""
    agent = enroll(conn)
    record = agent_record(conn, agent)
    conn.execute(
        "UPDATE agents SET latest_inventory_json = 'not-json', "
        "last_seen = 'garbage' WHERE id = ?",
        (record["id"],),
    )
    # Валидный JSON, но не объект: инвентарь тоже остаётся пустым.
    conn.execute(
        "INSERT INTO agents (agent_id, token_hash, hostname, created_at,"
        " latest_inventory_json) VALUES ('agt_x', 'hx', 'x', ?, '[1, 2]')",
        (NOW,),
    )
    conn.commit()
    agents = store.list_agents(conn, now=NOW)
    by_id = {item["agent_id"]: item for item in agents}

    broken = by_id[agent["agent_id"]]
    assert broken["inventory"] == {}
    assert broken["status"] == "offline"

    non_dict = by_id["agt_x"]
    assert non_dict["inventory"] == {}
    # Нет ни last_seen, ни отзыва — статус pending.
    assert non_dict["status"] == "pending"


def test_list_devices_joins_assets_and_orders_dashboard(conn):
    """list_devices: активы джойнятся; занятые с IP идут первыми."""
    first = db.upsert_device(
        conn, ip="192.168.0.10", macs=["AA:BB:CC:DD:EE:01"],
        profile={"hostname": "host-10"}, status=STATUS_OCCUPIED,
        timestamp="2026-12-20T09:00:00+00:00",
    )
    conn.execute(
        "INSERT INTO assets (device_id, inventory_number, location,"
        " responsible_person) VALUES (?, 'INV-1', 'Кабинет 1',"
        " 'Иванов И.И.')",
        (first,),
    )
    second_id = conn.execute(
        "INSERT INTO devices (uid, hostname, current_ip, status, last_seen)"
        " VALUES ('ip:192.168.0.20', 'host-20', '192.168.0.20', 'occupied',"
        " '2026-12-20T10:00:00+00:00')"
    ).lastrowid
    third_id = conn.execute(
        "INSERT INTO devices (uid, hostname, current_ip, status, last_seen)"
        " VALUES ('legacy-1', 'старый', NULL, 'offline',"
        " '2026-12-19T10:00:00+00:00')"
    ).lastrowid
    conn.commit()

    rows = store.list_devices(conn)
    # Занятые с IP идут первыми (внутри группы — по убыванию last_seen),
    # offline без IP — последними.
    assert [row["id"] for row in rows] == [second_id, first, third_id]

    enriched = next(row for row in rows if row["id"] == first)
    assert enriched["inventory_number"] == "INV-1"
    assert enriched["location"] == "Кабинет 1"
    assert enriched["responsible_person"] == "Иванов И.И."
    assert enriched["status"] == STATUS_OCCUPIED

    plain = next(row for row in rows if row["id"] == second_id)
    assert plain["inventory_number"] is None


def test_list_scan_runs_orders_desc_and_clamps_limit(conn):
    """list_scan_runs: новые записи сверху; limit зажат в диапазон 1..100."""
    for day in range(20, 23):
        conn.execute(
            "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
            " total_hosts, online_count, offline_count, conflict_count,"
            " duration_sec) VALUES (?, ?, '10.0.0.0/24', 'scan', 254, 2,"
            " 252, 0, 1.25)",
            (f"2026-12-{day}T09:00:00+00:00",
             f"2026-12-{day}T09:00:05+00:00"),
        )
    conn.commit()

    runs = store.list_scan_runs(conn)
    assert len(runs) == 3
    assert runs[0]["id"] > runs[1]["id"] > runs[2]["id"]
    assert runs[0]["subnet"] == "10.0.0.0/24"
    assert runs[0]["duration_sec"] == 1.25

    assert len(store.list_scan_runs(conn, limit=2)) == 2
    # limit < 1 поднимается до 1, limit > 100 опускается до 100.
    assert len(store.list_scan_runs(conn, limit=0)) == 1
    assert len(store.list_scan_runs(conn, limit=10 ** 6)) == 3


def test_query_devices_sort_accepts_blank_tokens(conn):
    """Пустые токены сортировки (лишние запятые/пробелы) пропускаются."""
    items, total = store.query_devices(conn, sort=",  hostname , -ip,")
    assert items == []
    assert total == 0


def test_query_devices_sort_rejects_unknown_fields(conn):
    """Неизвестное поле и сортировка из одних запятых — ValueError."""
    with pytest.raises(ValueError):
        store.query_devices(conn, sort=",,,")
    with pytest.raises(ValueError):
        store.query_devices(conn, sort="password; DROP TABLE devices")


def test_query_events_filter_paginate_and_export(conn):
    """query_events: фильтр по типу, пагинация, выгрузка всех строк."""
    device_id = db.upsert_device(
        conn, ip="192.168.0.30", macs=["AA:BB:CC:DD:EE:30"],
        profile={"hostname": "host-30"}, status=STATUS_OCCUPIED,
        timestamp="2026-12-20T09:00:00+00:00",
    )
    conn.executemany(
        "INSERT INTO events (created_at, event_type, device_id, ip, details)"
        " VALUES (?, ?, ?, ?, ?)",
        [
            ("2026-12-20T09:00:00+00:00", "DEVICE_NEW", device_id,
             "192.168.0.30", "{}"),
            ("2026-12-20T09:10:00+00:00", "IP_CONFLICT", None,
             "192.168.0.40", None),
            ("2026-12-20T09:20:00+00:00", "DEVICE_NEW", None, None, None),
        ],
    )
    conn.commit()

    items, total = store.query_events(conn)
    assert total == 3
    assert len(items) == 3
    # События newest-first; у события без устройства hostname/friendly_name ''.
    orphan = items[0]
    assert orphan["event_type"] == "DEVICE_NEW"
    assert orphan["ip"] is None
    assert orphan["hostname"] == ""
    assert orphan["friendly_name"] == ""

    attached = next(item for item in items if item["device_id"] == device_id)
    assert attached["hostname"] == "host-30"

    filtered, ftotal = store.query_events(conn, event_type="DEVICE_NEW")
    assert ftotal == 2
    assert len(filtered) == 2
    assert {item["event_type"] for item in filtered} == {"DEVICE_NEW"}

    page, _ = store.query_events(conn, limit=1, offset=1)
    assert len(page) == 1
    assert page[0]["id"] == items[1]["id"]

    beyond, _ = store.query_events(conn, limit=10, offset=100)
    assert beyond == []

    # limit=None — выгрузка всех строк без пагинации (экспорт).
    everything, etotal = store.query_events(conn, limit=None)
    assert etotal == 3
    assert len(everything) == 3
