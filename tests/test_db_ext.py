#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты непокрытых ветвей ``ncheck/db.py``.

Миграция данных JSON->SQLite, дедупликация событий, DEVICE_ONLINE,
чтение реестра/истории из SQLite, ``migrate_known_devices_to_db``
и защитные ветки миграции времени. Все тесты — на временных БД
(``tmp_path``), рабочую базу не трогают.
"""

import json

from ncheck import db
from ncheck.config import STATUS_OFFLINE, STATUS_OCCUPIED


def _snapshot_file(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


# ---------- migrate_data_to_db ----------
def test_migrate_data_without_db_file_returns_empty(tmp_path):
    assert db.migrate_data_to_db(str(tmp_path / "absent.db")) == {}


def test_migrate_data_from_json_files(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))  # пустая схема

    _snapshot_file(tmp_path, "known_devices.json", {
        "10.0.0.1": {"macs": ["aa:bb:cc:dd:ee:01"], "hostname": "router",
                     "last_seen": "2026-01-01T00:00:00"},
        "10.0.0.2": {"macs": ["aa:bb:cc:dd:ee:02"], "hostname": "pc"},
        "broken": "не словарь",
    })
    _snapshot_file(tmp_path, "scan_history.json", [
        # Два снимка с одинаковыми timestamp+subnet: второй отсеивается
        # явной проверкой дубликатов (UNIQUE-констрейнта на scan_runs нет).
        {"timestamp": "2026-01-01T00:00:00", "subnet": "10.0.0.0/24",
         "total_hosts": 254, "online_count": 2, "offline_count": 0,
         "conflict_count": 0, "duration_sec": 1.5},
        {"timestamp": "2026-01-01T00:00:00", "subnet": "10.0.0.0/24"},
        "не снимок",
        {"subnet": "10.0.0.0/24"},  # без timestamp — пропуск
    ])

    counts = db.migrate_data_to_db(str(db_file))

    # Не-словарь в реестре пропущен; не-снимок и снимок без ts пропущены.
    assert counts["known_devices"] == 2
    # Дубликат по (timestamp, subnet) отсеян явной проверкой.
    assert counts["scan_history"] == 1

    conn = db.get_connection(str(db_file))
    try:
        devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        runs = conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
        assets = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    finally:
        conn.close()

    assert devices == 2
    assert runs == 1        # дубликат по (subnet, started_at) не вставлен
    assert assets == 2      # карточки активов созданы при миграции


def test_migrate_data_known_failure_isolated(tmp_path, monkeypatch):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))
    _snapshot_file(tmp_path, "known_devices.json",
                   {"10.0.0.1": {"macs": [], "hostname": "х"}})

    def boom(known, db_path=None):
        raise RuntimeError("миграция не удалась")

    monkeypatch.setattr(db, "migrate_known_devices_to_db", boom)

    counts = db.migrate_data_to_db(str(db_file))

    # Падение миграции реестра не ломает всю процедуру.
    assert counts == {"known_devices": 0, "scan_history": 0}


def test_migrate_data_history_failure_isolated(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))
    # SQLite не умеет привязывать dict к параметру — вставка упадёт.
    _snapshot_file(tmp_path, "scan_history.json", [
        {"timestamp": "t1", "subnet": "10.0.0.0/24",
         "total_hosts": {"сломано": 1}},
    ])

    counts = db.migrate_data_to_db(str(db_file))

    assert counts["known_devices"] == 0
    assert counts["scan_history"] == 0


# ---------- Версия схемы и бэкап ----------
class _StubConn:
    """Заглушка conn: execute(...) -> fetchone() с фиксированной строкой."""

    def __init__(self, row):
        self._row = row

    def execute(self, sql):
        return self

    def fetchone(self):
        return self._row


def test_current_schema_version_empty_pragma():
    assert db.current_schema_version(_StubConn(None)) == 0
    assert db.current_schema_version(_StubConn((None,))) == 0
    assert db.current_schema_version(_StubConn((2,))) == 2


def test_backup_database_without_file_returns_none(tmp_path):
    assert db.backup_database(None, str(tmp_path / "absent.db")) is None


def test_get_connection_creates_parent_dir(tmp_path):
    db_file = tmp_path / "sub" / "dir" / "ncheck.db"

    conn = db.get_connection(str(db_file))
    try:
        conn.execute("SELECT 1").fetchone()
    finally:
        conn.close()

    assert db_file.exists()


def test_table_counts_reports_errors(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        counts = db.table_counts(conn, ["devices", "absent_table"])
    finally:
        conn.close()

    assert counts["devices"] == 0
    assert counts["absent_table"].startswith("ошибка:")


def test_init_db_runs_data_migration(tmp_path):
    db_file = tmp_path / "ncheck.db"
    _snapshot_file(tmp_path, "known_devices.json",
                   {"10.0.0.1": {"macs": ["aa"], "hostname": "r"}})

    applied = db.init_db(str(db_file))

    assert applied == list(range(1, db.SCHEMA_VERSION + 1))
    known = db.load_known_devices_from_db(str(db_file))
    assert "10.0.0.1" in known


def test_init_db_data_migration_failure_is_swallowed(tmp_path, monkeypatch):
    db_file = tmp_path / "ncheck.db"

    def boom(db_path=None):
        raise RuntimeError("БД недоступна")

    monkeypatch.setattr(db, "migrate_data_to_db", boom)

    applied = db.init_db(str(db_file))

    assert applied == list(range(1, db.SCHEMA_VERSION + 1))


def test_normalize_macs_skips_empty_and_dedups():
    assert db._normalize_macs([]) == []
    assert db._normalize_macs(None) == []
    assert db._normalize_macs(
        ["", None, "aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF"],
    ) == ["AA:BB:CC:DD:EE:FF"]


# ---------- record_event: дедупликация ----------
def _events(conn):
    return [row["event_type"]
            for row in conn.execute("SELECT event_type FROM events ORDER BY id")]


def test_record_event_dedup_by_ip_uses_settings_default(tmp_path, monkeypatch):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))
    monkeypatch.setattr(
        db.settings, "get",
        lambda dotted, default=None: (
            24 if dotted == "notifications.dedup_window_hours" else default
        ),
    )

    conn = db.get_connection(str(db_file))
    try:
        first = db.record_event(conn, "TEST", ip="10.0.0.1")
        second = db.record_event(conn, "TEST", ip="10.0.0.1")

        assert first is not None
        # Повтор в пределах окна дедупликации не пишется.
        assert second is None
    finally:
        conn.close()


def test_record_event_broken_created_at_disables_dedup(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        first = db.record_event(conn, "TEST", ip="10.0.0.1",
                                created_at="мусор", dedup_hours=24)
        second = db.record_event(conn, "TEST", ip="10.0.0.1",
                                 created_at="мусор", dedup_hours=24)

        # Нечитаемая created_at -> cutoff None -> дедупликация отключена.
        assert first is not None
        assert second is not None
    finally:
        conn.close()


def test_record_event_dedup_by_device_id(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        first = db.record_event(conn, "TEST", device_id=42, dedup_hours=0)
        assert first is not None  # dedup_hours=0 — окно отключено

        second = db.record_event(conn, "TEST", device_id=42, dedup_hours=24)
        assert second is None     # дедуп по device_id (IP не задан)
    finally:
        conn.close()


# ---------- save_snapshot_to_db: события жизненного цикла ----------
def _scan_snapshot(timestamp, devices):
    return {
        "timestamp": timestamp,
        "subnet": "10.0.0.0/24",
        "total_hosts": 254,
        "online_count": sum(1 for d in devices
                            if d["status"] in (STATUS_OCCUPIED,)),
        "offline_count": sum(1 for d in devices
                             if d["status"] == STATUS_OFFLINE),
        "devices": devices,
    }


def test_save_snapshot_records_device_online_event(tmp_path):
    db_file = tmp_path / "ncheck.db"

    db.save_snapshot_to_db(
        _scan_snapshot("2026-01-01T00:00:00", [
            {"ip": "10.0.0.1", "status": STATUS_OFFLINE,
             "macs": ["aa:bb:cc:dd:ee:01"], "hostname": "host"},
        ]),
        str(db_file),
    )
    db.save_snapshot_to_db(
        _scan_snapshot("2026-01-02T00:00:00", [
            {"ip": "10.0.0.1", "status": STATUS_OCCUPIED,
             "macs": ["aa:bb:cc:dd:ee:01"], "hostname": "host"},
        ]),
        str(db_file),
    )

    conn = db.get_connection(str(db_file))
    try:
        events = _events(conn)
    finally:
        conn.close()

    # Устройство было offline и вернулось — DEVICE_ONLINE зафиксирован.
    assert "DEVICE_ONLINE" in events


def test_run_to_snapshot_skips_broken_raw_json(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.save_snapshot_to_db(
        _scan_snapshot("2026-01-01T00:00:00", [
            {"ip": "10.0.0.1", "status": STATUS_OCCUPIED,
             "macs": ["aa"], "hostname": "host"},
        ]),
        str(db_file),
    )

    conn = db.get_connection(str(db_file))
    try:
        conn.execute("UPDATE scan_devices SET raw_json = 'не json'")
        conn.commit()
    finally:
        conn.close()

    history = db.load_history_from_db(str(db_file))

    assert len(history) == 1
    # Битый raw_json пропускается — снимок остаётся, но без устройств.
    assert history[0]["devices"] == []


# ---------- Чтение снимков/реестра: ошибки SQLite ----------
def test_load_previous_snapshot_sqlite_error(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        conn.execute("DROP TABLE scan_runs")
        conn.commit()
    finally:
        conn.close()

    assert db.load_previous_snapshot_from_db(str(db_file)) is None


def test_load_history_sqlite_error(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        conn.execute("DROP TABLE scan_runs")
        conn.commit()
    finally:
        conn.close()

    assert db.load_history_from_db(str(db_file)) == []


def test_load_history_zero_limit_and_absent_db(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    assert db.load_history_from_db(str(db_file), limit=0) == []
    assert db.load_history_from_db(str(tmp_path / "absent.db")) == []


def test_load_known_devices_empty_db_file(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db_file.write_bytes(b"")  # валидный пустой SQLite-файл без таблиц

    assert db.load_known_devices_from_db(str(db_file)) == {}


def test_load_known_devices_from_db_profiles_and_gaps(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.save_snapshot_to_db(
        _scan_snapshot("2026-01-01T00:00:00", [
            {"ip": "10.0.0.1", "status": STATUS_OCCUPIED,
             "macs": ["aa:bb:cc:dd:ee:01"], "hostname": "host",
             "open_ports": [{"port": 80}], "banners": {"http": {}},
             "snmp": {}, "smb": None},
        ]),
        str(db_file),
    )

    conn = db.get_connection(str(db_file))
    try:
        # Устройство-призрак без IP и битый raw_json профиля.
        conn.execute(
            "INSERT INTO devices (uid, current_ip, hostname)"
            " VALUES (?, ?, ?)",
            ("ip:ghost", None, "ghost"),
        )
        conn.execute("UPDATE scan_devices SET raw_json = 'не json'")
        conn.commit()
    finally:
        conn.close()

    known = db.load_known_devices_from_db(str(db_file))

    assert "10.0.0.1" in known
    entry = known["10.0.0.1"]
    assert entry["hostname"] == "host"
    assert entry["macs"] == ["AA:BB:CC:DD:EE:01"]
    # Профиль битый -> значения по умолчанию.
    assert entry["open_ports"] == []
    # Запись без current_ip в реестр не попадает.
    assert "ghost" not in known


def test_load_known_devices_sqlite_error(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        # Таблиц остались (has_tables=True), но запрос к devices падает.
        conn.execute("DROP TABLE devices")
        conn.commit()
    finally:
        conn.close()

    assert db.load_known_devices_from_db(str(db_file)) == {}


# ---------- migrate_known_devices_to_db ----------
def test_migrate_known_devices_to_db(tmp_path):
    db_file = tmp_path / "ncheck.db"
    known = {
        "10.0.0.1": {"macs": ["aa:bb:cc:dd:ee:01"], "hostname": "router",
                     "first_seen": "2025-01-01T00:00:00",
                     "last_seen": "2026-01-01T00:00:00"},
        "10.0.0.2": {"macs": [], "hostname": "pc"},
        "broken": "не словарь",
    }

    count = db.migrate_known_devices_to_db(known, str(db_file))

    # Не-словарь пропущен.
    assert count == 2

    conn = db.get_connection(str(db_file))
    try:
        devices = conn.execute(
            "SELECT current_ip, hostname, first_seen FROM devices ORDER BY id"
        ).fetchall()
        assets = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    finally:
        conn.close()

    assert [row["current_ip"] for row in devices] == ["10.0.0.1", "10.0.0.2"]
    assert devices[0]["first_seen"] == "2025-01-01T00:00:00"
    assert assets == 2

    # Повторный запуск: устройства обновляются, но не дублируются.
    count2 = db.migrate_known_devices_to_db(known, str(db_file))
    assert count2 == 2

    conn = db.get_connection(str(db_file))
    try:
        devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    finally:
        conn.close()
    assert devices == 2


# ---------- migrate_timestamps_to_utc ----------
def test_migrate_timestamps_missing_table_is_skipped(tmp_path):
    db_file = tmp_path / "ncheck.db"
    db.init_db(str(db_file))

    conn = db.get_connection(str(db_file))
    try:
        conn.execute("DROP TABLE assets")
        conn.commit()
    finally:
        conn.close()

    counts = db.migrate_timestamps_to_utc(str(db_file))

    # Старая/неполная БД: отсутствующая таблица пропускается без ошибки.
    assert counts["assets"] == 0
    assert counts["total"] == 0


def test_init_db_logs_data_migration_counts(tmp_path):
    db_file = tmp_path / "ncheck.db"
    _snapshot_file(tmp_path, "known_devices.json",
                   {"10.0.0.1": {"macs": ["aa"], "hostname": "r"}})
    _snapshot_file(tmp_path, "scan_history.json", [
        {"timestamp": "2026-01-01T00:00:00", "subnet": "10.0.0.0/24",
         "total_hosts": 254, "online_count": 1, "offline_count": 0,
         "conflict_count": 0, "duration_sec": None},
    ])

    applied = db.init_db(str(db_file))

    assert applied == list(range(1, db.SCHEMA_VERSION + 1))
    conn = db.get_connection(str(db_file))
    try:
        runs = conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
    finally:
        conn.close()
    assert runs == 1


# ---------- SUBNET_BUSY: уведомление о заполнении подсети ----------
def _busy_device(ip, mac):
    return {
        "ip": ip,
        "macs": [mac],
        "hostname": "host-" + ip.rsplit(".", 1)[-1],
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "open_ports": [],
        "banners": {},
        "snmp": {},
        "smb": None,
        "conflict": False,
        "online": True,
        "passive_only": False,
        "last_seen": "",
        "status": STATUS_OCCUPIED,
    }


def _busy_snapshot(ts, subnet, total_hosts, devices):
    return {
        "timestamp": ts,
        "subnet": subnet,
        "total_hosts": total_hosts,
        "online_count": len(devices),
        "offline_count": 0,
        "passive_count": 0,
        "devices": devices,
    }


def _patch_freeips_settings(monkeypatch, threshold):
    """settings.get: порог и пустой reserved; остальные ключи как есть."""
    real_get = db.settings.get

    def fake_get(dotted, default=None):
        if dotted == "free_ips.notify_threshold":
            return threshold
        if dotted == "free_ips.reserved":
            return []
        return real_get(dotted, default)

    monkeypatch.setattr(db.settings, "get", fake_get)


def _count_events(db_file, event_type):
    conn = db.get_connection(db_file)
    try:
        return conn.execute(
            "SELECT COUNT(*) AS n FROM events WHERE event_type = ?",
            (event_type,),
        ).fetchone()["n"]
    finally:
        conn.close()


def test_save_snapshot_records_subnet_busy_above_threshold(tmp_path, monkeypatch):
    db_file = str(tmp_path / "ncheck.db")
    db.init_db(db_file)
    _patch_freeips_settings(monkeypatch, 0.5)
    # 130 занятых из 254: занятость 51.2% > порога 50%.
    devices = [_busy_device(f"192.168.0.{i}", f"AA:BB:CC:01:{i:04d}")
               for i in range(1, 131)]
    db.save_snapshot_to_db(
        _busy_snapshot("2026-12-28T10:00:00+00:00", "192.168.0.0/24",
                       254, devices),
        db_path=db_file,
    )

    conn = db.get_connection(db_file)
    try:
        row = conn.execute(
            "SELECT ip, details FROM events WHERE event_type = 'SUBNET_BUSY'"
        ).fetchone()
        assert row is not None, "заполнение выше порога обязано породить событие"
        assert row["ip"] == "192.168.0.0/24"
        details = json.loads(row["details"])
        assert details["busy_pct"] == 51.2
        assert details["threshold_pct"] == 50.0
        assert details["free"] == 124
        assert details["total"] == 254
    finally:
        conn.close()


def test_save_snapshot_no_subnet_busy_below_threshold(tmp_path, monkeypatch):
    db_file = str(tmp_path / "ncheck.db")
    db.init_db(db_file)
    _patch_freeips_settings(monkeypatch, 0.85)
    devices = [_busy_device(f"192.168.0.{i}", f"AA:BB:CC:01:{i:04d}")
               for i in range(1, 11)]
    db.save_snapshot_to_db(
        _busy_snapshot("2026-12-28T10:00:00+00:00", "192.168.0.0/24",
                       254, devices),
        db_path=db_file,
    )
    assert _count_events(db_file, "SUBNET_BUSY") == 0


def test_save_snapshot_dedups_subnet_busy(tmp_path, monkeypatch):
    db_file = str(tmp_path / "ncheck.db")
    db.init_db(db_file)
    _patch_freeips_settings(monkeypatch, 0.5)
    devices = [_busy_device(f"192.168.0.{i}", f"AA:BB:CC:01:{i:04d}")
               for i in range(1, 131)]
    snapshot = _busy_snapshot("2026-12-28T10:00:00+00:00", "192.168.0.0/24",
                              254, devices)
    db.save_snapshot_to_db(snapshot, db_path=db_file)
    second = {**snapshot, "timestamp": "2026-12-28T11:00:00+00:00"}
    db.save_snapshot_to_db(second, db_path=db_file)
    # Повторное заполнение в окне дедупликации не плодит событий.
    assert _count_events(db_file, "SUBNET_BUSY") == 1


def test_save_snapshot_subnet_busy_disabled_by_zero_threshold(tmp_path, monkeypatch):
    db_file = str(tmp_path / "ncheck.db")
    db.init_db(db_file)
    _patch_freeips_settings(monkeypatch, 0)
    devices = [_busy_device(f"192.168.0.{i}", f"AA:BB:CC:01:{i:04d}")
               for i in range(1, 131)]
    db.save_snapshot_to_db(
        _busy_snapshot("2026-12-28T10:00:00+00:00", "192.168.0.0/24",
                       254, devices),
        db_path=db_file,
    )
    assert _count_events(db_file, "SUBNET_BUSY") == 0


def test_save_snapshot_subnet_busy_tolerates_unreportable_subnets(tmp_path, monkeypatch):
    db_file = str(tmp_path / "ncheck.db")
    db.init_db(db_file)
    _patch_freeips_settings(monkeypatch, 0.5)
    devices = [_busy_device("fe80::1", "AA:BB:CC:00:00:01")]
    for subnet in ("fe80::/64", "не-CIDR"):
        db.save_snapshot_to_db(
            _busy_snapshot("2026-12-28T10:00:00+00:00", subnet, 64, devices),
            db_path=db_file,
        )
    conn = db.get_connection(db_file)
    try:
        runs = conn.execute(
            "SELECT COUNT(*) AS n FROM scan_runs").fetchone()["n"]
        assert runs == 2, "проверка занятости не должна ронять сохранение"
    finally:
        conn.close()
    assert _count_events(db_file, "SUBNET_BUSY") == 0
