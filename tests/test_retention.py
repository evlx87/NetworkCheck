#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты ретенции и месячных агрегатов (направление 3, п. 3.4).

Ядро — ``ncheck/retention.py`` (роллап ``monthly_stats`` и сжатие
старых строк ``scan_devices``); планировщик — ``RetentionScheduler``
(``ncheck/server/scheduler.py``); CLI — ``ncheck db retention``
(``ncheck/admin_cli.py``); API — ``GET /api/monthly-stats``. БД —
настоящие SQLite во ``tmp_path``, время и конфигурация изолированы
(по образцу tests/test_backup.py и tests/test_metrics.py).
"""

import time
from datetime import datetime, timezone

import pytest

from ncheck import admin_cli, db, retention, settings
from ncheck.server import scheduler as scheduler_mod


def _wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


@pytest.fixture
def real_db(tmp_path, monkeypatch):
    """Настоящая БД со свежей схемой; storage.database — во tmp_path."""
    path = tmp_path / "ncheck.db"
    monkeypatch.setattr(db, "get_db_path", lambda arg=None: path)
    db.init_db(path)
    return path


def _add_device(conn, device_id, ip, status="occupied"):
    conn.execute(
        "INSERT INTO devices (id, uid, current_ip, status,"
        " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
        (device_id, f"uid-{device_id}", ip, status,
         "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
    )


def _add_scan(conn, started, devices):
    """Скан с наблюдаениями ``[(device_id, ip, status), …]``; id запуска."""
    conn.execute(
        "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
        " total_hosts, online_count, offline_count, conflict_count,"
        " duration_sec) VALUES (?, ?, '10.0.0.0/24', 'scan', ?, 0, 0, 0, 1.0)",
        (started, started, len(devices)),
    )
    run_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    for device_id, ip, status in devices:
        conn.execute(
            "INSERT INTO scan_devices (run_id, device_id, ip, status,"
            " raw_json) VALUES (?, ?, ?, ?, '{}')",
            (run_id, device_id, ip, status),
        )
    conn.commit()
    return run_id


def _add_event(conn, created_at, event_type="DEVICE_NEW", device_id=None):
    conn.execute(
        "INSERT INTO events (created_at, event_type, device_id, ip, details)"
        " VALUES (?, ?, ?, '10.0.0.5', '')",
        (created_at, event_type, device_id),
    )
    conn.commit()


def _stats_rows(conn):
    return {row["month"]: dict(row) for row in conn.execute(
        "SELECT * FROM monthly_stats")}


def _count(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


# ================= КОНФИГУРАЦИЯ =================
def test_retention_defaults_in_config():
    cfg = settings.DEFAULT_CONFIG["retention"]
    assert cfg["known_retention_days"] == 90
    # Консервативный дефолт: по расписанию ничего не выполняется,
    # ничего не удаляется.
    assert cfg["enabled"] is False
    assert cfg["rollup"] is True
    assert cfg["scan_devices_keep_months"] == 0
    assert cfg["interval_hours"] == 24


def test_config_values_invalid_conservative(monkeypatch):
    """Некорректные значения конфига — консервативный дефолт (не удалять)."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {
            "enabled": True,
            "rollup": True,
            "scan_devices_keep_months": "abc",
            "interval_hours": "x",
        },
    })
    cfg = retention.config_values()
    assert cfg["scan_devices_keep_months"] == 0
    assert cfg["interval_hours"] == 24.0

    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"scan_devices_keep_months": -3},
    })
    assert retention.config_values()["scan_devices_keep_months"] == 0


def test_cutoff_month_wraps_and_leap():
    # Обрезка дня до конца месяца и переход через год.
    base = datetime(2026, 12, 15, tzinfo=timezone.utc)
    assert retention._minus_months(base, 1).strftime("%Y-%m") == "2026-11"
    assert retention.cutoff_month(now="2026-12-15T00:00:00+00:00",
                                  keep_months=2) == "2026-10"
    # 31 марта минус 1 месяц — 29 февраля (високосный 2024).
    leap = datetime(2024, 3, 31, tzinfo=timezone.utc)
    assert retention._minus_months(leap, 1).day == 29


# ================= МИГРАЦИЯ =================
def test_migration_v8_creates_monthly_stats(tmp_path):
    path = str(tmp_path / "mig.db")
    applied = db.init_db(path)
    assert applied == list(range(1, db.SCHEMA_VERSION + 1))
    assert db.SCHEMA_VERSION == 10
    conn = db.get_connection(path)
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
            " AND name='monthly_stats'").fetchone()
        assert row is not None
    finally:
        conn.close()
    # Повторная инициализация идемпотентна.
    assert db.init_db(path) == []


def test_list_monthly_stats_missing_table_empty(tmp_path):
    """База без таблицы monthly_stats — пустой контракт, без падения."""
    conn = db.get_connection(str(tmp_path / "fresh.db"))
    try:
        assert retention.list_monthly_stats(conn) == ([], 0)
    finally:
        conn.close()


# ================= РОЛЛАП =================
def test_rollup_computes_months(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_device(conn, 2, "10.0.0.2")
        _add_device(conn, 3, "10.0.0.3")
        _add_device(conn, 4, "10.0.0.4")
        # Октябрь: два скана — 3 наблюдения (2 online) и 1 наблюдение
        # (1 online): online% = 75.0, устройств замечено 4.
        _add_scan(conn, "2026-10-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied"),
                   (2, "10.0.0.2", "offline"),
                   (3, "10.0.0.3", "conflict")])
        _add_scan(conn, "2026-10-20T10:00:00+00:00",
                  [(4, "10.0.0.4", "occupied")])
        # Ноябрь: один скан с одним online-устройством, два события.
        _add_scan(conn, "2026-11-01T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_event(conn, "2026-10-05T10:01:00+00:00")
        _add_event(conn, "2026-11-02T10:01:00+00:00", "IP_CONFLICT")
        _add_event(conn, "2026-11-03T10:01:00+00:00", "DEVICE_OFFLINE")

        result = retention.rollup_monthly(conn)
        assert result == {"months": 2, "from": "2026-10", "to": "2026-11"}

        stats = _stats_rows(conn)
        assert set(stats) == {"2026-10", "2026-11"}
        oct_row = stats["2026-10"]
        assert oct_row["scans_total"] == 2
        assert oct_row["observations_total"] == 4
        assert oct_row["observations_online"] == 3
        assert oct_row["online_pct"] == 75.0
        assert oct_row["devices_seen"] == 4  # устройства 1-4 всех сканов октября
        assert oct_row["events_total"] == 1
        nov_row = stats["2026-11"]
        assert nov_row["scans_total"] == 1
        assert nov_row["online_pct"] == 100.0
        assert nov_row["devices_seen"] == 1
        assert nov_row["events_total"] == 2
        assert oct_row["computed_at"]  # метка пересчёта заполнена
    finally:
        conn.close()


def test_rollup_idempotent(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-10-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        retention.rollup_monthly(conn)
        first = _stats_rows(conn)["2026-10"]
        retention.rollup_monthly(conn)
        second = _stats_rows(conn)["2026-10"]
        # Все значения (кроме computed_at) идентичны: пересчёт
        # идемпотентен, дублей строк нет.
        for key in ("scans_total", "observations_total",
                    "observations_online", "online_pct", "devices_seen",
                    "events_total"):
            assert first[key] == second[key]
        assert _count(conn, "monthly_stats") == 1
    finally:
        conn.close()


def test_rollup_month_range(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-10-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_scan(conn, "2026-11-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        retention.rollup_monthly(conn)
        result = retention.rollup_monthly(conn, from_month="2026-11")
        assert result == {"months": 1, "from": "2026-11", "to": "2026-11"}
        result = retention.rollup_monthly(conn, from_month="2026-11",
                                          to_month="2026-11")
        assert result["months"] == 1
        result = retention.rollup_monthly(conn, to_month="2026-10")
        assert result == {"months": 1, "from": "2026-10", "to": "2026-10"}
    finally:
        conn.close()


def test_rollup_invalid_month_raises(real_db):
    conn = db.get_connection(real_db)
    try:
        with pytest.raises(ValueError):
            retention.rollup_monthly(conn, from_month="2026-13")
        with pytest.raises(ValueError):
            retention.rollup_monthly(conn, to_month="abc")
    finally:
        conn.close()


def test_rollup_skips_unparseable_timestamps(real_db):
    """Сканы с неразобранной меткой не создают месяц и не ломают роллап."""
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-10-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        conn.execute(
            "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
            " total_hosts, online_count, offline_count, conflict_count,"
            " duration_sec) VALUES (NULL, NULL, '', 'scan', 0, 0, 0, 0, 1.0)")
        conn.execute(
            "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
            " total_hosts, online_count, offline_count, conflict_count,"
            " duration_sec) VALUES ('мусор', 'мусор', '', 'scan',"
            " 0, 0, 0, 0, 1.0)")
        conn.commit()
        result = retention.rollup_monthly(conn)
        assert result == {"months": 1, "from": "2026-10", "to": "2026-10"}
    finally:
        conn.close()


def test_rollup_events_only_month(real_db):
    """Месяц только с событиями (без сканов) — агрегат с нулями."""
    conn = db.get_connection(real_db)
    try:
        _add_event(conn, "2026-08-15T10:00:00+00:00")
        retention.rollup_monthly(conn)
        row = _stats_rows(conn)["2026-08"]
        assert row["scans_total"] == 0
        assert row["observations_total"] == 0
        assert row["online_pct"] is None
        assert row["events_total"] == 1
    finally:
        conn.close()


def test_list_monthly_stats_filters_and_order(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-09-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_scan(conn, "2026-11-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        retention.rollup_monthly(conn)

        items, total = retention.list_monthly_stats(conn)
        assert total == 2
        # Новые месяцы прежде.
        assert [item["month"] for item in items] == ["2026-11", "2026-09"]

        items, total = retention.list_monthly_stats(
            conn, from_month="2026-10")
        assert total == 1 and items[0]["month"] == "2026-11"

        items, total = retention.list_monthly_stats(
            conn, from_month="2026-01", to_month="2026-09")
        assert total == 1 and items[0]["month"] == "2026-09"

        items, total = retention.list_monthly_stats(conn, limit=1, offset=1)
        assert total == 2 and len(items) == 1
        assert items[0]["month"] == "2026-09"

        with pytest.raises(ValueError):
            retention.list_monthly_stats(conn, from_month="не месяц")
    finally:
        conn.close()


# ================= СЖАНИЕ scan_devices =================
def test_purge_zero_keep_does_nothing(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2020-01-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        summary = retention.purge_old_scan_devices(conn, 0)
        assert summary == {"deleted": 0, "runs": 0, "cutoff_month": None,
                           "dry_run": False}
        assert _count(conn, "scan_devices") == 1
    finally:
        conn.close()


def test_purge_deletes_old_keeps_recent(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-09-10T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_scan(conn, "2026-10-10T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_scan(conn, "2026-12-01T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        # now=2026-12-15, хранение 2 месяца → граница 2026-10:
        # сентябрь удаляется, октябрь и декабрь — остаются.
        summary = retention.purge_old_scan_devices(
            conn, 2, now="2026-12-15T00:00:00+00:00")
        assert summary["cutoff_month"] == "2026-10"
        assert summary["runs"] == 1
        assert summary["deleted"] == 1
        assert _count(conn, "scan_devices") == 2
        # Лента сканов (scan_runs) сохраняется — дёшева и нужна UI.
        assert _count(conn, "scan_runs") == 3
    finally:
        conn.close()


def test_purge_keeps_unparseable_timestamps(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2020-01-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        # Скан без читаемой метки — консервативно не удаляется.
        conn.execute(
            "INSERT INTO scan_runs (started_at, finished_at, subnet, mode,"
            " total_hosts, online_count, offline_count, conflict_count,"
            " duration_sec) VALUES (NULL, NULL, '', 'scan',"
            " 1, 1, 0, 0, 1.0)")
        run_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute(
            "INSERT INTO scan_devices (run_id, device_id, ip, status,"
            " raw_json) VALUES (?, 1, '10.0.0.1', 'occupied', '{}')",
            (run_id,))
        conn.commit()
        retention.purge_old_scan_devices(
            conn, 1, now="2026-12-15T00:00:00+00:00")
        assert _count(conn, "scan_devices") == 1  # только скан без метки
    finally:
        conn.close()


def test_purge_dry_run_counts_without_deleting(real_db):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2020-01-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        summary = retention.purge_old_scan_devices(
            conn, 1, now="2026-12-15T00:00:00+00:00", dry_run=True)
        assert summary["dry_run"] is True
        assert summary["deleted"] == 1
        assert summary["runs"] == 1
        assert _count(conn, "scan_devices") == 1  # ничего не удалено
    finally:
        conn.close()


def test_purge_batches_deletes(real_db, monkeypatch):
    """Пачки удалений (<_DELETE_BATCH) обрабатываются корректно."""
    monkeypatch.setattr(retention, "_DELETE_BATCH", 2)
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        for day in range(1, 6):
            _add_scan(conn, f"2020-01-{day:02d}T10:00:00+00:00",
                      [(1, "10.0.0.1", "occupied")])
        summary = retention.purge_old_scan_devices(
            conn, 1, now="2026-12-15T00:00:00+00:00")
        assert summary["runs"] == 5
        assert summary["deleted"] == 5
        assert _count(conn, "scan_devices") == 0
    finally:
        conn.close()


# ================= ПРИМЕНЕНИЕ ПОЛИТИКИ (apply_retention) =================
def test_apply_disabled_by_default(real_db, monkeypatch):
    """Консервативный дефолт: выключено — ничего не делается."""
    monkeypatch.setattr(settings, "_CONFIG", {})
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2020-01-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        summary = retention.apply_retention(
            conn=conn, now="2026-12-15T00:00:00+00:00")
        assert summary["skipped"] is not None
        assert _count(conn, "scan_devices") == 1
        assert _count(conn, "monthly_stats") == 0
    finally:
        conn.close()


def _seed_history_for_apply(conn):
    """История: старый сентябрьский скан и свежий декабрьский."""
    _add_device(conn, 1, "10.0.0.1")
    _add_scan(conn, "2026-09-10T10:00:00+00:00",
              [(1, "10.0.0.1", "occupied")])
    _add_event(conn, "2026-09-10T10:05:00+00:00")
    _add_scan(conn, "2026-12-01T10:00:00+00:00",
              [(1, "10.0.0.1", "occupied")])


def test_apply_rollup_then_purge_preserves_aggregates(real_db, monkeypatch):
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": True,
                      "scan_devices_keep_months": 2},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
        summary = retention.apply_retention(
            conn=conn, now="2026-12-15T00:00:00+00:00")
        assert summary["skipped"] is None
        # Старые строки сжаты, свежие — на месте.
        assert _count(conn, "scan_devices") == 1
        # Агрегаты за удаляемый период сохранены и корректны.
        stats = _stats_rows(conn)
        assert "2026-09" in stats and "2026-12" in stats
        assert stats["2026-09"]["scans_total"] == 1
        assert stats["2026-09"]["events_total"] == 1
        assert stats["2026-09"]["online_pct"] == 100.0
        # Лента сканов не пострадала.
        assert _count(conn, "scan_runs") == 2
    finally:
        conn.close()


def test_apply_purge_without_rollup_still_preserves_aggregates(
        real_db, monkeypatch):
    """rollup выключен, но перед сжатием агрегаты за удаляемые месяцы
    пересчитаны (иначе история потерялась бы)."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": False,
                      "scan_devices_keep_months": 2},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
        retention.apply_retention(conn=conn, now="2026-12-15T00:00:00+00:00")
        stats = _stats_rows(conn)
        assert "2026-09" in stats  # агрегат за удалённый период есть
        # December не пересчитывался (rollup выключен):
        assert "2026-12" not in stats
        assert _count(conn, "scan_devices") == 1
    finally:
        conn.close()


def test_apply_dry_run_makes_no_changes(real_db, monkeypatch):
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": True,
                      "scan_devices_keep_months": 2},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
        summary = retention.apply_retention(
            conn=conn, now="2026-12-15T00:00:00+00:00", dry_run=True)
        assert summary["dry_run"] is True
        assert summary["deleted"] == 1
        assert summary["runs"] == 1
        # Ни строк не удалено, ни агрегатов не записано.
        assert _count(conn, "scan_devices") == 2
        assert _count(conn, "monthly_stats") == 0
    finally:
        conn.close()


def test_apply_keep_months_override_when_disabled(real_db, monkeypatch):
    """Явный --keep-months из CLI переопределяет выключенный конфиг."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": False, "rollup": True,
                      "scan_devices_keep_months": 0},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
        summary = retention.apply_retention(
            conn=conn, now="2026-12-15T00:00:00+00:00", keep_months=2)
        assert summary["skipped"] is None
        assert summary["keep_months"] == 2
        assert _count(conn, "scan_devices") == 1
        assert "2026-09" in _stats_rows(conn)
    finally:
        conn.close()


def test_apply_open_connection_by_db_path(real_db, monkeypatch):
    """apply_retention без conn открывает соединение сам (путь БД)."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": True,
                      "scan_devices_keep_months": 2},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
    finally:
        conn.close()
    summary = retention.apply_retention(
        db_path=str(real_db), now="2026-12-15T00:00:00+00:00")
    assert summary["deleted"] == 1
    assert summary["rollup_months"] >= 2


# ================= ПЛАНИРОВЩИК: RetentionScheduler =================
def test_retention_scheduler_zero_interval_rejected():
    with pytest.raises(ValueError):
        scheduler_mod.RetentionScheduler(0, lambda: None)
    with pytest.raises(ValueError):
        scheduler_mod.RetentionScheduler(-5, lambda: None)


def test_retention_scheduler_run_once_success_and_failure():
    calls = []
    sched = scheduler_mod.RetentionScheduler(
        3600, lambda: calls.append(1), run_immediately=False)
    assert sched.run_once() is True
    assert len(calls) == 1

    def broken():
        raise RuntimeError("ретенция упала")

    bad = scheduler_mod.RetentionScheduler(3600, broken,
                                           run_immediately=False)
    # Ошибка глотается и логируется: поток не должен падать.
    assert bad.run_once() is False


def test_retention_scheduler_run_once_skipped_when_busy():
    sched = scheduler_mod.RetentionScheduler(
        3600, lambda: None, run_immediately=False)

    acquired = sched._retention_lock.acquire(blocking=False)
    try:
        assert acquired
        assert sched.run_once() is False
    finally:
        sched._retention_lock.release()


def test_retention_scheduler_lease_prevents_duplicates(real_db, tmp_path):
    # Аренда db-retention держится другим владельцем — тик пропускается.
    other = scheduler_mod.RetentionScheduler(
        3600, lambda: None, run_immediately=False,
        db_path=str(real_db), lease_owner="other-process")
    assert other._acquire_lease() is True

    calls = []
    sched = scheduler_mod.RetentionScheduler(
        3600, lambda: calls.append(1), run_immediately=False,
        db_path=str(real_db), lease_owner="this-process")
    assert sched.run_once() is False
    assert calls == []


def test_retention_scheduler_default_func_runs_policy(real_db, monkeypatch):
    """Функция по умолчанию — настоящая apply_retention над реальной БД."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": True,
                      "scan_devices_keep_months": 2},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
    finally:
        conn.close()

    sched = scheduler_mod.RetentionScheduler(
        3600, run_immediately=False, db_path=str(real_db))
    assert sched.run_once() is True

    conn = db.get_connection(real_db)
    try:
        assert _count(conn, "scan_devices") == 1
        assert "2026-09" in _stats_rows(conn)
    finally:
        conn.close()


def test_retention_scheduler_run_loop_ticks():
    calls = []
    sched = scheduler_mod.RetentionScheduler(
        0.01, lambda: calls.append(1), run_immediately=True,
        name="test-retention")
    sched.start()
    try:
        assert _wait_until(lambda: len(calls) >= 2)
    finally:
        sched.stop(timeout=2.0)

    sched.join(timeout=2.0)
    assert not sched.is_alive()


# ================= ИНТЕГРАЦИЯ С SERVE =================
class _FakeApp:
    def __init__(self):
        self.interrupt = True

    def run(self, **kwargs):
        raise KeyboardInterrupt()


class _FakeRetentionScheduler:
    instances = []

    def __init__(self, **kwargs):
        self.started = False
        self.stopped = False
        self.kwargs = kwargs
        _FakeRetentionScheduler.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True


def _patch_serve_settings(monkeypatch, tmp_path, **extra):
    from ncheck.server import cli as server_cli

    overrides = {
        "storage.database": str(tmp_path / "server.db"),
        "server.host": "127.0.0.1",
        "server.port": 8020,
        "server.agent_stale_after_seconds": 300,
        "server.auto_scan": False,
        "server.scan_interval_seconds": 3600,
        "server.report_history_limit": 50,
        "scan.enrich_mode": "fast",
        "scan.passive_timeout": 0,
        "scan.ports": "1-1024",
        "scan.nmap_args": "-T4",
    }
    overrides.update(extra)
    real_get = server_cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(server_cli.settings, "get", fake_get)
    return server_cli


def test_serve_starts_retention_scheduler_when_enabled(monkeypatch, tmp_path,
                                                        capsys):
    server_cli = _patch_serve_settings(
        monkeypatch, tmp_path,
        **{"retention.enabled": True, "retention.interval_hours": 12,
           "retention.rollup": True, "retention.scan_devices_keep_months": 3})
    _FakeRetentionScheduler.instances.clear()
    app = _FakeApp()
    monkeypatch.setattr(server_cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(server_cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("скан не нужен"))
    monkeypatch.setattr(server_cli, "BackupScheduler",
                        lambda **kwargs: pytest.fail("бэкап не нужен"))
    monkeypatch.setattr(server_cli, "RetentionScheduler",
                        _FakeRetentionScheduler)
    monkeypatch.setattr(server_cli, "_use_waitress", lambda: False)

    assert server_cli.main(["serve", "--host", "127.0.0.1",
                            "--port", "9021"]) == 0

    out = capsys.readouterr().out
    assert "Ретенция: месячные агрегаты вкл" in out
    assert "хранение scan_devices: 3 мес." in out
    sched = _FakeRetentionScheduler.instances[0]
    assert sched.started and sched.stopped
    assert sched.kwargs["interval_seconds"] == 12 * 3600.0


def test_serve_without_retention_when_disabled(monkeypatch, tmp_path,
                                               capsys):
    server_cli = _patch_serve_settings(monkeypatch, tmp_path)
    _FakeRetentionScheduler.instances.clear()
    app = _FakeApp()
    monkeypatch.setattr(server_cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(server_cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("скан не нужен"))
    monkeypatch.setattr(server_cli, "BackupScheduler",
                        lambda **kwargs: pytest.fail("бэкап не нужен"))
    monkeypatch.setattr(server_cli, "RetentionScheduler",
                        lambda **kwargs: pytest.fail(
                            "ретенция выключена — планировщик не создаётся"))
    monkeypatch.setattr(server_cli, "_use_waitress", lambda: False)

    assert server_cli.main(["serve", "--host", "127.0.0.1",
                            "--port", "9022"]) == 0

    out = capsys.readouterr().out
    assert "Ретенция" not in out


# ================= CLI: ncheck db retention =================
def test_cli_db_retention_list_empty(real_db, capsys):
    assert admin_cli.main(["db", "retention", "--list"]) == 0

    out = capsys.readouterr().out
    assert "агрегатов пока нет" in out


def test_cli_db_retention_list(real_db, capsys):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-10-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        retention.rollup_monthly(conn)
    finally:
        conn.close()

    assert admin_cli.main(["db", "retention", "--list"]) == 0

    out = capsys.readouterr().out
    assert "Месячные агрегаты (1)" in out
    assert "2026-10" in out
    assert "scans_total" in out


def test_cli_db_retention_rollup(real_db, capsys):
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-10-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
    finally:
        conn.close()

    assert admin_cli.main(["db", "retention", "--rollup"]) == 0

    out = capsys.readouterr().out
    assert "Агрегаты пересчитаны: месяцев 1" in out
    conn = db.get_connection(real_db)
    try:
        assert "2026-10" in _stats_rows(conn)
    finally:
        conn.close()


def test_cli_db_retention_rollup_bad_month(real_db, capsys):
    assert admin_cli.main(["db", "retention", "--rollup",
                           "--from-month", "2026-13"]) == 1

    out = capsys.readouterr().out
    assert "YYYY-MM" in out


def test_cli_db_retention_apply_disabled(real_db, monkeypatch, capsys):
    monkeypatch.setattr(settings, "_CONFIG", {})

    assert admin_cli.main(["db", "retention"]) == 0

    out = capsys.readouterr().out
    assert "retention.enabled = false" in out


def test_cli_db_retention_apply_keep_months(real_db, monkeypatch, capsys):
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": False, "rollup": True,
                      "scan_devices_keep_months": 0},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
    finally:
        conn.close()

    assert admin_cli.main(["db", "retention", "--keep-months", "2"]) == 0

    out = capsys.readouterr().out
    assert "удалено строк 1" in out
    conn = db.get_connection(real_db)
    try:
        assert _count(conn, "scan_devices") == 1
        assert "2026-09" in _stats_rows(conn)
    finally:
        conn.close()


def test_cli_db_retention_dry_run(real_db, monkeypatch, capsys):
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": True,
                      "scan_devices_keep_months": 2},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
    finally:
        conn.close()

    assert admin_cli.main(["db", "retention", "--dry-run"]) == 0

    out = capsys.readouterr().out
    assert "dry-run" in out.lower() or "Данные не изменялись" in out
    conn = db.get_connection(real_db)
    try:
        assert _count(conn, "scan_devices") == 2  # ничего не удалено
    finally:
        conn.close()


# ================= API: GET /api/monthly-stats =================
def test_api_monthly_stats_empty_contract(viewer_client):
    resp = viewer_client.get("/api/monthly-stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data == {"items": [], "total": 0, "limit": 100, "offset": 0}


def test_api_monthly_stats_items_and_order(viewer_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-09-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_scan(conn, "2026-11-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "offline")])
        retention.rollup_monthly(conn)
    finally:
        conn.close()

    resp = viewer_client.get("/api/monthly-stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total"] == 2
    assert [item["month"] for item in data["items"]] == [
        "2026-11", "2026-09"]
    first = data["items"][0]
    assert first["online_pct"] == 0.0
    assert first["observations_total"] == 1
    assert first["scans_total"] == 1
    assert first["computed_at"]


def test_api_monthly_stats_month_filters(viewer_client, tmp_db_path):
    conn = db.get_connection(tmp_db_path)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-09-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        _add_scan(conn, "2026-11-05T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        retention.rollup_monthly(conn)
    finally:
        conn.close()

    resp = viewer_client.get("/api/monthly-stats?from_month=2026-10")
    assert resp.status_code == 200
    assert resp.get_json()["total"] == 1

    resp = viewer_client.get(
        "/api/monthly-stats?from_month=2026-01&to_month=2026-09")
    assert resp.get_json()["total"] == 1

    # Неверные месяцы — 400.
    assert viewer_client.get(
        "/api/monthly-stats?from_month=2026-13").status_code == 400
    assert viewer_client.get(
        "/api/monthly-stats?to_month=abc").status_code == 400


def test_api_monthly_stats_requires_auth(anon_client):
    assert anon_client.get("/api/monthly-stats").status_code == 401


# ================= ДОПОЛНИТЕЛЬНЫЕ ВЕТКИ =================
def test_purge_nothing_to_delete(real_db):
    """Старых сканов нет — сжатие рапортует ноль и не трогает данные."""
    conn = db.get_connection(real_db)
    try:
        _add_device(conn, 1, "10.0.0.1")
        _add_scan(conn, "2026-12-01T10:00:00+00:00",
                  [(1, "10.0.0.1", "occupied")])
        summary = retention.purge_old_scan_devices(
            conn, 1, now="2026-12-15T00:00:00+00:00")
        assert summary == {"deleted": 0, "runs": 0,
                           "cutoff_month": "2026-11", "dry_run": False}
        assert _count(conn, "scan_devices") == 1
    finally:
        conn.close()


def test_list_monthly_stats_rejects_bad_to_month(real_db):
    conn = db.get_connection(real_db)
    try:
        with pytest.raises(ValueError):
            retention.list_monthly_stats(conn, to_month="13-2026")
    finally:
        conn.close()


def test_apply_negative_keep_months_clamped(real_db, monkeypatch):
    """Отрицательный keep_months трактуется как 0 (ничего не удалять)."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "retention": {"enabled": True, "rollup": True,
                      "scan_devices_keep_months": 0},
    })
    conn = db.get_connection(real_db)
    try:
        _seed_history_for_apply(conn)
        summary = retention.apply_retention(
            conn=conn, now="2026-12-15T00:00:00+00:00", keep_months=-5)
        assert summary["keep_months"] == 0
        assert _count(conn, "scan_devices") == 2  # ничего не удалено
    finally:
        conn.close()


def test_retention_scheduler_explicit_ttl_and_stop_releases_lease(
        real_db):
    """Явный TTL аренды и снятие аренды при stop() (db-retention)."""
    sched = scheduler_mod.RetentionScheduler(
        3600, lambda: None, run_immediately=False, db_path=str(real_db),
        lease_owner="ttl-process", lease_ttl_seconds=42.0)
    assert sched.lease_ttl_seconds == 42.0
    assert sched._acquire_lease() is True

    status = scheduler_mod.lease.status(
        str(real_db),
        name=scheduler_mod.RetentionScheduler.LEASE_NAME_RETENTION)
    assert status is not None and status["owner"] == "ttl-process"

    sched.stop()

    status = scheduler_mod.lease.status(
        str(real_db),
        name=scheduler_mod.RetentionScheduler.LEASE_NAME_RETENTION)
    assert status is None  # stop() снял аренду
