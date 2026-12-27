#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты аренды планировщика — взаимного исключения процессов (R12).

Аренда — настоящая SQLite во ``tmp_path``; время передаётся явно через
параметр ``now``, поэтому тесты детерминированы и не зависят от sleep.
"""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from ncheck.server import lease, store
from ncheck.server.scheduler import NetworkScanScheduler


def _t(seconds=0):
    """Опорное время UTC: 2026-01-01T00:00:00Z плюс смещение."""
    return datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(
        seconds=seconds)


# ---------- миграция v4 ----------
def test_migration_v4_creates_lease_table(tmp_db_path):
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        version = conn.execute(
            "SELECT version FROM schema_meta WHERE key = 'server'"
        ).fetchone()["version"]
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")
        }
    finally:
        conn.close()
    assert version == store.SERVER_SCHEMA_VERSION
    assert version >= 4
    assert "scheduler_leases" in tables


# ---------- аренда: захват, продление, истечение, освобождение ----------
def test_acquire_mutual_exclusion_and_expiry(tmp_db_path):
    store.init_server_db(tmp_db_path)

    assert lease.acquire(tmp_db_path, "proc-a", ttl_seconds=300, now=_t())
    # Другой процесс: аренда держится и не истекла — отказ.
    assert not lease.acquire(tmp_db_path, "proc-b", ttl_seconds=300,
                             now=_t(60))
    # Владелец продлевает аренду.
    assert lease.acquire(tmp_db_path, "proc-a", ttl_seconds=300, now=_t(120))
    # После истечения (300 с от последнего продления) перехватывает другой.
    assert lease.acquire(tmp_db_path, "proc-b", ttl_seconds=300, now=_t(430))
    assert not lease.acquire(tmp_db_path, "proc-a", now=_t(440))


def test_release_allows_takeover(tmp_db_path):
    store.init_server_db(tmp_db_path)
    assert lease.acquire(tmp_db_path, "proc-a", ttl_seconds=3600)
    lease.release(tmp_db_path, "proc-a")
    assert lease.acquire(tmp_db_path, "proc-b", ttl_seconds=3600)
    # Освобождение чужой аренды — no-op.
    lease.release(tmp_db_path, "proc-a")
    assert lease.status(tmp_db_path)["owner"] == "proc-b"


def test_release_without_table_is_noop(tmp_path):
    # База без миграции v4: снятие аренды не должно падать.
    missing = str(tmp_path / "no-schema.db")
    lease.release(missing, "proc-a")
    assert lease.status(missing) is None


def test_acquire_rejects_non_positive_ttl(tmp_db_path):
    store.init_server_db(tmp_db_path)
    with pytest.raises(ValueError):
        lease.acquire(tmp_db_path, "proc-a", ttl_seconds=0)


def test_status_reports_holder(tmp_db_path):
    store.init_server_db(tmp_db_path)
    assert lease.status(tmp_db_path) is None
    lease.acquire(tmp_db_path, "proc-a", ttl_seconds=3600)
    state = lease.status(tmp_db_path)
    assert state["owner"] == "proc-a"
    assert state["held"] is True


def test_acquire_failure_rolls_back_and_reraises(tmp_db_path, monkeypatch):
    # Испорченный expires_at: parse_time падает — acquire откатывает
    # транзакцию и пробрасывает ошибку (ветка except/rollback).
    store.init_server_db(tmp_db_path)
    assert lease.acquire(tmp_db_path, "proc-a", ttl_seconds=300)
    conn = sqlite3.connect(tmp_db_path)
    try:
        conn.execute("UPDATE scheduler_leases SET expires_at = 'мусор'")
        conn.commit()
    finally:
        conn.close()

    def boom(_value):
        raise ValueError("испорченная метка времени")

    monkeypatch.setattr(lease, "parse_time", boom)
    with pytest.raises(ValueError):
        lease.acquire(tmp_db_path, "proc-b", ttl_seconds=300, now=_t())
    # Аренда осталась за исходным владельцем: откат сработал
    # (проверяем напрямую, не через status — метка в базе намеренно
    # испорчена и разбор даты упал бы).
    conn = sqlite3.connect(tmp_db_path)
    try:
        row = conn.execute(
            "SELECT owner FROM scheduler_leases").fetchone()
    finally:
        conn.close()
    assert row[0] == "proc-a"


# ---------- планировщик с арендой ----------
def test_scheduler_skips_when_lease_held_elsewhere(tmp_db_path):
    store.init_server_db(tmp_db_path)
    lease.acquire(tmp_db_path, "another-process", ttl_seconds=3600)
    calls = []
    sched = NetworkScanScheduler(
        60, lambda: calls.append(1), run_immediately=False,
        db_path=tmp_db_path, lease_owner="test-scheduler")
    assert sched.run_once() is False
    assert calls == []


def test_scheduler_writes_lease_and_stop_releases(tmp_db_path):
    store.init_server_db(tmp_db_path)
    calls = []
    sched = NetworkScanScheduler(
        60, lambda: calls.append(1), run_immediately=False,
        db_path=tmp_db_path, lease_owner="test-scheduler",
        lease_ttl_seconds=120)
    assert sched.run_once() is True
    assert calls == [1]
    state = lease.status(tmp_db_path)
    assert state["owner"] == "test-scheduler"

    sched.stop()
    # stop() снимает аренду: другой экземпляр может принять скан сразу.
    assert lease.status(tmp_db_path) is None


def test_scheduler_without_db_path_has_no_lease():
    # Обратная совместимость: планировщик без db_path работает как прежде.
    calls = []
    sched = NetworkScanScheduler(60, lambda: calls.append(1),
                                 run_immediately=False)
    assert sched.run_once() is True
    assert calls == [1]


def test_default_lease_ttl_scales_with_interval():
    # По умолчанию аренда переживает 3 интервала, но не меньше 60 с.
    assert NetworkScanScheduler(
        60, lambda: None, run_immediately=False).lease_ttl_seconds == 180.0
    assert NetworkScanScheduler(
        1, lambda: None, run_immediately=False).lease_ttl_seconds == 60.0
    assert NetworkScanScheduler(
        600, lambda: None, run_immediately=False,
        lease_ttl_seconds=42).lease_ttl_seconds == 42.0
