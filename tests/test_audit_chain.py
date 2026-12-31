#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты хеш-цепочки журнала аудита (пункт плана развития 4.1).

Юнит-тесты: построение цепочки, genesis, детект подмены полей,
удаления записи (начало/середина), подмены prev_hash, перякоривание
после retention. Интеграция: записи через store/auth дают валидную
цепочку; миграция v8 → v9 сохраняет данные и заполняет хеши; сбой
миграции откатывается. CLI: ``ncheck-server audit verify-chain``
(exit codes).
"""

import sqlite3
from unittest import mock

import pytest

from ncheck import audit_chain, db
from ncheck.server import auth, cli, store


@pytest.fixture
def conn(tmp_db_path):
    """Открытое соединение с инициализированной временной БД."""
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


def _rows(conn):
    return [dict(row) for row in conn.execute(
        "SELECT * FROM audit_log ORDER BY id").fetchall()]


def _record(conn, count, prefix="act"):
    for i in range(count):
        auth.record_audit(
            conn,
            actor=f"actor-{i}",
            action=f"{prefix}-{i}",
            details=f"details-{i}",
            ip=f"10.0.0.{i + 1}",
        )


# ---------- юнит: построение цепочки и genesis ----------
def test_empty_journal_is_valid(conn):
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is True
    assert problems == []


def test_records_form_valid_chain_with_genesis(conn):
    _record(conn, 3)
    rows = _rows(conn)
    assert [row["action"] for row in rows] == ["act-0", "act-1", "act-2"]
    # Первая запись цепочки — от genesis-константы.
    assert rows[0]["prev_hash"] == audit_chain.GENESIS_HASH
    # Каждая следующая ссылается на хеш предыдущей.
    assert rows[1]["prev_hash"] == rows[0]["hash"]
    assert rows[2]["prev_hash"] == rows[1]["hash"]
    # Собственный хеш — SHA256 канонического представления записи.
    for row in rows:
        expected = audit_chain.compute_record_hash(
            row["prev_hash"], row["created_at"], row["actor"],
            row["action"], row["details"], row["ip"],
        )
        assert row["hash"] == expected
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is True
    assert problems == []


# ---------- юнит: детект нарушений ----------
def test_tampered_field_detected(conn):
    _record(conn, 2)
    conn.execute("UPDATE audit_log SET action = 'hacked' WHERE id = 1")
    conn.commit()
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is False
    assert any(p["id"] == 1 and "подмена" in p["reason"] for p in problems)


def test_deleted_middle_record_detected(conn):
    _record(conn, 3)
    conn.execute("DELETE FROM audit_log WHERE id = 2")
    conn.commit()
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is False
    # Запись 3 ссылается на хеш удалённой записи — разрыв цепочки.
    assert any(p["id"] == 3 and "разрыв" in p["reason"] for p in problems)


def test_deleted_head_record_detected(conn):
    _record(conn, 2)
    conn.execute("DELETE FROM audit_log WHERE id = 1")
    conn.commit()
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is False
    # Оставшаяся запись ссылается на genesis, которого в цепочке нет.
    assert any(p["id"] == 2 and "разрыв" in p["reason"] for p in problems)


def test_tampered_prev_hash_detected(conn):
    _record(conn, 2)
    conn.execute(
        "UPDATE audit_log SET prev_hash = ? WHERE id = 2",
        ("f" * 64,),
    )
    conn.commit()
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is False
    assert any(p["id"] == 2 for p in problems)


def test_record_without_hash_reported(conn):
    _record(conn, 1)
    conn.execute("UPDATE audit_log SET hash = NULL WHERE id = 1")
    conn.commit()
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is False
    assert any(p["id"] == 1 and "без хеша" in p["reason"]
               for p in problems)


def test_prune_reanchors_chain(conn):
    auth.record_audit(
        conn, actor="old", action="old_action", now="2020-01-01T00:00:00+00:00"
    )
    auth.record_audit(conn, actor="new", action="new_action")
    removed = auth.prune_audit(
        conn, retention_days=30, now="2026-01-01T00:00:00+00:00"
    )
    assert removed == 1
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is True, problems
    rows = _rows(conn)
    assert len(rows) == 1
    # После перякоривания первая запись снова идёт от genesis.
    assert rows[0]["prev_hash"] == audit_chain.GENESIS_HASH
    assert rows[0]["action"] == "new_action"


# ---------- интеграция: записи через store/auth ----------
def test_store_flows_produce_valid_chain(conn):
    raw_key, _ = auth.create_api_key(conn, role="admin", label="chain-test")
    keys = auth.list_api_keys(conn)
    assert auth.revoke_api_key(conn, keys[0]["id"]) is True
    store.create_enroll_request(
        conn, "rid-chain", hostname="host-chain",
        now="2026-12-20T09:00:00+00:00",
    )
    ok, problems = audit_chain.verify_chain(conn)
    assert ok is True, problems
    rows = _rows(conn)
    actions = [row["action"] for row in rows]
    assert actions == ["api_key_created", "api_key_revoked",
                       "enroll_request_created"]
    assert raw_key  # ключ выпущен; в журнале только хеши, не сырой ключ
    dump = "\n".join(str(dict(row)) for row in rows)
    assert raw_key not in dump


# ---------- миграция v8 → v9 ----------
def _legacy_v8_db(path):
    """База «до пункта 4.1»: клиентская схема + серверные v1–v2.

    В audit_log две записи без хешей; schema_meta знает версию 2.
    """
    db.init_db(path)
    conn = db.get_connection(path)
    try:
        conn.executescript(store.SERVER_MIGRATIONS[0][1])
        conn.executescript(store.SERVER_MIGRATIONS[1][1])
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_meta ("
            "key TEXT PRIMARY KEY, version INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO schema_meta (key, version) VALUES ('server', 2)"
        )
        conn.execute(
            "INSERT INTO audit_log (created_at, actor, action, details, ip)"
            " VALUES ('2026-12-01T00:00:00+00:00', 'legacy',"
            " 'legacy_action', '', '')"
        )
        conn.execute(
            "INSERT INTO audit_log (created_at, actor, action, details, ip)"
            " VALUES ('2026-12-02T00:00:00+00:00', 'legacy',"
            " 'legacy_action_2', 'детали', '127.0.0.1')"
        )
        conn.commit()
    finally:
        conn.close()


def test_migration_v9_preserves_data_and_backfills(tmp_path):
    path = str(tmp_path / "legacy-v8.db")
    _legacy_v8_db(path)

    conn = store.get_server_connection(path)
    try:
        applied = store.migrate_server_schema(conn, path)
    finally:
        conn.close()

    assert 9 in applied
    conn = store.get_server_connection(path)
    try:
        assert store.server_schema_version(conn) == (
            store.SERVER_SCHEMA_VERSION
        )
        columns = {row["name"] for row in conn.execute(
            "PRAGMA table_info(audit_log)")}
        assert {"prev_hash", "hash"} <= columns
        rows = _rows(conn)
        # Данные сохранены, хеши дозаполнены, цепочка валидна.
        assert [row["action"] for row in rows] == ["legacy_action",
                                                   "legacy_action_2"]
        assert rows[0]["prev_hash"] == audit_chain.GENESIS_HASH
        assert all(row["hash"] for row in rows)
        ok, problems = audit_chain.verify_chain(conn)
        assert ok is True, problems
    finally:
        conn.close()


def test_broken_v9_migration_rolls_back(tmp_path):
    path = str(tmp_path / "legacy-v8-broken.db")
    _legacy_v8_db(path)

    broken_v9 = (
        "ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;\n"
        "INSERT INTO missing_table (x) VALUES (1);"
    )
    conn = store.get_server_connection(path)
    try:
        with mock.patch.object(
            store, "SERVER_MIGRATIONS",
            store.SERVER_MIGRATIONS[:8] + ((9, broken_v9),),
        ):
            with pytest.raises(sqlite3.OperationalError):
                store.migrate_server_schema(conn, path)
        # Сбой откатился: версия 8, данные целы, колонок цепочки нет.
        assert store.server_schema_version(conn) == 8
        columns = {row["name"] for row in conn.execute(
            "PRAGMA table_info(audit_log)")}
        assert "prev_hash" not in columns
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM audit_log"
        ).fetchone()["n"] == 2
    finally:
        conn.close()


# ---------- CLI: ncheck-server audit verify-chain ----------
def _patch_settings(monkeypatch, tmp_path):
    """Подменяет settings.get: БД — во временный файл, остальное — дефолты."""
    db_path = str(tmp_path / "server.db")
    overrides = {
        "storage.database": db_path,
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
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)
    return db_path


def test_cli_verify_chain_ok_on_fresh_db(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    assert cli.main(["init-db"]) == 0
    # Пустой журнал — валидная цепочка.
    assert cli.main(["audit", "verify-chain"]) == 0
    assert "OK" in capsys.readouterr().out
    # Записи через реальные операции тоже дают валидную цепочку.
    assert cli.main(["key", "create", "--role", "admin",
                     "--label", "(chain)"]) == 0
    capsys.readouterr()
    assert cli.main(["audit", "verify-chain"]) == 0
    out = capsys.readouterr().out
    assert "OK" in out


def test_cli_verify_chain_detects_tampering(monkeypatch, tmp_path, capsys):
    db_path = _patch_settings(monkeypatch, tmp_path)
    assert cli.main(["init-db"]) == 0
    assert cli.main(["key", "create", "--role", "admin"]) == 0
    capsys.readouterr()

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("UPDATE audit_log SET actor = 'evil' WHERE id = 1")
        conn.commit()
    finally:
        conn.close()

    assert cli.main(["audit", "verify-chain"]) == 1
    out = capsys.readouterr().out
    assert "id=1" in out
    assert "подмена" in out
