#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты хранилища сборок агентов (направление 6.3).

Контур: миграция серверной схемы v7→v8 (сохранение данных), функции
store для agent_builds и статусов обновлений, настройка auto_update и
CLI ``ncheck-server agent build`` (upload/list/promote/delete/current).
Сеть не используется; БД и файлы архивов — временные (tmp_path).
"""

import sqlite3
import zipfile

import pytest

from ncheck import db
from ncheck.server import cli as server_cli
from ncheck.server import store


def _make_zip(path, name="ncheck-agent.exe", payload=b"MZ-fake-exe"):
    """Минимальный валидный zip-архив сборки агента."""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(name, payload)
        zf.writestr("_internal/manifest.json", "{}")
    return str(path)


@pytest.fixture
def conn(tmp_db_path):
    """Соединение со свежей временной БД (схема v8)."""
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


@pytest.fixture
def archive(tmp_path):
    return _make_zip(tmp_path / "ncheck-agent-win64-2.2.2.zip")


@pytest.fixture
def audit_calls(monkeypatch):
    """Перехват записей журнала аудита (действия со сборками)."""
    captured = []
    monkeypatch.setattr(
        store.auth, "record_audit",
        lambda conn, actor, action, details="": captured.append(
            (actor, action, details)
        ),
    )
    return captured


# ---------- миграция v7 -> v8 ----------
class TestMigrationV8:
    def test_v7_to_v8_preserves_data(self, tmp_path):
        """Миграция v8 поверх базы v7 сохраняет данные и добавляет объекты."""
        db_file = str(tmp_path / "legacy-v7.db")
        conn = sqlite3.connect(db_file)
        conn.row_factory = sqlite3.Row
        try:
            # Клиентская схема (scan_runs и прочие) создаётся до серверных
            # миграций в любом реальном сценарии (store.init_server_db):
            # миграция v10 добавляет колонку в scan_runs.
            db.init_db(db_file)
            # Схема как на v7: миграции 1..7 по порядку + schema_meta v7.
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_meta ("
                " key TEXT PRIMARY KEY, version INTEGER NOT NULL)"
            )
            for _version, sql in store.SERVER_MIGRATIONS[:7]:
                conn.executescript(sql)
            conn.execute(
                "INSERT INTO schema_meta (key, version) VALUES ('server', 7)"
            )
            conn.execute(
                "INSERT INTO agents (agent_id, token_hash, created_at)"
                " VALUES ('AG-LEGACY', 'hash-legacy',"
                " '2026-01-01T00:00:00Z')"
            )
            conn.commit()
            assert store.server_schema_version(conn) == 7
        finally:
            conn.close()

        conn = sqlite3.connect(db_file)
        conn.row_factory = sqlite3.Row
        try:
            store.migrate_server_schema(conn, db_path=db_file)
            assert (
                store.server_schema_version(conn)
                == store.SERVER_SCHEMA_VERSION
            )
            assert store.pending_server_migrations(conn) == []
            # Данные агента сохранены.
            row = conn.execute(
                "SELECT * FROM agents WHERE agent_id = 'AG-LEGACY'"
            ).fetchone()
            assert row is not None
            assert row["token_hash"] == "hash-legacy"
            # Новые колонки статусов обновлений и таблица сборок на месте.
            columns = {
                info["name"]
                for info in conn.execute("PRAGMA table_info(agents)")
            }
            assert {"update_status", "update_detail",
                    "update_reported_at"} <= columns
            tables = {
                info["name"]
                for info in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            assert "agent_builds" in tables
            # Повторный прогон ничего не применяет (идемпотентность).
            store.migrate_server_schema(conn, db_path=db_file)
            assert (
                store.server_schema_version(conn)
                == store.SERVER_SCHEMA_VERSION
            )
        finally:
            conn.close()


# ---------- store: сборки агентов ----------
class TestAgentBuildsStore:
    def test_add_build_copies_file_and_computes_sha(self, conn, tmp_db_path,
                                                    archive, audit_calls):
        import hashlib

        build = store.add_agent_build(
            conn, tmp_db_path, archive, "2.2.2", notes="rc1"
        )
        assert build["version"] == "2.2.2"
        assert build["filename"].endswith(".zip")
        assert build["notes"] == "rc1"
        assert build["is_target"] == 0
        with open(archive, "rb") as fh:
            raw = fh.read()
        assert build["sha256"] == hashlib.sha256(raw).hexdigest()
        assert build["size_bytes"] == len(raw)
        stored = store._build_file_path(tmp_db_path, build["id"])
        with open(stored, "rb") as fh:
            assert fh.read() == raw
        assert any(action == "agent_build_upload"
                   for _actor, action, _d in audit_calls)

    def test_duplicate_version_rejected(self, conn, tmp_db_path, archive):
        store.add_agent_build(conn, tmp_db_path, archive, "2.2.2")
        with pytest.raises(ValueError, match="уже существует"):
            store.add_agent_build(conn, tmp_db_path, archive, "2.2.2")

    @pytest.mark.parametrize(
        "version",
        ["", "   ", "-2.2", "2.2-", "../etc", "a" * 65, "2.2 бета",
         "v1/2"],
    )
    def test_invalid_versions_rejected(self, conn, tmp_db_path, archive,
                                       version):
        with pytest.raises(ValueError):
            store.add_agent_build(conn, tmp_db_path, archive, version)

    def test_non_zip_and_missing_file(self, conn, tmp_db_path, tmp_path):
        bogus = tmp_path / "not-a-zip.bin"
        bogus.write_bytes(b"this is definitely not a zip archive")
        with pytest.raises(ValueError, match="ZIP"):
            store.add_agent_build(conn, tmp_db_path, str(bogus), "2.2.2")
        with pytest.raises(ValueError, match="не найден"):
            store.add_agent_build(
                conn, tmp_db_path, str(tmp_path / "absent.zip"), "2.2.2"
            )

    def test_list_promote_delete_cycle(self, conn, tmp_db_path, archive,
                                       tmp_path, audit_calls):
        first = store.add_agent_build(conn, tmp_db_path, archive, "2.2.2")
        second_archive = _make_zip(
            tmp_path / "ncheck-agent-win64-2.2.3.zip")
        second = store.add_agent_build(
            conn, tmp_db_path, second_archive, "2.2.3")
        listed = store.list_agent_builds(conn)
        assert [row["version"] for row in listed] == ["2.2.3", "2.2.2"]

        assert store.get_target_build(conn) is None
        store.set_target_build(conn, first["id"])
        assert store.get_target_build(conn)["id"] == first["id"]
        store.set_target_build(conn, second["id"])
        current = store.get_target_build(conn)
        assert current["id"] == second["id"]
        renewed = store.get_build_by_id(conn, first["id"])
        assert renewed["is_target"] == 0
        assert any(action == "agent_build_promote"
                   for _a, action, _d in audit_calls)

        with pytest.raises(ValueError, match="не найдена"):
            store.set_target_build(conn, 999)

        # Удаление записи без пути к БД файл оставляет.
        assert store.delete_agent_build(conn, first["id"]) is True
        assert store.get_build_by_id(conn, first["id"]) is None
        assert store.delete_agent_build(conn, first["id"]) is False
        # Удаление с путём убирает и файл.
        second_file = store._build_file_path(tmp_db_path, second["id"])
        assert store.delete_agent_build(
            conn, second["id"], db_path=tmp_db_path) is True
        import os
        assert not os.path.exists(second_file)
        assert any(action == "agent_build_delete"
                   for _a, action, _d in audit_calls)


class TestUpdateStatuses:
    def test_record_status_updates_agent_card(self, conn):
        cur = conn.execute(
            "INSERT INTO agents (agent_id, token_hash, created_at)"
            " VALUES ('AG-U', 'hash-u', '2026-01-01T00:00:00Z')"
        )
        pk = int(cur.lastrowid)
        conn.commit()
        result = store.record_agent_update_status(
            conn, pk, "APPLIED", detail="успешно"
        )
        assert result["status"] == "applied"
        row = conn.execute(
            "SELECT update_status, update_detail, update_reported_at"
            " FROM agents WHERE id = ?", (pk,)
        ).fetchone()
        assert row["update_status"] == "applied"
        assert row["update_detail"] == "успешно"
        assert row["update_reported_at"]

    def test_unknown_status_rejected(self, conn):
        cur = conn.execute(
            "INSERT INTO agents (agent_id, token_hash, created_at)"
            " VALUES ('AG-U2', 'hash-u2', '2026-01-01T00:00:00Z')"
        )
        conn.commit()
        with pytest.raises(ValueError, match="Неизвестный статус"):
            store.record_agent_update_status(conn, cur.lastrowid, "magic")


# ---------- настройка auto_update ----------
class TestAutoUpdateSetting:
    def test_normalization_and_effective(self, conn):
        store.set_agent_setting(conn, "", "auto_update", "FALSE")
        config = store.effective_agent_config(
            conn, "", defaults={"report_interval_seconds": 300,
                                "auto_update": True})
        assert config["auto_update"] is False
        store.set_agent_setting(conn, "", "auto_update", "1")
        config = store.effective_agent_config(
            conn, "", defaults={"auto_update": False})
        assert config["auto_update"] is True

    def test_per_agent_override(self, conn):
        conn.execute(
            "INSERT INTO agents (agent_id, token_hash, created_at)"
            " VALUES ('AG-AU', 'hash-au', '2026-01-01T00:00:00Z')"
        )
        conn.commit()
        agent_id = "AG-AU"
        store.set_agent_setting(conn, "", "auto_update", "true")
        store.set_agent_setting(conn, agent_id, "auto_update", "no")
        defaults = {"auto_update": True}
        assert store.effective_agent_config(
            conn, agent_id, defaults)["auto_update"] is False
        assert store.effective_agent_config(
            conn, "other", defaults)["auto_update"] is True

    def test_invalid_value_rejected(self, conn):
        with pytest.raises(ValueError, match="true или false"):
            store.set_agent_setting(conn, "", "auto_update", "может быть")


# ---------- CLI: ncheck-server agent build ----------
class _Args:
    """Простой namespace аргументов для _run_build_command."""

    def __init__(self, **fields):
        self.__dict__.update(fields)


class _ParserStub:
    def error(self, message):  # pragma: no cover — недостижим в тестах
        raise AssertionError(message)


@pytest.fixture
def cli_env(monkeypatch, tmp_db_path):
    monkeypatch.setattr(
        server_cli.settings, "get",
        lambda key, default=None: (
            tmp_db_path if key == "storage.database" else default
        ),
    )
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


class TestBuildCli:
    def test_upload_list_promote_current_delete(self, cli_env, tmp_db_path,
                                                archive, capsys):
        args = _Args(agent_build_command="upload", archive=archive,
                     version="2.2.2", notes="первая")
        assert server_cli._run_build_command(
            args, cli_env, _ParserStub()) == 0
        out = capsys.readouterr().out
        assert "Сборка загружена" in out
        assert "promote" in out
        build_id = store.list_agent_builds(cli_env)[0]["id"]

        assert server_cli._run_build_command(
            _Args(agent_build_command="list"), cli_env, _ParserStub()) == 0
        assert "2.2.2" in capsys.readouterr().out

        assert server_cli._run_build_command(
            _Args(agent_build_command="promote", build_id=build_id),
            cli_env, _ParserStub()) == 0
        assert "Целевая сборка" in capsys.readouterr().out

        assert server_cli._run_build_command(
            _Args(agent_build_command="current"), cli_env, _ParserStub()) == 0
        assert "2.2.2" in capsys.readouterr().out

        assert server_cli._run_build_command(
            _Args(agent_build_command="delete", build_id=build_id),
            cli_env, _ParserStub()) == 0
        assert "удалена" in capsys.readouterr().out
        assert store.list_agent_builds(cli_env) == []

    def test_upload_error_returns_one(self, cli_env, tmp_path, capsys):
        bad = tmp_path / "broken.zip"
        bad.write_bytes(b"nope")
        args = _Args(agent_build_command="upload", archive=str(bad),
                     version="2.2.2", notes="")
        assert server_cli._run_build_command(
            args, cli_env, _ParserStub()) == 1
        assert "ZIP" in capsys.readouterr().err

    def test_promote_missing_build(self, cli_env, capsys):
        assert server_cli._run_build_command(
            _Args(agent_build_command="promote", build_id=42),
            cli_env, _ParserStub()) == 1
        assert "не найдена" in capsys.readouterr().err

    def test_empty_list_hint(self, cli_env, capsys):
        assert server_cli._run_build_command(
            _Args(agent_build_command="list"), cli_env, _ParserStub()) == 0
        assert "Сборок нет" in capsys.readouterr().out

    def test_current_without_target(self, cli_env, capsys):
        assert server_cli._run_build_command(
            _Args(agent_build_command="current"), cli_env, _ParserStub()) == 0
        assert "не назначена" in capsys.readouterr().out
