#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты server-driven конфигурации агентов (направление 6.2).

Контур: таблица agent_settings (store.set/unset/list/effective),
GET /api/v1/agents/config (app), CLI ``ncheck-server agent config`` и
применение интервала агентом (client.fetch_agent_config / run_agent).
Сеть изолирована инъекциями post/get; БД — временные файлы tmp_path.
"""

import pytest
import requests

from ncheck.agent import client
from ncheck.server import cli, store
from ncheck.server.app import create_app


PAST = "2020-01-01T00:00:00+00:00"
NOW_ISO = "2026-01-01T00:00:00+00:00"


# ---------- Фейковый HTTP-ответ ----------
class _Resp:
    def __init__(self, status=200, payload=None, bad_json=False):
        self.status_code = status
        self._payload = payload
        self.text = ""
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("ответ не JSON")
        return self._payload


def _state():
    return {
        "server_url": "https://srv.local",
        "agent_id": "AG-1",
        "agent_token": "TOKEN",
    }


@pytest.fixture
def conn(tmp_db_path):
    """Соединение с временной БД (серверная схема создана init)."""
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


def _approved_token(conn, request_id):
    """Заявка + одобрение; возвращает (agent_id, сырой токен)."""
    store.create_enroll_request(conn, request_id, hostname="pc-cfg",
                                os_info="Windows 11")
    result = store.approve_enroll_request(conn, request_id, actor="test")
    state = store.get_enroll_request(conn, request_id)
    assert state["status"] == "approved"
    return result["agent_id"], state["agent_token"]


# ---------- store: таблица agent_settings ----------
class TestAgentSettingsStore:
    def test_migration_v7_creates_table(self, conn):
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM sqlite_master"
            " WHERE type = 'table' AND name = 'agent_settings'"
        ).fetchone()
        assert row["n"] == 1
        # Актуальная версия схемы не ниже v7 (миграции добавляются
        # по порядку; конкретная версия меняется вместе со схемой).
        assert store.SERVER_SCHEMA_VERSION >= 8

    def test_global_setting_and_effective(self, conn):
        defaults = {"report_interval_seconds": 300}
        assert store.effective_agent_config(conn, "", defaults) == defaults
        store.set_agent_setting(conn, "", "report_interval_seconds", "120")
        assert store.effective_agent_config(
            conn, "", defaults) == {"report_interval_seconds": 120}

    def test_per_agent_overrides_global(self, conn):
        agent_id, _ = _approved_token(conn, "rid-over")
        defaults = {"report_interval_seconds": 300}
        store.set_agent_setting(conn, "", "report_interval_seconds", "120")
        store.set_agent_setting(
            conn, agent_id, "report_interval_seconds", "60")
        assert store.effective_agent_config(
            conn, agent_id, defaults) == {"report_interval_seconds": 60}
        assert store.effective_agent_config(
            conn, "agt_other", defaults) == {"report_interval_seconds": 120}

    def test_unset_falls_back_to_default(self, conn):
        defaults = {"report_interval_seconds": 300}
        store.set_agent_setting(conn, "", "report_interval_seconds", "120")
        assert store.unset_agent_setting(
            conn, "", "report_interval_seconds") is True
        assert store.effective_agent_config(
            conn, "", defaults) == defaults
        assert store.unset_agent_setting(
            conn, "", "report_interval_seconds") is False

    def test_list_settings(self, conn):
        agent_id, _ = _approved_token(conn, "rid-list")
        store.set_agent_setting(conn, "", "report_interval_seconds", "120")
        store.set_agent_setting(
            conn, agent_id, "report_interval_seconds", "60")
        assert len(store.list_agent_settings(conn)) == 2
        assert len(store.list_agent_settings(conn, "")) == 1
        assert len(store.list_agent_settings(conn, agent_id)) == 1

    @pytest.mark.parametrize("value", [
        "5", "0", "-1", "abc", "86401", "", "12.5",
    ])
    def test_set_rejects_bad_interval(self, conn, value):
        with pytest.raises(ValueError):
            store.set_agent_setting(
                conn, "", "report_interval_seconds", value)

    def test_set_rejects_unknown_key(self, conn):
        with pytest.raises(ValueError):
            store.set_agent_setting(conn, "", "unknown_key", "1")

    def test_set_requires_existing_agent(self, conn):
        with pytest.raises(ValueError):
            store.set_agent_setting(
                conn, "agt_missing", "report_interval_seconds", "60")

    def test_broken_row_ignored_in_effective(self, conn):
        defaults = {"report_interval_seconds": 300}
        conn.execute(
            "INSERT INTO agent_settings"
            " (agent_id, key, value, updated_at)"
            " VALUES ('', 'report_interval_seconds', 'не-число', ?)",
            (NOW_ISO,),
        )
        conn.commit()
        assert store.effective_agent_config(
            conn, "", defaults) == defaults

    def test_unknown_key_not_leaked(self, conn):
        defaults = {"report_interval_seconds": 300}
        conn.execute(
            "INSERT INTO agent_settings"
            " (agent_id, key, value, updated_at)"
            " VALUES ('', 'secret_key', 'x', ?)",
            (NOW_ISO,),
        )
        conn.commit()
        assert store.effective_agent_config(
            conn, "", defaults) == defaults

    def test_set_records_audit(self, conn):
        store.set_agent_setting(conn, "", "report_interval_seconds", "120")
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM audit_log"
            " WHERE action = 'agent_setting_set'"
        ).fetchone()
        assert row["n"] >= 1


# ---------- API: GET /api/v1/agents/config ----------
class TestAgentConfigEndpoint:
    @pytest.fixture
    def app(self, tmp_db_path):
        application = create_app(
            db_path=tmp_db_path, auth_required=False,
            rate_limit_enabled=False, agent_report_interval_seconds=456,
        )
        application.config.update(TESTING=True)
        return application

    @pytest.fixture
    def agent(self, app, tmp_db_path):
        # БД уже инициализирована create_app; токен выдаётся одобрением.
        connection = store.get_server_connection(tmp_db_path)
        try:
            return _approved_token(connection, "rid-api")
        finally:
            connection.close()

    def _get(self, app, token):
        headers = {}
        if token is not None:
            headers = {"Authorization": f"Bearer {token}"}
        return app.test_client().get("/api/v1/agents/config",
                                     headers=headers)

    def test_requires_token(self, app):
        assert self._get(app, None).status_code == 401

    def test_unknown_token(self, app):
        assert self._get(app, "agnt_unknown").status_code == 401

    def test_default_interval(self, app, agent):
        response = self._get(app, agent[1])
        assert response.status_code == 200
        data = response.get_json()
        assert data["ok"] is True
        assert data["config"]["report_interval_seconds"] == 456

    def test_global_override(self, app, tmp_db_path, agent):
        connection = store.get_server_connection(tmp_db_path)
        try:
            store.set_agent_setting(
                connection, "", "report_interval_seconds", "60")
        finally:
            connection.close()
        data = self._get(app, agent[1]).get_json()
        assert data["config"]["report_interval_seconds"] == 60

    def test_per_agent_override(self, app, tmp_db_path, agent):
        agent_id, token = agent
        connection = store.get_server_connection(tmp_db_path)
        try:
            store.set_agent_setting(
                connection, agent_id, "report_interval_seconds", "90")
        finally:
            connection.close()
        data = self._get(app, token).get_json()
        assert data["config"]["report_interval_seconds"] == 90

    def test_revoked_token_rejected(self, app, tmp_db_path, agent):
        agent_id, token = agent
        connection = store.get_server_connection(tmp_db_path)
        try:
            store.revoke_agent(connection, agent_id)
        finally:
            connection.close()
        assert self._get(app, token).status_code == 401

    def test_expired_token_rejected(self, app, tmp_db_path, agent):
        agent_id, token = agent
        connection = store.get_server_connection(tmp_db_path)
        try:
            connection.execute(
                "UPDATE agents SET token_expires_at = ? WHERE agent_id = ?",
                (PAST, agent_id),
            )
            connection.commit()
        finally:
            connection.close()
        assert self._get(app, token).status_code == 401


# ---------- Агент: fetch_agent_config / _config_interval ----------
class TestFetchAgentConfig:
    def test_success(self):
        response = _Resp(payload={
            "ok": True,
            "config": {"report_interval_seconds": 60},
        })
        config = client.fetch_agent_config(
            _state(), get=lambda *a, **k: response)
        assert config == {"report_interval_seconds": 60}

    def test_network_error_returns_none(self):
        def boom(*args, **kwargs):
            raise requests.RequestException("сеть недоступна")

        assert client.fetch_agent_config(_state(), get=boom) is None

    def test_401_raises_token_rejected(self):
        response = _Resp(status=401, payload={"error": "отозван"})
        with pytest.raises(client.AgentTokenRejected):
            client.fetch_agent_config(_state(), get=lambda *a, **k: response)

    def test_bad_status_returns_none(self):
        response = _Resp(status=500)
        assert client.fetch_agent_config(
            _state(), get=lambda *a, **k: response) is None

    def test_bad_json_returns_none(self):
        response = _Resp(bad_json=True)
        assert client.fetch_agent_config(
            _state(), get=lambda *a, **k: response) is None

    def test_missing_config_returns_none(self):
        response = _Resp(payload={"ok": True})
        assert client.fetch_agent_config(
            _state(), get=lambda *a, **k: response) is None


class TestConfigInterval:
    @pytest.mark.parametrize("config,expected", [
        ({"report_interval_seconds": 60}, 60),
        ({"report_interval_seconds": "60"}, 60),
        ({"report_interval_seconds": 5}, None),
        ({"report_interval_seconds": 86401}, None),
        ({"report_interval_seconds": "abc"}, None),
        ({"report_interval_seconds": None}, None),
        ({}, None),
        (None, None),
    ])
    def test_interval_validation(self, config, expected):
        assert client._config_interval(config) == expected


class TestRunAgentAppliesConfig:
    def _run(self, tmp_path, monkeypatch, get, interval=300,
             fetch_config=True):
        """Запуск цикла с остановкой на первом sleep; возвращает вызовы."""
        state_file = str(tmp_path / "agent.json")
        client.save_state(state_file, _state())
        calls = []

        class _Stop(Exception):
            pass

        def fake_sleep(seconds):
            calls.append(seconds)
            raise _Stop()

        monkeypatch.setattr(client.time, "sleep", fake_sleep)

        def fake_post(url, **kwargs):
            return _Resp(payload={"ok": True, "device_id": 1})

        with pytest.raises(_Stop):
            client.run_agent(
                state_file, interval=interval, post=fake_post, get=get,
                report_builder=lambda: {}, fetch_config=fetch_config,
            )
        return calls

    def test_server_interval_applied(self, tmp_path, monkeypatch):
        def fake_get(url, **kwargs):
            return _Resp(payload={
                "ok": True,
                "config": {"report_interval_seconds": 60},
            })

        assert self._run(tmp_path, monkeypatch, fake_get) == [60]

    def test_invalid_interval_keeps_current(self, tmp_path, monkeypatch):
        def fake_get(url, **kwargs):
            return _Resp(payload={
                "ok": True,
                "config": {"report_interval_seconds": 5},
            })

        assert self._run(tmp_path, monkeypatch, fake_get) == [300]

    def test_unreachable_server_keeps_current(self, tmp_path, monkeypatch):
        def boom(*args, **kwargs):
            raise requests.RequestException("сеть недоступна")

        assert self._run(tmp_path, monkeypatch, boom) == [300]

    def test_fetch_disabled_keeps_current(self, tmp_path, monkeypatch):
        def fake_get(url, **kwargs):
            raise AssertionError("get не должен вызываться")

        assert self._run(tmp_path, monkeypatch, fake_get,
                         fetch_config=False) == [300]

    def test_token_rejected_stops_loop(self, tmp_path):
        state_file = str(tmp_path / "agent.json")
        client.save_state(state_file, _state())

        def fake_get(url, **kwargs):
            return _Resp(status=401, payload={"error": "отозван"})

        ok = client.run_agent(
            state_file, interval=300,
            post=lambda *a, **k: _Resp(payload={}),
            get=fake_get, report_builder=lambda: {},
        )
        assert ok is False


# ---------- CLI: ncheck-server agent config ----------
def _patch_cli_settings(monkeypatch, tmp_path, **extra):
    """Подменяет settings.get: БД — во временный файл, остальное — дефолты."""
    db = str(tmp_path / "server.db")
    overrides = {
        "storage.database": db,
        "server.agent_report_interval_seconds": 300,
    }
    overrides.update(extra)
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)
    return db


class TestServerCliConfig:
    def test_lifecycle(self, monkeypatch, tmp_path, capsys):
        _patch_cli_settings(monkeypatch, tmp_path)
        assert cli.main(["init-db"]) == 0

        assert cli.main(["agent", "config", "set",
                         "report_interval_seconds", "120"]) == 0
        assert "report_interval_seconds=120" in capsys.readouterr().out

        assert cli.main(["agent", "config", "show"]) == 0
        assert "report_interval_seconds = 120" in capsys.readouterr().out

        assert cli.main(["agent", "config", "list"]) == 0
        assert "report_interval_seconds=120" in capsys.readouterr().out

        assert cli.main(["agent", "config", "reset",
                         "report_interval_seconds"]) == 0
        assert cli.main(["agent", "config", "show"]) == 0
        assert "report_interval_seconds = 300" in capsys.readouterr().out

    def test_invalid_key(self, monkeypatch, tmp_path, capsys):
        _patch_cli_settings(monkeypatch, tmp_path)
        assert cli.main(["init-db"]) == 0
        assert cli.main(["agent", "config", "set", "bad_key", "1"]) == 1
        assert "Неизвестный ключ" in capsys.readouterr().err

    def test_invalid_value(self, monkeypatch, tmp_path, capsys):
        _patch_cli_settings(monkeypatch, tmp_path)
        assert cli.main(["init-db"]) == 0
        assert cli.main(["agent", "config", "set",
                         "report_interval_seconds", "abc"]) == 1
        assert "целым числом" in capsys.readouterr().err

    def test_unknown_agent(self, monkeypatch, tmp_path, capsys):
        _patch_cli_settings(monkeypatch, tmp_path)
        assert cli.main(["init-db"]) == 0
        assert cli.main(["agent", "config", "set",
                         "report_interval_seconds", "60",
                         "--agent", "agt_missing"]) == 1
        assert "Агент не найден" in capsys.readouterr().err

    def test_reset_missing(self, monkeypatch, tmp_path, capsys):
        _patch_cli_settings(monkeypatch, tmp_path)
        assert cli.main(["init-db"]) == 0
        assert cli.main(["agent", "config", "reset",
                         "report_interval_seconds"]) == 1
        assert "не найдена" in capsys.readouterr().err

    def test_per_agent_show(self, monkeypatch, tmp_path, capsys):
        db = _patch_cli_settings(monkeypatch, tmp_path)
        assert cli.main(["init-db"]) == 0
        connection = store.get_server_connection(db)
        try:
            agent_id, _ = _approved_token(connection, "rid-cli")
            store.set_agent_setting(
                connection, agent_id, "report_interval_seconds", "60")
        finally:
            connection.close()

        assert cli.main(["agent", "config", "show",
                         "--agent", agent_id]) == 0
        assert "report_interval_seconds = 60" in capsys.readouterr().out

        assert cli.main(["agent", "config", "show"]) == 0
        assert "report_interval_seconds = 300" in capsys.readouterr().out
