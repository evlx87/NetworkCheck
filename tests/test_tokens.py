#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 4.2: жизненный цикл токенов агентов и rate limiting.

Приёмка: истёкший/отозванный токен отклоняется; клиент умеет пере-enroll
по инструкции; флуд получает 429 с Retry-After.
"""

import json

import pytest

from ncheck import settings
from ncheck.agent import client as agent_client
from ncheck.agent.client import (
    AgentClientError,
    AgentTokenRejected,
    enroll,
    run_agent,
    send_inventory_once,
)
from ncheck.agent_schema import REPORT_SCHEMA_VERSION
from ncheck.server import store
from ncheck.server.app import create_app
from ncheck.server.ratelimit import SlidingWindowLimiter


FUTURE = "2026-06-01T00:00:00+00:00"
PAST = "2020-01-01T00:00:00+00:00"


def report_payload(ip="192.0.2.5"):
    """Минимальный валидный отчёт агента для /api/v1/agents/report."""
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00+00:00",
        "agent_version": "t",
        "inventory": {
            "hostname": "h",
            "macs": [],
            "primary_ip": ip,
            "cpu_logical_count": 4,
            "memory_total_bytes": 8 * 1024 ** 3,
            "uptime_seconds": 100,
        },
    }


class _FakeResponse:
    """Подстановка HTTP-ответа requests для клиентских тестов."""

    def __init__(self, status, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


@pytest.fixture(autouse=True)
def _settings_reset():
    settings.reset_settings()
    yield
    settings.reset_settings()


class TestEnrollmentTokenLifecycle:
    """Токены регистрации: истечение, лимит использований, отзыв."""

    def test_expired_enrollment_token_rejected(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = store.create_enrollment_token(conn, ttl_minutes=5,
                                                   now=PAST)
            with pytest.raises(store.EnrollmentError):
                store.enroll_agent(conn, raw, now=FUTURE)
        finally:
            conn.close()

    def test_revoked_enrollment_token_rejected(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = store.create_enrollment_token(conn)
            tokens = store.list_enrollment_tokens(conn)
            assert tokens[0]["state"] == "active"
            assert store.revoke_enrollment_token(conn, tokens[0]["id"]) is True
            # повторный отзыв — False, аудит не дублируется
            assert store.revoke_enrollment_token(conn, tokens[0]["id"]) is False
            assert (store.list_enrollment_tokens(conn)[0]["state"]
                    == "revoked")
            with pytest.raises(store.EnrollmentError):
                store.enroll_agent(conn, raw)
        finally:
            conn.close()

    def test_max_uses_enforced(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = store.create_enrollment_token(conn, max_uses=1)
            store.enroll_agent(conn, raw, name="a1")
            with pytest.raises(store.EnrollmentError):
                store.enroll_agent(conn, raw, name="a2")
            tokens = store.list_enrollment_tokens(conn)
            assert tokens[0]["used_count"] == 1
            assert tokens[0]["max_uses"] == 1
        finally:
            conn.close()

    def test_list_shows_expired_state(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enrollment_token(conn, ttl_minutes=1, now=PAST)
            assert (store.list_enrollment_tokens(conn)[0]["state"]
                    == "expired")
        finally:
            conn.close()


class TestAgentTokenLifecycle:
    """Постоянные токены агентов: ротация, отзыв, срок жизни."""

    def _enroll(self, conn, **kwargs):
        raw, _ = store.create_enrollment_token(conn, max_uses=5)
        return store.enroll_agent(conn, raw, **kwargs)

    def test_rotate_invalidates_old_token(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            result = self._enroll(conn)
            old_token = result["agent_token"]
            assert store.authenticate_agent(conn, old_token) is not None
            new_token, rotated_at = store.rotate_agent_token(
                conn, result["agent_id"], now=FUTURE
            )
            # старый токен недействителен, новый — действует
            assert store.authenticate_agent(conn, old_token) is None
            row = store.authenticate_agent(conn, new_token)
            assert row is not None
            assert row["agent_id"] == result["agent_id"]
            assert store.agent_token_status(conn, old_token) == "unknown"
            assert store.agent_token_status(conn, new_token) == "ok"
            assert store.list_agents(conn)[0]["rotated_at"] == rotated_at
            actions = [r["action"] for r in conn.execute(
                "SELECT action FROM audit_log").fetchall()]
            assert "agent_token_rotated" in actions
        finally:
            conn.close()

    def test_revoke_agent_rejects_token(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            result = self._enroll(conn)
            assert store.revoke_agent(conn, result["agent_id"]) is True
            assert store.revoke_agent(conn, result["agent_id"]) is False
            assert (store.authenticate_agent(conn, result["agent_token"])
                    is None)
            assert (store.agent_token_status(conn, result["agent_token"])
                    == "revoked")
            assert store.list_agents(conn)[0]["status"] == "revoked"
        finally:
            conn.close()

    def test_token_ttl_expiry(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            result = self._enroll(conn, token_ttl_days=1, now=PAST)
            # внутри срока жизни токен принимается
            assert (store.authenticate_agent(
                conn, result["agent_token"],
                now="2020-01-01T12:00:00+00:00") is not None)
            # проверка «из будущего» — токен истёк
            assert (store.authenticate_agent(conn, result["agent_token"],
                                             now=FUTURE) is None)
            assert (store.agent_token_status(conn, result["agent_token"],
                                             now=FUTURE) == "expired")
        finally:
            conn.close()

    def test_revoked_agent_gets_reregister_hint(self, tmp_db_path):
        # API-уровень: 401 с инструкцией повторной регистрации.
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            result = self._enroll(conn)
            store.revoke_agent(conn, result["agent_id"])
        finally:
            conn.close()
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        client = app.test_client()
        response = client.post(
            "/api/v1/agents/report",
            json=report_payload(),
            headers={"Authorization": f"Bearer {result['agent_token']}"},
        )
        assert response.status_code == 401
        assert "повторная регистрация" in response.get_json()["error"]


class TestRateLimiter:
    """Скользящее окно: блокировка и освобождение."""

    def test_sliding_window_allows_then_blocks(self):
        limiter = SlidingWindowLimiter(2, 60)
        assert limiter.allow("ip", now=0)[0] is True
        assert limiter.allow("ip", now=10)[0] is True
        allowed, retry_after = limiter.allow("ip", now=20)
        assert allowed is False
        assert retry_after >= 1
        # после выпадения первой попытки из окна появляется место
        assert limiter.allow("ip", now=61)[0] is True

    def test_rejected_hits_do_not_extend_window(self):
        limiter = SlidingWindowLimiter(1, 60)
        assert limiter.allow("ip", now=0)[0] is True
        assert limiter.allow("ip", now=30)[0] is False
        # отказ на t=30 не зафиксирован: окно освободилось к t=61
        assert limiter.allow("ip", now=61)[0] is True


class TestApiRateLimiting:
    """429 на флуд API и регистрации; health не ограничивается."""

    def test_api_flood_gets_429_with_retry_after(self, tmp_db_path):
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=True,
                         api_rate_limit_per_minute=3)
        client = app.test_client()
        for _ in range(3):
            assert client.get("/api/overview").status_code == 200
        response = client.get("/api/overview")
        assert response.status_code == 429
        assert response.headers.get("Retry-After")
        assert response.get_json()["ok"] is False

    def test_health_is_not_limited(self, tmp_db_path):
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         api_rate_limit_per_minute=1,
                         enroll_attempts=1)
        client = app.test_client()
        for _ in range(5):
            assert client.get("/api/health").status_code == 200

    def test_enroll_flood_gets_429(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = store.create_enrollment_token(conn, max_uses=100)
        finally:
            conn.close()
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         api_rate_limit_per_minute=10000,
                         enroll_attempts=2, enroll_window_minutes=15)
        client = app.test_client()
        for name in ("a", "b"):
            response = client.post(
                "/api/v1/agents/enroll", json={"token": raw, "name": name}
            )
            assert response.status_code == 201
        third = client.post(
            "/api/v1/agents/enroll", json={"token": raw, "name": "c"}
        )
        assert third.status_code == 429
        assert third.headers.get("Retry-After")

    def test_enroll_success_is_audited(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = store.create_enrollment_token(conn)
        finally:
            conn.close()
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        response = app.test_client().post(
            "/api/v1/agents/enroll", json={"token": raw, "name": "host-a"}
        )
        assert response.status_code == 201
        conn = store.get_server_connection(tmp_db_path)
        try:
            actions = [r["action"] for r in conn.execute(
                "SELECT action FROM audit_log").fetchall()]
        finally:
            conn.close()
        assert "agent_enrolled" in actions

    def test_rate_limit_can_be_disabled(self, tmp_db_path):
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False,
                         api_rate_limit_per_minute=1)
        client = app.test_client()
        for _ in range(5):
            assert client.get("/api/overview").status_code == 200


class TestAgentClientReEnroll:
    """Клиент: 401 останавливает цикл с инструкцией, 429 понятен."""

    def test_report_401_raises_token_rejected(self):
        state = {"server_url": "http://x:1", "agent_id": "a",
                 "agent_token": "t"}

        def poster(url, **kwargs):
            return _FakeResponse(401, {"error": "Токен отозван"})

        with pytest.raises(AgentTokenRejected):
            send_inventory_once(state, report={}, post=poster)

    def test_run_agent_stops_with_hint(self, tmp_path, capsys):
        state_file = tmp_path / "agent.json"
        state_file.write_text(json.dumps({
            "server_url": "http://server.local:8080",
            "agent_id": "agt_test",
            "agent_token": "agnt_test",
        }), encoding="utf-8")

        def poster(url, **kwargs):
            return _FakeResponse(401, {"error": "revoked"})

        ok = run_agent(str(state_file), once=True, post=poster,
                       report_builder=lambda: {})
        assert ok is False
        err = capsys.readouterr().err
        assert "ncheck-agent enroll" in err
        assert "--force" in err

    def test_enroll_429_message(self, tmp_path, monkeypatch):
        def fake_post(*args, **kwargs):
            return _FakeResponse(429, {"error": "slow down"})

        monkeypatch.setattr(agent_client.requests, "post", fake_post)
        with pytest.raises(AgentClientError) as exc_info:
            enroll("http://server.local:8080", "enr_x",
                   str(tmp_path / "state.json"))
        assert "429" in str(exc_info.value)


class TestServerCliTokenAgent:
    """CLI: token create/list/revoke и agent list/rotate/revoke."""

    @pytest.fixture
    def cli_env(self, tmp_path, monkeypatch):
        cfg = tmp_path / "config.toml"
        cfg.write_text(
            '[storage]\ndatabase = '
            f'"{(tmp_path / "cli.db").as_posix()}"\n'
            '[server]\nauto_scan = false\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("NCHECK_CONFIG", str(cfg))
        settings.reset_settings()
        yield
        settings.reset_settings()

    def test_token_and_agent_commands(self, cli_env, capsys):
        from ncheck.server import cli as server_cli

        # token create
        assert server_cli.main(["token", "create", "--label", "lab"]) == 0
        assert "enr_" in capsys.readouterr().out
        # token list показывает состояние
        assert server_cli.main(["token", "list"]) == 0
        assert "active" in capsys.readouterr().out
        # отзыв и повторный отзыв
        assert server_cli.main(["token", "revoke", "1"]) == 0
        assert "отозван" in capsys.readouterr().out
        assert server_cli.main(["token", "revoke", "1"]) == 1

        # регистрация агента напрямую через store
        db_path = settings.get("storage.database")
        conn = store.get_server_connection(db_path)
        try:
            raw, _ = store.create_enrollment_token(conn, max_uses=1)
            result = store.enroll_agent(conn, raw, name="cli-host")
        finally:
            conn.close()

        # agent list
        assert server_cli.main(["agent", "list"]) == 0
        assert result["agent_id"] in capsys.readouterr().out
        # agent rotate: старый токен недействителен
        assert server_cli.main(
            ["agent", "rotate", result["agent_id"]]) == 0
        assert "agnt_" in capsys.readouterr().out
        conn = store.get_server_connection(db_path)
        try:
            assert (store.authenticate_agent(conn, result["agent_token"])
                    is None)
        finally:
            conn.close()
        # agent revoke и неизвестный агент
        assert server_cli.main(["agent", "revoke", result["agent_id"]]) == 0
        assert "отозван" in capsys.readouterr().out
        assert server_cli.main(["agent", "revoke", result["agent_id"]]) == 1
        assert server_cli.main(["agent", "rotate", "agt_missing"]) == 1
