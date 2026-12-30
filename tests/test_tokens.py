#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты этапа 4.2: жизненный цикл токенов агентов и rate limiting.

Приёмка: истёкший/отозванный токен отклоняется; клиент умеет пере-enroll
по инструкции; флуд получает 429 с Retry-After.
"""

import json
import uuid

import pytest

from ncheck import settings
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


class TestEnrollRequestLifecycle:
    """Заявки на регистрацию: идемпотентность, истечение, одобрение."""

    def test_invalid_arguments(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            with pytest.raises(store.EnrollmentError,
                               match="Некорректный идентификатор"):
                store.create_enroll_request(conn, "  ")
            with pytest.raises(ValueError, match="ttl_hours"):
                store.create_enroll_request(conn, "rid-ttl", ttl_hours=0)
        finally:
            conn.close()

    def test_idempotent_create_and_status(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            first = store.create_enroll_request(
                conn, "rid-1", hostname="pc-1", os_info="Windows 11",
                remote_ip="10.0.0.9")
            again = store.create_enroll_request(conn, "rid-1")
            assert again["status"] == "pending"
            assert again["created_at"] == first["created_at"]
            state = store.get_enroll_request(conn, "rid-1")
            assert state["status"] == "pending"
            assert state["hostname"] == "pc-1"
            assert state["agent_id"] is None
            assert store.get_enroll_request(conn, "нет-такой") is None
            assert store.get_enroll_request(conn, "") is None
        finally:
            conn.close()

    def test_expired_request_cannot_be_approved_or_reused(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-old", ttl_hours=5,
                                        now=PAST)
            state = store.get_enroll_request(conn, "rid-old", now=FUTURE)
            assert state["status"] == "expired"
            with pytest.raises(store.EnrollmentError, match="истекла"):
                store.approve_enroll_request(conn, "rid-old", now=FUTURE)
            # истёкшая заявка не попадает в список ожидающих
            assert store.list_enroll_requests(conn, now=FUTURE) == []
            # повторный create с тем же id: истёкшая запись удалена чисткой,
            # создаётся новая pending-заявка (агент генерирует новый UUID)
            fresh = store.create_enroll_request(conn, "rid-old", now=FUTURE)
            assert fresh["status"] == "pending"
        finally:
            conn.close()

    def test_expired_requests_are_purged_on_create(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-gone", ttl_hours=1,
                                        now=PAST)
            store.create_enroll_request(conn, "rid-new", now=FUTURE)
            left = conn.execute(
                "SELECT request_id FROM agent_enroll_requests"
            ).fetchall()
            assert [r["request_id"] for r in left] == ["rid-new"]
        finally:
            conn.close()

    def test_approve_issues_token_once_and_creates_agent(
            self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-a", hostname="pc-a",
                                        remote_ip="10.0.0.5")
            result = store.approve_enroll_request(
                conn, "rid-a", actor="tester")
            assert result["hostname"] == "pc-a"
            assert result["agent_id"].startswith("agt_")
            state = store.get_enroll_request(conn, "rid-a")
            assert state["status"] == "approved"
            assert state["agent_token"].startswith("agnt_")
            assert state["agent_id"] == result["agent_id"]
            assert state["decided_by"] == "tester"
            # повторный опрос — токен уже выдан
            assert "agent_token" not in store.get_enroll_request(
                conn, "rid-a")
            # повторное одобрение невозможно
            with pytest.raises(store.EnrollmentError,
                               match="не найдена, истекла или уже"):
                store.approve_enroll_request(conn, "rid-a")
            # агент аутентифицируется выданным токеном
            assert store.authenticate_agent(
                conn, state["agent_token"])["agent_id"] == result["agent_id"]
            actions = [r["action"] for r in conn.execute(
                "SELECT action FROM audit_log").fetchall()]
            assert "enroll_request_created" in actions
            assert "enroll_request_approved" in actions
        finally:
            conn.close()

    def test_approve_label_overrides_hostname_and_ttl_applies(
            self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-l", hostname="pc-l",
                                        now=PAST)
            store.approve_enroll_request(conn, "rid-l", label="имя-из-CLI",
                                         token_ttl_days=1, now=PAST)
            state = store.get_enroll_request(conn, "rid-l")
            token = state["agent_token"]
            row = store.authenticate_agent(conn, token,
                                           now="2020-01-01T12:00:00+00:00")
            assert row["hostname"] == "имя-из-CLI"
            # «из будущего» токен истёк
            assert store.authenticate_agent(conn, token, now=FUTURE) is None
            assert store.agent_token_status(conn, token, now=FUTURE) == \
                "expired"
        finally:
            conn.close()

    def test_approve_invalid_ids(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            with pytest.raises(store.EnrollmentError):
                store.approve_enroll_request(conn, "")
            with pytest.raises(store.EnrollmentError):
                store.approve_enroll_request(conn, "rid-missing")
        finally:
            conn.close()

    def test_reject_once_then_false_and_audited(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-r", hostname="pc-r")
            assert store.reject_enroll_request(conn, "rid-r",
                                               actor="tester") is True
            assert store.reject_enroll_request(conn, "rid-r") is False
            assert store.reject_enroll_request(conn, "") is False
            assert store.reject_enroll_request(conn, "rid-missing") is False
            state = store.get_enroll_request(conn, "rid-r")
            assert state["status"] == "rejected"
            assert state["decided_by"] == "tester"
            # повторная заявка с тем же id невозможна
            with pytest.raises(store.EnrollmentError, match="уже обработана"):
                store.create_enroll_request(conn, "rid-r")
            # одобряется тоже нельзя
            with pytest.raises(store.EnrollmentError):
                store.approve_enroll_request(conn, "rid-r")
            actions = [r["action"] for r in conn.execute(
                "SELECT action FROM audit_log").fetchall()]
            assert "enroll_request_rejected" in actions
        finally:
            conn.close()

    def test_list_only_fresh_pending(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-fresh", hostname="a")
            store.create_enroll_request(conn, "rid-stale", hostname="b",
                                        ttl_hours=1, now=PAST)
            items = store.list_enroll_requests(conn, now="2020-06-01"
                                               "T00:00:00+00:00")
            assert [item["request_id"] for item in items] == ["rid-fresh"]
            assert items[0]["hostname"] == "a"
        finally:
            conn.close()


class TestAgentTokenLifecycle:
    """Постоянные токены агентов: ротация, отзыв, срок жизни."""

    def _enroll(self, conn, **kwargs):
        request_id = "req-" + uuid.uuid4().hex[:12]
        store.create_enroll_request(conn, request_id, hostname="cli-host")
        result = store.approve_enroll_request(conn, request_id, **kwargs)
        state = store.get_enroll_request(conn, request_id)
        result["agent_token"] = state["agent_token"]
        return result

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
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         api_rate_limit_per_minute=10000,
                         enroll_attempts=2, enroll_window_minutes=15)
        client = app.test_client()
        for letter in ("a", "b"):
            response = client.post(
                "/api/v1/agents/enroll",
                json={"request_id": f"rid-{letter}", "hostname": letter},
            )
            assert response.status_code == 200
        third = client.post(
            "/api/v1/agents/enroll",
            json={"request_id": "rid-c", "hostname": "c"},
        )
        assert third.status_code == 429
        assert third.headers.get("Retry-After")

    def test_enroll_success_is_audited(self, tmp_db_path):
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        response = app.test_client().post(
            "/api/v1/agents/enroll",
            json={"request_id": "rid-audit", "hostname": "host-a"},
        )
        assert response.status_code == 200
        conn = store.get_server_connection(tmp_db_path)
        try:
            actions = [r["action"] for r in conn.execute(
                "SELECT action FROM audit_log").fetchall()]
        finally:
            conn.close()
        assert "enroll_request_created" in actions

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

    def test_enroll_429_message(self, tmp_path):
        def fake_post(*args, **kwargs):
            return _FakeResponse(429, {"error": "slow down"})

        with pytest.raises(AgentClientError) as exc_info:
            enroll("http://server.local:8080", str(tmp_path / "state.json"),
                   post=fake_post, sleep=lambda seconds: None)
        assert "429" in str(exc_info.value)


class TestServerCliAgent:
    """CLI: agent pending/approve/reject и list/rotate/revoke."""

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

    def test_token_command_removed(self, cli_env):
        from ncheck.server import cli as server_cli

        # группа token удалена вместе с токенами регистрации
        with pytest.raises(SystemExit) as excinfo:
            server_cli.main(["token", "create"])
        assert excinfo.value.code == 2

    def test_agent_requests_commands(self, cli_env, capsys):
        from ncheck.server import cli as server_cli

        db_path = settings.get("storage.database")
        # пустой список заявок
        assert server_cli.main(["agent", "pending"]) == 0
        assert "Заявок на регистрацию нет" in capsys.readouterr().out

        store.init_server_db(db_path)
        conn = store.get_server_connection(db_path)
        try:
            store.create_enroll_request(
                conn, "rid-1", hostname="pc-1", os_info="Windows 11",
                remote_ip="10.0.0.9")
            store.create_enroll_request(conn, "rid-2", hostname="pc-2")
        finally:
            conn.close()

        # pending показывает обе заявки с деталями
        assert server_cli.main(["agent", "pending"]) == 0
        out = capsys.readouterr().out
        assert "rid-1" in out and "pc-1" in out and "Windows 11" in out
        assert "rid-2" in out and "10.0.0.9" not in out.split("rid-2")[1]

        # одобрение первой заявки
        assert server_cli.main(["agent", "approve", "rid-1"]) == 0
        out = capsys.readouterr().out
        assert "Заявка одобрена" in out
        conn = store.get_server_connection(db_path)
        try:
            state = store.get_enroll_request(conn, "rid-1")
            agent_id = state["agent_id"]
            old_token = state["agent_token"]
        finally:
            conn.close()

        # неизвестная и уже обработанная заявка
        assert server_cli.main(["agent", "approve", "rid-missing"]) == 1
        assert server_cli.main(["agent", "approve", "rid-1"]) == 1

        # отклонение второй и повторное отклонение
        assert server_cli.main(["agent", "reject", "rid-2"]) == 0
        assert "отклонена" in capsys.readouterr().out
        assert server_cli.main(["agent", "reject", "rid-2"]) == 1

        # agent list содержит одобренного агента
        assert server_cli.main(["agent", "list"]) == 0
        assert agent_id in capsys.readouterr().out

        # ротация: старый токен недействителен
        assert server_cli.main(["agent", "rotate", agent_id]) == 0
        assert "agnt_" in capsys.readouterr().out
        conn = store.get_server_connection(db_path)
        try:
            assert store.authenticate_agent(conn, old_token) is None
        finally:
            conn.close()

        # отзыв агента и неизвестный агент
        assert server_cli.main(["agent", "revoke", agent_id]) == 0
        assert "отозван" in capsys.readouterr().out
        assert server_cli.main(["agent", "revoke", agent_id]) == 1
        assert server_cli.main(["agent", "rotate", "agt_missing"]) == 1
