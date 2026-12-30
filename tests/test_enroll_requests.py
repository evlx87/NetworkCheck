#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты контура регистрации агентов: заявки и одобрение на сервере.

POST /api/v1/agents/enroll создаёт заявку; агент опрашивает
GET /api/v1/agents/enroll/<request_id>, пока администратор не одобрит
заявку (``ncheck-server agent approve``) — тогда ответ содержит постоянный
токен агента (выдаётся один раз). Эндпоинты принадлежат контуру агентов:
RBAC-ключи для них не нужны.
"""

import pytest

from ncheck.agent_schema import REPORT_SCHEMA_VERSION
from ncheck.server import store
from ncheck.server.app import create_app


FUTURE = "2026-06-01T00:00:00+00:00"
PAST = "2020-01-01T00:00:00+00:00"


@pytest.fixture
def app_no_limits(tmp_db_path):
    """Приложение без RBAC и лимитов частоты."""
    app = create_app(db_path=tmp_db_path, auth_required=False,
                     rate_limit_enabled=False)
    app.config.update(TESTING=True)
    return app


def _report_payload():
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00+00:00",
        "agent_version": "t",
        "inventory": {
            "hostname": "h",
            "macs": [],
            "primary_ip": "192.0.2.5",
            "cpu_logical_count": 4,
            "memory_total_bytes": 8 * 1024 ** 3,
            "uptime_seconds": 100,
        },
    }


class TestEnrollEndpoint:
    """POST /api/v1/agents/enroll — создание заявки."""

    def test_creates_pending_request(self, app_no_limits, tmp_db_path):
        response = app_no_limits.test_client().post(
            "/api/v1/agents/enroll",
            json={"request_id": "rid-post", "hostname": "pc-post",
                  "os_info": "Windows 11"},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "pending"
        assert data["request_id"] == "rid-post"
        assert data["hostname"] == "pc-post"
        assert data["expires_at"]
        conn = store.get_server_connection(tmp_db_path)
        try:
            row = conn.execute(
                "SELECT * FROM agent_enroll_requests WHERE request_id = ?",
                ("rid-post",),
            ).fetchone()
        finally:
            conn.close()
        assert row["remote_ip"]  # IP источника записан
        assert row["status"] == "pending"

    def test_repeat_post_after_approval_returns_state(
            self, app_no_limits, tmp_db_path):
        client = app_no_limits.test_client()
        client.post("/api/v1/agents/enroll",
                    json={"request_id": "rid-approved"})
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.approve_enroll_request(conn, "rid-approved")
        finally:
            conn.close()
        again = client.post("/api/v1/agents/enroll",
                            json={"request_id": "rid-approved"}).get_json()
        assert again["status"] == "approved"
        assert "agent_token" not in again

    def test_repeat_post_is_idempotent(self, app_no_limits):
        client = app_no_limits.test_client()
        first = client.post("/api/v1/agents/enroll",
                            json={"request_id": "rid-idem"}).get_json()
        second = client.post("/api/v1/agents/enroll",
                             json={"request_id": "rid-idem"}).get_json()
        assert first["created_at"] == second["created_at"]
        assert second["status"] == "pending"


class TestEnrollStatusEndpoint:
    """GET /api/v1/agents/enroll/<request_id> — опрос состояния."""

    def test_pending_then_approved_with_single_use_token(
            self, app_no_limits, tmp_db_path):
        client = app_no_limits.test_client()
        client.post("/api/v1/agents/enroll",
                    json={"request_id": "rid-flow", "hostname": "pc"})
        pending = client.get("/api/v1/agents/enroll/rid-flow").get_json()
        assert pending["status"] == "pending"
        assert "agent_token" not in pending

        conn = store.get_server_connection(tmp_db_path)
        try:
            store.approve_enroll_request(conn, "rid-flow", actor="admin")
        finally:
            conn.close()

        first = client.get("/api/v1/agents/enroll/rid-flow").get_json()
        assert first["status"] == "approved"
        assert first["agent_token"].startswith("agnt_")
        assert first["agent_id"].startswith("agt_")
        assert first["decided_by"] == "admin"
        # Токен выдаётся один раз.
        second = client.get("/api/v1/agents/enroll/rid-flow").get_json()
        assert second["status"] == "approved"
        assert "agent_token" not in second

    def test_unknown_request_returns_404(self, app_no_limits):
        response = app_no_limits.test_client().get(
            "/api/v1/agents/enroll/rid-nope")
        assert response.status_code == 404
        assert response.get_json()["ok"] is False

    def test_rejected_request_visible(self, app_no_limits, tmp_db_path):
        client = app_no_limits.test_client()
        client.post("/api/v1/agents/enroll", json={"request_id": "rid-rej"})
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.reject_enroll_request(conn, "rid-rej")
        finally:
            conn.close()
        state = client.get("/api/v1/agents/enroll/rid-rej").get_json()
        assert state["status"] == "rejected"

    def test_expired_request_computed(self, app_no_limits, tmp_db_path):
        client = app_no_limits.test_client()
        conn = store.get_server_connection(tmp_db_path)
        try:
            # Заявка «из прошлого» с коротким сроком действия.
            store.create_enroll_request(conn, "rid-exp", ttl_hours=1,
                                        now=PAST)
        finally:
            conn.close()
        state = client.get("/api/v1/agents/enroll/rid-exp").get_json()
        assert state["status"] == "expired"


class TestEnrollContourAuth:
    """Контур агентов не требует RBAC-ключей."""

    def test_anonymous_can_create_and_poll(self, tmp_db_path):
        app = create_app(db_path=tmp_db_path, auth_required=True,
                         rate_limit_enabled=False)
        app.config.update(TESTING=True)
        client = app.test_client()
        created = client.post("/api/v1/agents/enroll",
                              json={"request_id": "rid-anon",
                                    "hostname": "anon-pc"})
        assert created.status_code == 200
        status = client.get("/api/v1/agents/enroll/rid-anon")
        assert status.status_code == 200
        assert status.get_json()["status"] == "pending"


class TestApprovedAgentWorks:
    """Выданный при одобрении токен принимает отчёты."""

    def test_report_accepted_with_approved_token(
            self, app_no_limits, tmp_db_path):
        client = app_no_limits.test_client()
        client.post("/api/v1/agents/enroll",
                    json={"request_id": "rid-e2e", "hostname": "pc-e2e"})
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.approve_enroll_request(conn, "rid-e2e")
            token = store.get_enroll_request(
                conn, "rid-e2e")["agent_token"]
        finally:
            conn.close()
        response = client.post(
            "/api/v1/agents/report", json=_report_payload(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        assert response.get_json()["ok"] is True

    def test_report_without_token_is_401(self, app_no_limits):
        response = app_no_limits.test_client().post(
            "/api/v1/agents/report", json=_report_payload())
        assert response.status_code == 401
