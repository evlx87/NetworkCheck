#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты аутентификации API, RBAC и аудита (этап 4.1, риск R26).

Фикстуры ``anon_client``/``viewer_client``/``api_client``/``open_client``
и ``api_keys`` определены в ``tests/conftest.py``.
"""

import pytest

from ncheck.server import auth, store


def _audit_rows(tmp_db_path):
    conn = store.get_server_connection(tmp_db_path)
    try:
        return [dict(row) for row in conn.execute(
            "SELECT * FROM audit_log ORDER BY id"
        ).fetchall()]
    finally:
        conn.close()


class TestAuthentication:
    """Базовая аутентификация: 401 без ключа, публичные пути."""

    def test_health_is_public(self, anon_client):
        response = anon_client.get("/api/health")
        assert response.status_code == 200
        assert response.get_json()["ok"] is True

    def test_dashboard_page_is_public(self, anon_client):
        # Оболочка дашборда публична: данные она берёт из защищённых /api/*.
        response = anon_client.get("/")
        assert response.status_code == 200
        assert "NetworkCheck" in response.get_data(as_text=True)

    @pytest.mark.parametrize("path", [
        "/api/overview",
        "/api/devices",
        "/api/agents",
        "/api/scans",
        "/api/events",
        "/api/export/devices",
        "/api/audit",
    ])
    def test_read_without_key_gives_401(self, anon_client, path):
        response = anon_client.get(path)
        assert response.status_code == 401, path
        body = response.get_json()
        assert body["ok"] is False
        assert "API-ключ" in body["error"]

    def test_unknown_key_gives_401_and_audited(self, anon_client, tmp_db_path):
        response = anon_client.get(
            "/api/devices", headers={"Authorization": "Bearer nk_nonsense"}
        )
        assert response.status_code == 401
        rows = _audit_rows(tmp_db_path)
        assert any(row["action"] == "auth_failed" for row in rows)

    def test_agent_endpoints_use_agent_tokens_not_rbac(
        self, anon_client, tmp_db_path
    ):
        # Контур агентов работает без RBAC-ключа: заявка создаётся анонимно,
        # одобрение — на сервере, отчёт — собственным токеном агента.
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "req-auth", hostname="test")
        finally:
            conn.close()
        response = anon_client.post(
            "/api/v1/agents/enroll",
            json={"request_id": "req-auth", "hostname": "test"},
        )
        assert response.status_code == 200
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.approve_enroll_request(conn, "req-auth")
            state = store.get_enroll_request(conn, "req-auth")
        finally:
            conn.close()
        # Отчёт агента — тоже собственный контур токенов.
        from ncheck.agent_schema import REPORT_SCHEMA_VERSION

        agent_token = state["agent_token"]
        report_response = anon_client.post(
            "/api/v1/agents/report",
            json={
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
            },
            headers={"Authorization": f"Bearer {agent_token}"},
        )
        assert report_response.status_code == 200


class TestRoles:
    """RBAC: роли ограничивают действия (viewer < operator < admin)."""

    def test_viewer_reads_devices(self, viewer_client):
        response = viewer_client.get("/api/devices")
        assert response.status_code == 200

    def test_viewer_cannot_export(self, viewer_client):
        response = viewer_client.get("/api/export/devices")
        assert response.status_code == 403
        assert "operator" in response.get_json()["error"]

    def test_viewer_cannot_read_audit(self, viewer_client):
        response = viewer_client.get("/api/audit")
        assert response.status_code == 403
        assert "admin" in response.get_json()["error"]

    def test_admin_reads_audit(self, api_client, tmp_db_path):
        response = api_client.get("/api/audit")
        assert response.status_code == 200
        body = response.get_json()
        assert {"items", "total", "limit", "offset"} <= set(body)
        # В журнале уже есть записи выпуска ключей фикстур.
        assert body["total"] >= 2

    def test_access_denied_is_audited(self, viewer_client, tmp_db_path):
        viewer_client.get("/api/audit")
        rows = _audit_rows(tmp_db_path)
        assert any(row["action"] == "access_denied" for row in rows)

    def test_role_hierarchy(self):
        assert auth.role_at_least("admin", "viewer")
        assert auth.role_at_least("operator", "operator")
        assert not auth.role_at_least("viewer", "operator")
        assert not auth.role_at_least("", "viewer")
        assert not auth.role_at_least("root", "admin")


class TestKeyLifecycle:
    """Выпуск, истечение, отзыв ключей."""

    def test_expired_key_rejected(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, expires_at = auth.create_api_key(
                conn, role="admin", ttl_days=1,
                now="2020-01-01T00:00:00+00:00",
            )
            assert expires_at is not None
            # внутри срока жизни ключ принимается
            assert auth.authenticate_api_key(
                conn, raw, now="2020-01-01T12:00:00+00:00"
            ) is not None
            # та же проверка «из будущего» — ключ истёк
            assert auth.authenticate_api_key(
                conn, raw, now="2026-01-01T00:00:00+00:00"
            ) is None
        finally:
            conn.close()

    def test_revoked_key_rejected(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = auth.create_api_key(conn, role="viewer")
            keys = auth.list_api_keys(conn)
            assert auth.revoke_api_key(conn, keys[0]["id"]) is True
            # повторный отзыв — False, аудит не дублируется
            assert auth.revoke_api_key(conn, keys[0]["id"]) is False
            assert auth.authenticate_api_key(conn, raw) is None
        finally:
            conn.close()

    def test_create_api_key_validates_role(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            with pytest.raises(auth.AuthError):
                auth.create_api_key(conn, role="superuser")
            with pytest.raises(auth.AuthError):
                auth.create_api_key(conn, role="viewer", ttl_days=0)
        finally:
            conn.close()

    def test_raw_key_not_stored(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            raw, _ = auth.create_api_key(conn, label="secret-label")
            dump = "\n".join(
                str(dict(row)) for row in conn.execute(
                    "SELECT * FROM api_keys"
                ).fetchall()
            )
            assert raw not in dump
        finally:
            conn.close()

    def test_audit_retention_prunes_old_records(self, tmp_db_path):
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            auth.record_audit(
                conn, actor="x", action="old", now="2020-01-01T00:00:00+00:00"
            )
            auth.record_audit(conn, actor="x", action="fresh")
            removed = auth.prune_audit(
                conn, retention_days=30, now="2026-01-01T00:00:00+00:00"
            )
            assert removed == 1
            items, total = auth.query_audit(conn)
            assert total == 1
            assert items[0]["action"] == "fresh"
            # retention <= 0 — очистка отключена
            assert auth.prune_audit(conn, retention_days=0) == 0
        finally:
            conn.close()


class TestOpenMode:
    """server.auth_required = false — прежняя открытая модель (доверенная сеть)."""

    def test_open_mode_allows_anonymous_reads(self, open_client):
        response = open_client.get("/api/devices")
        assert response.status_code == 200

    def test_open_mode_allows_export_without_key(self, open_client):
        assert open_client.get("/api/export/devices").status_code == 200

    def test_open_mode_audit_readable(self, open_client):
        assert open_client.get("/api/audit").status_code == 200


class TestExportAudit:
    """Успешный экспорт фиксируется в журнале аудита."""

    def test_successful_export_audited(self, api_client, tmp_db_path):
        response = api_client.get("/api/export/devices?format=json")
        assert response.status_code == 200
        rows = _audit_rows(tmp_db_path)
        actions = [row["action"] for row in rows]
        assert "export_devices" in actions
        exported = next(row for row in rows
                        if row["action"] == "export_devices")
        assert "format=json" in exported["details"]
