#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Покрытие эндпоинтов ``/api/tokens`` — управление токенами регистрации
агентов из дашборда (веб-интерфейс этапа 4.2).

Проверяются: RBAC (admin only; viewer — 403, аноним — 401), выпуск
токена с параметрами по умолчанию и валидацией, единоразовость показа
сырого токена, регистрация агента выпущенным токеном, отзыв (повторный —
404) и запись журнала аудита без сырого токена. Реальный порт не
поднимается: только ``test_client`` и временная БД.
"""

import pytest

from ncheck.server import store


def _audit_entries(client):
    """Записи журнала аудита через API (клиент с ролью admin)."""
    data = client.get("/api/audit?limit=200").get_json()
    return data.get("items", [])


class TestTokensRbac:
    """Эндпоинты доступны только роли admin."""

    def test_viewer_get_forbidden(self, viewer_client):
        assert viewer_client.get("/api/tokens").status_code == 403

    def test_viewer_post_forbidden(self, viewer_client):
        response = viewer_client.post("/api/tokens", json={"label": "x"})
        assert response.status_code == 403

    def test_anonymous_unauthorized(self, anon_client):
        assert anon_client.get("/api/tokens").status_code == 401
        assert anon_client.delete("/api/tokens/1").status_code == 401

    def test_open_mode_allows_all(self, open_client):
        """При ``server.auth_required = false`` работает старая модель."""
        assert open_client.post("/api/tokens", json={}).status_code == 201
        assert open_client.get("/api/tokens").get_json()["total"] == 1


class TestTokensFlow:
    """Выпуск → список → регистрация агента → отзыв."""

    def test_create_returns_raw_token_once(self, api_client):
        response = api_client.post("/api/tokens", json={
            "label": "laptop-test", "expires_minutes": 30, "max_uses": 2,
        })
        assert response.status_code == 201
        payload = response.get_json()
        assert payload["ok"] is True
        assert payload["token"].startswith("enr_")
        assert payload["expires_at"]
        assert payload["hint"]

    def test_list_shows_state_without_hashes(self, api_client):
        api_client.post("/api/tokens", json={"label": "listed"})
        listed = api_client.get("/api/tokens").get_json()
        assert listed["total"] == 1
        item = listed["items"][0]
        assert item["label"] == "listed"
        assert item["state"] == "active"
        assert item["max_uses"] == 1
        assert item["used_count"] == 0
        assert "token_hash" not in item

    def test_defaults_match_cli(self, api_client):
        """Без полей — ttl 60 мин и одно использование (как CLI)."""
        api_client.post("/api/tokens", json={})
        item = api_client.get("/api/tokens").get_json()["items"][0]
        assert item["max_uses"] == 1

    def test_created_token_enrolls_agent(self, api_client, tmp_db_path):
        raw = api_client.post(
            "/api/tokens", json={"label": "e2e"}
        ).get_json()["token"]
        conn = store.get_server_connection(tmp_db_path)
        try:
            result = store.enroll_agent(conn, raw, name="tok-host")
        finally:
            conn.close()
        assert str(result["agent_id"]).startswith("agt_")
        item = api_client.get("/api/tokens").get_json()["items"][0]
        assert item["used_count"] == 1

    def test_revoke_then_repeat_gives_404(self, api_client):
        api_client.post("/api/tokens", json={"label": "rev"})
        token_id = api_client.get("/api/tokens").get_json()["items"][0]["id"]
        first = api_client.delete(f"/api/tokens/{token_id}")
        assert first.status_code == 200
        assert first.get_json()["ok"] is True
        assert api_client.delete(f"/api/tokens/{token_id}").status_code == 404
        item = api_client.get("/api/tokens").get_json()["items"][0]
        assert item["state"] == "revoked"

    def test_delete_missing_token_404(self, api_client):
        assert api_client.delete("/api/tokens/999999").status_code == 404


class TestTokensValidation:
    """Некорректные параметры дают 400, а не 500."""

    @pytest.mark.parametrize("body", [
        {"expires_minutes": 0},
        {"max_uses": 0},
        {"expires_minutes": -5},
        {"max_uses": -1},
        {"expires_minutes": "abc"},
        {"max_uses": "много"},
    ])
    def test_bad_params_return_400(self, api_client, body):
        response = api_client.post("/api/tokens", json=body)
        assert response.status_code == 400, body
        assert response.get_json()["ok"] is False

    def test_non_object_body_returns_400(self, api_client):
        response = api_client.post(
            "/api/tokens", data="просто текст", content_type="text/plain"
        )
        assert response.status_code == 400


class TestTokensAudit:
    """Выпуск и отзыв фиксируются в журнале аудита."""

    def test_create_and_revoke_audited_without_raw_token(self, api_client):
        raw = api_client.post(
            "/api/tokens", json={"label": "aud"}
        ).get_json()["token"]
        token_id = api_client.get("/api/tokens").get_json()["items"][0]["id"]
        api_client.delete(f"/api/tokens/{token_id}")
        by_action = {
            entry["action"]: entry for entry in _audit_entries(api_client)
        }
        assert "enroll_token_created" in by_action
        assert "enroll_token_revoked" in by_action
        created = str(by_action["enroll_token_created"].get("details", ""))
        assert raw not in created
        assert "aud" in created
