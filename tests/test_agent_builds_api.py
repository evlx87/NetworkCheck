#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты API обновлений агентов (направление 6.3).

Контур: GET /api/v1/agents/config (блок build и auto_update),
GET /api/v1/agents/builds/download (Bearer-токен агента),
POST /api/v1/agents/update-status, GET /api/v1/agent-builds (чтение по
API-ключу). Сеть изолирована: сборка кладётся через store в temporary
каталог БД; агент регистрируется штатным потоком заявка→одобрение.
"""

import hashlib
import io
import json
import os
import zipfile

import pytest

from ncheck.server import auth, store
from ncheck.server.app import create_app


def _zip_bytes(payload=b"MZ-fake-exe"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ncheck-agent.exe", payload)
        zf.writestr("_internal/manifest.json", "{}")
    return buf.getvalue()


class _Bearer:
    """test_client с Authorization: Bearer для каждого запроса."""

    def __init__(self, flask_client, token):
        self._client = flask_client
        self._headers = {"Authorization": f"Bearer {token}"}

    def _merge(self, kwargs):
        headers = dict(self._headers)
        headers.update(kwargs.pop("headers", None) or {})
        kwargs["headers"] = headers
        return kwargs

    def get(self, url, **kwargs):
        return self._client.get(url, **self._merge(kwargs))

    def post(self, url, **kwargs):
        return self._client.post(url, **self._merge(kwargs))

    def __getattr__(self, name):
        return getattr(self._client, name)


@pytest.fixture
def env(tmp_db_path):
    """Приложение, ключи и одобренный агент с сырым токеном."""
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        admin_key, _ = auth.create_api_key(
            conn, role="admin", label="t-admin")
        viewer_key, _ = auth.create_api_key(
            conn, role="viewer", label="t-viewer")
        store.create_enroll_request(
            conn, "rid-api", hostname="pc-api", os_info="Windows 11")
        approved = store.approve_enroll_request(conn, "rid-api",
                                                actor="test")
        request_row = store.get_enroll_request(conn, "rid-api")
        assert request_row["status"] == "approved"
    finally:
        conn.close()
    app = create_app(
        db_path=tmp_db_path,
        stale_after_seconds=900,
        history_limit=100,
        auth_required=True,
    )
    app.config.update(TESTING=True)
    return {
        "app": app,
        "db_path": tmp_db_path,
        "admin": admin_key,
        "viewer": viewer_key,
        "agent_id": approved["agent_id"],
        "agent_token": request_row["agent_token"],
    }


def _upload_build(env, version):
    """Кладёт сборку через store (путь CLI) и возвращает запись."""
    raw = _zip_bytes()
    source = os.path.join(env["db_path"] + ".src", f"build-{version}.zip")
    os.makedirs(os.path.dirname(source), exist_ok=True)
    with open(source, "wb") as fh:
        fh.write(raw)
    conn = store.get_server_connection(env["db_path"])
    try:
        return store.add_agent_build(
            conn, env["db_path"], source, version, notes="тест")
    finally:
        conn.close()


@pytest.fixture
def target_build(env):
    build = _upload_build(env, "2.2.2")
    conn = store.get_server_connection(env["db_path"])
    try:
        store.set_target_build(conn, build["id"], actor="test")
    finally:
        conn.close()
    return build


# ---------- push-триггер обновления (направление 6.4, фаза 2) ----------

def _admin_headers(env):
    return {"Authorization": f"Bearer {env['admin']}"}


class TestForceUpdateTrigger:
    def _config(self, env):
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        return client.get("/api/v1/agents/config").get_json()["config"]

    def test_config_force_update_default_false(self, env):
        assert self._config(env)["force_update"] is False

    def test_trigger_sets_flag_visible_in_config(self, env, target_build):
        resp = env["app"].test_client().post(
            f"/api/admin/v1/agents/{env['agent_id']}/trigger-update",
            headers=_admin_headers(env),
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["ok"] is True
        assert body["setting"]["key"] == "force_update"
        assert self._config(env)["force_update"] is True

    def test_update_status_clears_flag(self, env, target_build):
        env["app"].test_client().post(
            f"/api/admin/v1/agents/{env['agent_id']}/trigger-update",
            headers=_admin_headers(env),
        )
        agent = _Bearer(env["app"].test_client(), env["agent_token"])
        resp = agent.post(
            "/api/v1/agents/update-status",
            data=json.dumps({"status": "applied", "detail": "тест"}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        assert self._config(env)["force_update"] is False

    def test_trigger_unknown_agent_is_404(self, env):
        resp = env["app"].test_client().post(
            "/api/admin/v1/agents/agt_nope/trigger-update",
            headers=_admin_headers(env),
        )
        assert resp.status_code == 404

    def test_trigger_forbids_viewer(self, env):
        resp = env["app"].test_client().post(
            f"/api/admin/v1/agents/{env['agent_id']}/trigger-update",
            headers={"Authorization": f"Bearer {env['viewer']}"},
        )
        assert resp.status_code == 403

    def test_trigger_requires_auth(self, env):
        resp = env["app"].test_client().post(
            f"/api/admin/v1/agents/{env['agent_id']}/trigger-update",
        )
        assert resp.status_code == 401


class TestBuildUploadHTTP:
    """Загрузка сборок по HTTP: POST /api/admin/v1/builds (6.4 фаза 2)."""

    def _post(self, env, *, version="3.3.3", raw=None,
              filename="build.zip", promote=None, notes=None,
              headers=None):
        data = {}
        if version is not None:
            data["version"] = version
        if promote is not None:
            data["promote"] = promote
        if notes is not None:
            data["notes"] = notes
        if raw is not None:
            data["file"] = (io.BytesIO(raw), filename)
        return env["app"].test_client().post(
            "/api/admin/v1/builds", data=data,
            content_type="multipart/form-data",
            headers=headers or _admin_headers(env),
        )

    def test_upload_happy_path(self, env):
        raw = _zip_bytes()
        resp = self._post(env, raw=raw, notes="из GUI")
        assert resp.status_code == 200
        build = resp.get_json()["build"]
        assert build["version"] == "3.3.3"
        assert build["filename"] == "build.zip"
        assert build["notes"] == "из GUI"
        assert build["sha256"] == hashlib.sha256(raw).hexdigest()
        path = os.path.join(
            store.builds_dir(env["db_path"]), f"build-{build['id']}.zip"
        )
        assert os.path.isfile(path)
        conn = store.get_server_connection(env["db_path"])
        try:
            items = store.list_agent_builds(conn)
        finally:
            conn.close()
        assert any(b["version"] == "3.3.3" for b in items)

    def test_upload_promote_sets_target(self, env):
        resp = self._post(env, raw=_zip_bytes(), version="4.4.4",
                          promote="true")
        assert resp.status_code == 200
        conn = store.get_server_connection(env["db_path"])
        try:
            target = store.get_target_build(conn)
        finally:
            conn.close()
        assert target["version"] == "4.4.4"

    def test_upload_missing_file_is_400(self, env):
        assert self._post(env, raw=None).status_code == 400

    def test_upload_missing_version_is_400(self, env):
        resp = self._post(env, raw=_zip_bytes(), version=None)
        assert resp.status_code == 400

    def test_upload_not_zip_is_400(self, env):
        resp = self._post(env, raw="обычные байты".encode("utf-8"))
        assert resp.status_code == 400

    def test_upload_duplicate_version_is_400(self, env, target_build):
        resp = self._post(env, raw=_zip_bytes(), version="2.2.2")
        assert resp.status_code == 400
        assert "уже существует" in resp.get_json()["error"]

    def test_upload_forbids_viewer(self, env):
        resp = self._post(
            env, raw=_zip_bytes(),
            headers={"Authorization": f"Bearer {env['viewer']}"},
        )
        assert resp.status_code == 403

    def test_upload_requires_auth(self, env):
        resp = env["app"].test_client().post(
            "/api/admin/v1/builds",
            data={"version": "1.0.0",
                  "file": (io.BytesIO(_zip_bytes()), "b.zip")},
            content_type="multipart/form-data",
        )
        assert resp.status_code == 401


# ---------- GET /api/v1/agents/config ----------
class TestConfigEndpoint:
    def test_build_null_and_auto_update_default(self, env):
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        response = client.get("/api/v1/agents/config")
        assert response.status_code == 200
        config = response.get_json()["config"]
        assert config["build"] is None
        assert config["auto_update"] is True
        assert isinstance(config["report_interval_seconds"], int)

    def test_build_present_after_promote(self, env, target_build):
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        config = client.get("/api/v1/agents/config").get_json()["config"]
        assert config["build"] == {
            "version": "2.2.2",
            "sha256": target_build["sha256"],
            "size_bytes": target_build["size_bytes"],
            "filename": target_build["filename"],
            "download": "/api/v1/agents/builds/download",
        }

    def test_auto_update_false_from_settings(self, env, target_build):
        conn = store.get_server_connection(env["db_path"])
        try:
            store.set_agent_setting(conn, "", "auto_update", "false",
                                    actor="test")
        finally:
            conn.close()
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        config = client.get("/api/v1/agents/config").get_json()["config"]
        assert config["auto_update"] is False
        assert config["build"] is not None

    def test_requires_agent_token(self, env):
        # Аноним и API-ключ — не токен агента: 401.
        anon = env["app"].test_client()
        assert anon.get("/api/v1/agents/config").status_code == 401
        key_client = _Bearer(env["app"].test_client(), env["admin"])
        assert key_client.get("/api/v1/agents/config").status_code == 401


# ---------- GET /api/v1/agents/builds/download ----------
class TestDownloadEndpoint:
    def test_download_returns_zip(self, env, target_build):
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        response = client.get("/api/v1/agents/builds/download")
        assert response.status_code == 200
        assert response.mimetype == "application/zip"
        body = response.get_data()
        stored = os.path.join(
            store.builds_dir(env["db_path"]),
            f"build-{target_build['id']}.zip",
        )
        with open(stored, "rb") as fh:
            assert body == fh.read()
        assert hashlib.sha256(body).hexdigest() == target_build["sha256"]

    def test_no_target_is_404(self, env):
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        assert client.get(
            "/api/v1/agents/builds/download").status_code == 404

    def test_missing_file_is_410(self, env, target_build):
        stored = os.path.join(
            store.builds_dir(env["db_path"]),
            f"build-{target_build['id']}.zip",
        )
        os.remove(stored)
        client = _Bearer(env["app"].test_client(), env["agent_token"])
        assert client.get(
            "/api/v1/agents/builds/download").status_code == 410

    def test_bad_tokens_are_401(self, env, target_build):
        assert env["app"].test_client().get(
            "/api/v1/agents/builds/download").status_code == 401
        wrong = _Bearer(env["app"].test_client(), "agnt_nope")
        assert wrong.get(
            "/api/v1/agents/builds/download").status_code == 401


# ---------- POST /api/v1/agents/update-status ----------
class TestUpdateStatusEndpoint:
    def _post(self, env, payload, token=None):
        client = _Bearer(
            env["app"].test_client(),
            token if token is not None else env["agent_token"],
        )
        return client.post(
            "/api/v1/agents/update-status",
            data=json.dumps(payload),
            content_type="application/json",
        )

    def test_status_stored_on_agent_card(self, env):
        response = self._post(
            env, {"status": "applied", "detail": "обновление OK"})
        assert response.status_code == 200
        data = response.get_json()
        assert data["ok"] is True
        assert data["update"]["status"] == "applied"
        conn = store.get_server_connection(env["db_path"])
        try:
            row = conn.execute(
                "SELECT update_status, update_detail FROM agents"
                " WHERE agent_id = ?", (env["agent_id"],)
            ).fetchone()
        finally:
            conn.close()
        assert row["update_status"] == "applied"
        assert row["update_detail"] == "обновление OK"

    def test_invalid_status_is_400(self, env):
        assert self._post(env, {"status": "волшебство"}).status_code == 400

    def test_non_object_body_is_400(self, env):
        response = self._post(env, ["not", "an", "object"])
        assert response.status_code == 400

    def test_anonymous_is_401(self, env):
        response = env["app"].test_client().post(
            "/api/v1/agents/update-status",
            data=json.dumps({"status": "applied"}),
            content_type="application/json",
        )
        assert response.status_code == 401


# ---------- GET /api/v1/agent-builds ----------
class TestBuildsListEndpoint:
    def test_admin_and_viewer_can_read(self, env, target_build):
        admin = _Bearer(env["app"].test_client(), env["admin"])
        response = admin.get("/api/v1/agent-builds")
        assert response.status_code == 200
        data = response.get_json()
        assert data["total"] == 1
        assert data["items"][0]["version"] == "2.2.2"
        viewer = _Bearer(env["app"].test_client(), env["viewer"])
        assert viewer.get("/api/v1/agent-builds").status_code == 200

    def test_anonymous_is_401(self, env):
        assert env["app"].test_client().get(
            "/api/v1/agent-builds").status_code == 401

    def test_empty_list(self, env):
        admin = _Bearer(env["app"].test_client(), env["admin"])
        data = admin.get("/api/v1/agent-builds").get_json()
        assert data == {"items": [], "total": 0}
