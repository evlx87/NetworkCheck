#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты управленческого API ``/api/admin/v1/*`` и клиента ``ncheck.apiclient``.

Направление 6.4 (PR-A): HTTP-зеркала операций CLI ``ncheck-server`` —
одобрение заявок на регистрацию, ротация/отзыв токенов агентов, настройки
(интервалы), выпуск/отзыв API-ключей, назначение/удаление сборок. Плюс
сквозная проверка reusable-клиента через адаптер поверх Flask
test_client (без реального сокета). Тесты изолированы временной БД
(``tmp_db_path`` / ``api_client`` из ``conftest.py``).
"""

import io
import secrets
import zipfile
from pathlib import Path
from urllib.parse import urlparse, urlencode

import pytest

from ncheck import apiclient
from ncheck.server import store


def _conn(tmp_db_path):
    return store.get_server_connection(tmp_db_path)


def _seed_agent(conn, *, hostname="host-x"):
    """Прямая вставка агента с неизвестным нам токеном."""
    conn.execute(
        """
        INSERT INTO agents (
            agent_id, token_hash, hostname, created_at
        ) VALUES (?, ?, ?, '2026-12-30T09:00:00+00:00')
        """,
        ("agt_" + secrets.token_hex(6), "th_" + secrets.token_hex(8),
         hostname),
    )
    conn.commit()


# --- матрица аутентификации -------------------------------------------------

def test_admin_api_requires_auth(anon_client):
    resp = anon_client.get("/api/admin/v1/enrollments")
    assert resp.status_code == 401


def test_admin_api_forbids_viewer(viewer_client):
    resp = viewer_client.get("/api/admin/v1/enrollments")
    assert resp.status_code == 403


def test_admin_api_open_mode(open_client):
    # При server.auth_required=false аутентификация отключена целиком.
    resp = open_client.get("/api/admin/v1/enrollments")
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True


# --- заявки на регистрацию ----------------------------------------------------

def test_enrollment_approve_flow(api_client, tmp_db_path):
    conn = _conn(tmp_db_path)
    try:
        store.create_enroll_request(conn, "req-1", hostname="host-a")
        conn.commit()
    finally:
        conn.close()

    listed = api_client.get("/api/admin/v1/enrollments").get_json()
    assert listed["ok"] is True
    assert [r["request_id"] for r in listed["enrollments"]] == ["req-1"]

    approved = api_client.post(
        "/api/admin/v1/enrollments/req-1/approve", json={"label": "Офис"}
    )
    assert approved.status_code == 200
    body = approved.get_json()
    assert body["ok"] is True
    # Метка одобрения становится именем агента (семантика store.approve);
    # без метки осталось бы host-a из заявки.
    assert body["hostname"] == "Офис"
    assert body["agent_id"].startswith("agt_")

    conn = _conn(tmp_db_path)
    try:
        agents = store.list_agents(conn)
    finally:
        conn.close()
    assert any(a["agent_id"] == body["agent_id"] for a in agents)

    # Повторное одобрение той же заявки — 404 (уже обработана).
    again = api_client.post("/api/admin/v1/enrollments/req-1/approve")
    assert again.status_code == 404


def test_enrollment_reject_flow(api_client, tmp_db_path):
    conn = _conn(tmp_db_path)
    try:
        store.create_enroll_request(conn, "req-2", hostname="host-b")
        conn.commit()
    finally:
        conn.close()

    rejected = api_client.post("/api/admin/v1/enrollments/req-2/reject")
    assert rejected.status_code == 200
    assert rejected.get_json()["ok"] is True

    # Повторное отклонение — 404.
    again = api_client.post("/api/admin/v1/enrollments/req-2/reject")
    assert again.status_code == 404


def test_enrollment_unknown_is_404(api_client):
    resp = api_client.post("/api/admin/v1/enrollments/nope/approve")
    assert resp.status_code == 404


# --- токены агентов ------------------------------------------------------------

def test_rotate_agent_token(api_client, tmp_db_path):
    conn = _conn(tmp_db_path)
    try:
        _seed_agent(conn)
        row = conn.execute(
            "SELECT agent_id FROM agents LIMIT 1"
        ).fetchone()
        agent_id = row["agent_id"]
    finally:
        conn.close()

    resp = api_client.post(f"/api/admin/v1/agents/{agent_id}/rotate-token")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["token"].startswith("agnt_")
    assert body["rotated_at"]

    conn = _conn(tmp_db_path)
    try:
        stored = conn.execute(
            "SELECT token_hash FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
    finally:
        conn.close()
    assert stored["token_hash"] == store._token_hash(body["token"])


def test_rotate_unknown_agent_is_404(api_client):
    resp = api_client.post(
        "/api/admin/v1/agents/agt_deadbeef/rotate-token"
    )
    assert resp.status_code == 404


def test_revoke_unknown_agent_is_404(api_client):
    resp = api_client.post("/api/admin/v1/agents/agt_deadbeef/revoke")
    assert resp.status_code == 404


def test_revoke_agent(api_client, tmp_db_path):
    conn = _conn(tmp_db_path)
    try:
        _seed_agent(conn)
        row = conn.execute(
            "SELECT agent_id FROM agents LIMIT 1"
        ).fetchone()
        agent_id = row["agent_id"]
    finally:
        conn.close()

    first = api_client.post(f"/api/admin/v1/agents/{agent_id}/revoke")
    assert first.status_code == 200
    second = api_client.post(f"/api/admin/v1/agents/{agent_id}/revoke")
    assert second.status_code == 404


# --- настройки (интервалы и автообновление) --------------------------------------

def test_settings_roundtrip(api_client):
    set_resp = api_client.put(
        "/api/admin/v1/settings",
        json={"key": "report_interval_seconds", "value": "120"},
    )
    assert set_resp.status_code == 200
    record = set_resp.get_json()["setting"]
    assert record["key"] == "report_interval_seconds"
    assert record["value"] == "120"

    listed = api_client.get("/api/admin/v1/settings").get_json()
    assert listed["scope"] == "(глобально)"
    assert listed["effective"]["report_interval_seconds"] == 120

    unset = api_client.delete(
        "/api/admin/v1/settings?key=report_interval_seconds"
    )
    assert unset.status_code == 200
    after = api_client.get("/api/admin/v1/settings").get_json()
    assert not after["settings"]


def test_settings_validation_errors(api_client):
    bad_key = api_client.put(
        "/api/admin/v1/settings", json={"key": "nope", "value": "1"}
    )
    assert bad_key.status_code == 400

    no_key = api_client.put("/api/admin/v1/settings", json={"value": "1"})
    assert no_key.status_code == 400

    bad_value = api_client.put(
        "/api/admin/v1/settings",
        json={"key": "report_interval_seconds", "value": "abc"},
    )
    assert bad_value.status_code == 400

    missing_unset = api_client.delete("/api/admin/v1/settings?key=nope")
    assert missing_unset.status_code == 404


def test_settings_per_agent_scope(api_client, tmp_db_path):
    conn = _conn(tmp_db_path)
    try:
        _seed_agent(conn, hostname="scoped")
        row = conn.execute(
            "SELECT agent_id FROM agents LIMIT 1"
        ).fetchone()
        agent_id = row["agent_id"]
    finally:
        conn.close()

    resp = api_client.put(
        "/api/admin/v1/settings",
        json={
            "key": "report_interval_seconds",
            "value": "300",
            "agent": agent_id,
        },
    )
    assert resp.status_code == 200
    assert resp.get_json()["setting"]["agent_id"] == agent_id

    listed = api_client.get(
        f"/api/admin/v1/settings?agent={agent_id}"
    ).get_json()
    assert listed["effective"]["report_interval_seconds"] == 300

    unknown_agent = api_client.put(
        "/api/admin/v1/settings",
        json={"key": "report_interval_seconds", "value": "60",
              "agent": "agt_missing"},
    )
    assert unknown_agent.status_code == 400


# --- API-ключи -------------------------------------------------------------------

def test_key_lifecycle(api_client):
    created = api_client.post(
        "/api/admin/v1/keys", json={"role": "viewer", "label": "gui-bot"}
    )
    assert created.status_code == 201
    body = created.get_json()
    raw_key = body["key"]
    assert raw_key and body["expires_at"] is None

    listed = api_client.get("/api/admin/v1/keys").get_json()
    key_row = next(k for k in listed["keys"] if k["label"] == "gui-bot")
    assert key_row["role"] == "viewer"
    # Хеш ключа никогда не уходит клиенту.
    assert "key_hash" not in key_row

    # Выпущенный ключ реально работает: дашборд-эндпоинт отвечает viewer'у.
    probe = api_client._client.get(
        "/api/devices", headers={"Authorization": f"Bearer {raw_key}"}
    )
    assert probe.status_code == 200

    revoked = api_client.post(
        f"/api/admin/v1/keys/{key_row['id']}/revoke"
    )
    assert revoked.status_code == 200
    again = api_client.post(f"/api/admin/v1/keys/{key_row['id']}/revoke")
    assert again.status_code == 404


def test_key_create_validation(api_client):
    bad_role = api_client.post(
        "/api/admin/v1/keys", json={"role": "superuser"}
    )
    assert bad_role.status_code == 400

    bad_ttl = api_client.post(
        "/api/admin/v1/keys",
        json={"role": "viewer", "ttl_days": "завтра"},
    )
    assert bad_ttl.status_code == 400


# --- сборки агентов ------------------------------------------------------------------

def _make_zip(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("payload.txt", "build fixture\n")
    return str(path)


def test_build_promote_and_delete(api_client, tmp_path, tmp_db_path):
    source = _make_zip(tmp_path / "build.zip")
    conn = _conn(tmp_db_path)
    try:
        build = store.add_agent_build(
            conn, tmp_db_path, source, "1.2.3", notes="тест"
        )
        conn.commit()
    finally:
        conn.close()

    promote = api_client.post(
        f"/api/admin/v1/builds/{build['id']}/promote"
    )
    assert promote.status_code == 200
    assert promote.get_json()["build"]["version"] == "1.2.3"

    conn = _conn(tmp_db_path)
    try:
        target = store.get_target_build(conn)
    finally:
        conn.close()
    assert target is not None and target["id"] == build["id"]

    deleted = api_client.delete(f"/api/admin/v1/builds/{build['id']}")
    assert deleted.status_code == 200

    conn = _conn(tmp_db_path)
    try:
        assert store.get_target_build(conn) is None
        assert store.list_agent_builds(conn) == []
    finally:
        conn.close()


def test_build_unknown_is_404(api_client):
    promote = api_client.post("/api/admin/v1/builds/999/promote")
    assert promote.status_code == 404
    delete = api_client.delete("/api/admin/v1/builds/999")
    assert delete.status_code == 404


# --- клиент ncheck.apiclient: валидация параметров ------------------------------

# --- push-триггер и загрузка сборок по HTTP (направление 6.4, фаза 2) ---

def _seed_agent_row(tmp_db_path, hostname):
    conn = _conn(tmp_db_path)
    try:
        _seed_agent(conn, hostname=hostname)
        row = conn.execute(
            "SELECT agent_id FROM agents WHERE hostname = ?",
            (hostname,),
        ).fetchone()
    finally:
        conn.close()
    return row


def test_trigger_update_unknown_agent_is_404(api_client):
    resp = api_client.post("/api/admin/v1/agents/agt_missing/trigger-update")
    assert resp.status_code == 404


def test_trigger_update_forbids_viewer(viewer_client, tmp_db_path):
    row = _seed_agent_row(tmp_db_path, "trigger-host")
    resp = viewer_client.post(
        f"/api/admin/v1/agents/{row['agent_id']}/trigger-update"
    )
    assert resp.status_code == 403


def test_trigger_update_requires_auth(anon_client):
    resp = anon_client.post("/api/admin/v1/agents/agt_x/trigger-update")
    assert resp.status_code == 401


def test_trigger_update_sets_flag_and_audits(api_client, tmp_db_path):
    row = _seed_agent_row(tmp_db_path, "trigger-host")
    resp = api_client.post(
        f"/api/admin/v1/agents/{row['agent_id']}/trigger-update"
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True
    assert body["setting"]["key"] == "force_update"
    assert body["setting"]["value"] == "true"
    conn = _conn(tmp_db_path)
    try:
        actions = [
            r["action"] for r in
            conn.execute("SELECT action FROM audit_log").fetchall()
        ]
    finally:
        conn.close()
    assert "agent_update_trigger" in actions
    assert "agent_setting_set" in actions


def _multipart_build_post(client, path, *, version, filename="b.zip",
                          raw=None, promote=None, notes=None):
    data = {}
    if version is not None:
        data["version"] = version
    if promote is not None:
        data["promote"] = promote
    if notes is not None:
        data["notes"] = notes
    if raw is not None:
        data["file"] = (io.BytesIO(raw), filename)
    return client.post(path, data=data,
                      content_type="multipart/form-data")


def test_upload_build_missing_file_is_400(api_client):
    resp = api_client.post(
        "/api/admin/v1/builds", data={"version": "1.0.0"}
    )
    assert resp.status_code == 400


def test_upload_build_missing_version_is_400(api_client, tmp_path):
    raw = Path(_make_zip(tmp_path / "nov.zip")).read_bytes()
    resp = _multipart_build_post(
        api_client, "/api/admin/v1/builds", version=None, raw=raw
    )
    assert resp.status_code == 400


def test_upload_build_not_zip_is_400(api_client):
    resp = _multipart_build_post(
        api_client, "/api/admin/v1/builds", version="1.0.0",
        raw="не архив".encode("utf-8"),
    )
    assert resp.status_code == 400
    assert "ZIP" in resp.get_json()["error"]


def test_upload_build_duplicate_version_is_400(api_client, tmp_path,
                                             tmp_db_path):
    conn = _conn(tmp_db_path)
    try:
        first = _make_zip(tmp_path / "first.zip")
        store.add_agent_build(conn, tmp_db_path, first, "5.5.5")
        conn.commit()
    finally:
        conn.close()
    raw = Path(_make_zip(tmp_path / "second.zip")).read_bytes()
    resp = _multipart_build_post(
        api_client, "/api/admin/v1/builds", version="5.5.5", raw=raw
    )
    assert resp.status_code == 400
    assert "уже существует" in resp.get_json()["error"]


def test_upload_build_forbids_viewer(viewer_client, tmp_path):
    raw = Path(_make_zip(tmp_path / "v.zip")).read_bytes()
    resp = _multipart_build_post(
        viewer_client, "/api/admin/v1/builds", version="1.0.0", raw=raw
    )
    assert resp.status_code == 403


def test_upload_build_requires_auth(anon_client, tmp_path):
    raw = Path(_make_zip(tmp_path / "v.zip")).read_bytes()
    resp = _multipart_build_post(
        anon_client, "/api/admin/v1/builds", version="1.0.0", raw=raw
    )
    assert resp.status_code == 401


def test_apiclient_validates_base_url():
    with pytest.raises(ValueError):
        apiclient.ApiClient("")
    with pytest.raises(ValueError):
        apiclient.ApiClient("localhost:8080")  # без схемы


def test_apiclient_error_mapping():
    class _Resp:
        status_code = 401
        text = '{"ok": false, "error": "Требуется аутентификация"}'

        def json(self):
            import json as _json
            return _json.loads(self.text)

    class _Session:
        def request(self, *args, **kwargs):
            return _Resp()

    client = apiclient.ApiClient(
        "http://srv:8080", api_key="bad", session=_Session()
    )
    with pytest.raises(apiclient.ApiClientError) as excinfo:
        client.health()
    assert excinfo.value.status_code == 401
    assert "аутентификация" in str(excinfo.value)


def test_apiclient_network_error():
    import requests

    class _Session:
        def request(self, *args, **kwargs):
            raise requests.ConnectionError("соединение отклонено")

    client = apiclient.ApiClient("http://srv:8080", session=_Session())
    with pytest.raises(apiclient.ApiClientError) as excinfo:
        client.health()
    assert "недоступен" in str(excinfo.value)


def test_apiclient_bad_payload_fallback():
    class _Resp:
        status_code = 502
        text = "<html>Bad Gateway</html>"

        def json(self):
            raise ValueError("не JSON")

    class _Session:
        def request(self, *args, **kwargs):
            return _Resp()

    client = apiclient.ApiClient("http://srv:8080", session=_Session())
    with pytest.raises(apiclient.ApiClientError) as excinfo:
        client.health()
    assert excinfo.value.status_code == 502
    assert "Bad Gateway" in str(excinfo.value)

    # Успешный код с не-словарным телом (список) — тоже ошибка контракта.
    class _ListResp(_Resp):
        status_code = 200
        text = "[]"

        def json(self):
            return []

    class _ListSession:
        def request(self, *args, **kwargs):
            return _ListResp()

    client = apiclient.ApiClient(
        "http://srv:8080", session=_ListSession()
    )
    with pytest.raises(apiclient.ApiClientError) as excinfo:
        client.health()
    assert "не-JSON" in str(excinfo.value)


# --- сквозная связка клиент <-> сервер (адаптер поверх test_client) -------------

class _WrappedResponse:
    """Совместимость requests.Response с werkzeug TestResponse.

    У requests ``.json()`` — метод, уwerkzeug это свойство; клиент
    рассчитан на семантику requests, поэтому оборачиваем явно.
    """

    def __init__(self, resp):
        self.status_code = resp.status_code
        self.text = resp.get_data(as_text=True)
        self._raw = resp.get_data()
        self.content = self._raw
        self.headers = resp.headers

    def json(self):
        import json as _json
        try:
            return _json.loads(self._raw)
        except ValueError as exc:  # как json.JSONDecodeError у requests
            raise ValueError(str(exc)) from exc


class _TestClientAdapter:
    """Мини-адаптер requests.Session поверх Flask test_client."""

    def __init__(self, flask_client):
        self._client = flask_client

    def request(self, method, url, json=None, params=None,
                headers=None, timeout=None, data=None, files=None):
        import json as _json

        parsed = urlparse(url)
        path = parsed.path
        query = dict(params or {})
        if parsed.query:
            for part in parsed.query.split("&"):
                key, _, value = part.partition("=")
                query[key] = value
        if query:
            path = f"{path}?{urlencode(query)}"
        kwargs = {"method": method, "headers": headers or {}}
        if files is not None:
            # requests-стиль: {имя: (filename, поток, content_type)};
            # формат werkzeug multipart — данные-кортежи (поток, имя).
            merged = dict(data or {})
            for name, value in files.items():
                if isinstance(value, tuple):
                    filename, stream, _ctype = value
                else:
                    filename, stream = None, value
                merged[name] = (stream, filename)
            kwargs["data"] = merged
            kwargs["content_type"] = "multipart/form-data"
        elif json is not None:
            kwargs["data"] = _json.dumps(json)
            kwargs["content_type"] = "application/json"
        elif data is not None:
            kwargs["data"] = data
        return _WrappedResponse(self._client.open(path, **kwargs))

    def get(self, url, params=None, headers=None, timeout=None):
        return self.request("GET", url, params=params,
                            headers=headers, timeout=timeout)


@pytest.fixture
def real_client(api_client, api_keys):
    """ApiClient, ходящий в то же приложение, что и api_client."""
    return apiclient.ApiClient(
        "http://testserver", api_key=api_keys["admin"],
        session=_TestClientAdapter(api_client._client),
    )


def test_apiclient_end_to_end(real_client, tmp_db_path, tmp_path):
    health = real_client.health()
    assert health["ok"] is True and health["status"] == "ok"

    # План 5.4: сводные эндпоинты дашборда доступны ApiClient-клиенту.
    overview = real_client.overview()
    assert overview["agents"]["total"] >= 0
    assert "devices" in overview and "scans" in overview
    health_stats = real_client.health_stats()
    assert "uptime_seconds" in health_stats

    conn = _conn(tmp_db_path)
    try:
        store.create_enroll_request(conn, "req-api", hostname="host-api")
        conn.commit()
    finally:
        conn.close()

    enrollments = real_client.list_enrollments()["enrollments"]
    assert any(r["request_id"] == "req-api" for r in enrollments)

    result = real_client.approve_enrollment("req-api", label="из GUI")
    assert result["agent_id"].startswith("agt_")

    keys = real_client.list_keys()["keys"]
    assert keys  # как минимум тестовый admin-ключ фикстур

    created = real_client.create_key("operator", label="ci")
    assert created["key"]
    keys_after = real_client.list_keys()["keys"]
    ci_row = next(k for k in keys_after if k["label"] == "ci")
    real_client.revoke_key(ci_row["id"])
    revoked_again = apiclient.ApiClientError
    with pytest.raises(revoked_again) as excinfo:
        real_client.revoke_key(ci_row["id"])
    assert excinfo.value.status_code == 404

    real_client.set_setting("report_interval_seconds", "45")
    effective = real_client.list_settings()["effective"]
    assert effective["report_interval_seconds"] == 45
    real_client.unset_setting("report_interval_seconds")

    # Список агентов с фильтрами и сборки.
    conn = _conn(tmp_db_path)
    try:
        _seed_agent(conn, hostname="via-client")
        agent_row = conn.execute(
            "SELECT agent_id FROM agents WHERE hostname = 'via-client'"
        ).fetchone()
        source = _make_zip(tmp_path / "via-client.zip")
        build = store.add_agent_build(
            conn, tmp_db_path, source, "9.9.9", notes="e2e"
        )
        conn.commit()
    finally:
        conn.close()

    agents = real_client.list_agents(status="online", limit=10, offset=0)
    assert isinstance(agents.get("items", agents), (list, dict))
    builds = real_client.list_builds()
    assert any(b["version"] == "9.9.9" for b in builds["items"])

    promoted = real_client.promote_build(build["id"])
    assert promoted["build"]["version"] == "9.9.9"
    real_client.delete_build(build["id"])

    rotated = real_client.rotate_agent_token(agent_row["agent_id"])
    assert rotated["token"].startswith("agnt_")
    real_client.revoke_agent(agent_row["agent_id"])
    with pytest.raises(apiclient.ApiClientError) as excinfo:
        real_client.revoke_agent(agent_row["agent_id"])
    assert excinfo.value.status_code == 404

    # Отклонение заявки и настройки по области конкретного агента.
    conn = _conn(tmp_db_path)
    try:
        store.create_enroll_request(conn, "req-rej", hostname="host-rej")
        conn.commit()
    finally:
        conn.close()
    assert real_client.reject_enrollment("req-rej")["ok"] is True

    scoped = real_client.set_setting(
        "report_interval_seconds", "600", agent=agent_row["agent_id"]
    )
    assert scoped["setting"]["agent_id"] == agent_row["agent_id"]
    scoped_view = real_client.list_settings(agent=agent_row["agent_id"])
    assert scoped_view["effective"]["report_interval_seconds"] == 600
    real_client.unset_setting(
        "report_interval_seconds", agent=agent_row["agent_id"]
    )

    timed = real_client.create_key("viewer", "ttl-test", ttl_days=30)
    assert timed["expires_at"]
    real_client.revoke_key(
        next(k for k in real_client.list_keys()["keys"]
             if k["label"] == "ttl-test")["id"]
    )


# --- фаза 2 направления 6.4: клиентские методы через адаптер -------

def test_apiclient_download_report_stub():
    """download_report: имя из Content-Disposition и маппинг ошибок."""

    class _Resp:
        status_code = 200
        text = ""
        content = b"binary-body"
        headers = {
            "Content-Disposition":
                'attachment; filename="report-scan-1-20260101.json"'
        }

        def json(self):
            raise ValueError("nope")

    class _Sess:
        def get(self, url, params=None, headers=None, timeout=None):
            assert url.endswith("/api/reports/download")
            assert params == {"scan_id": 1, "format": "json"}
            return _Resp()

    client = apiclient.ApiClient("http://srv:8080", session=_Sess())
    data, filename = client.download_report(1, fmt="json")
    assert data == b"binary-body"
    assert filename == "report-scan-1-20260101.json"

    class _ErrResp(_Resp):
        status_code = 400

        def json(self):
            return {"error": "format должен быть html, xlsx, json или pdf"}

    class _ErrSess:
        def get(self, *args, **kwargs):
            return _ErrResp()

    client = apiclient.ApiClient("http://srv:8080", session=_ErrSess())
    with pytest.raises(apiclient.ApiClientError) as excinfo:
        client.download_report(1)
    assert excinfo.value.status_code == 400
    assert "format" in str(excinfo.value)


def test_apiclient_phase2_end_to_end(real_client, tmp_db_path, tmp_path):
    """Загрузка сборки, push-триггер, события/сканы через ApiClient."""
    # Загрузка сборки по HTTP (multipart) и немедленный promote.
    source = _make_zip(tmp_path / "gui-upload.zip")
    uploaded = real_client.upload_build(
        source, "7.7.7", notes="из GUI", promote=True
    )
    assert uploaded["build"]["version"] == "7.7.7"
    assert uploaded["build"]["sha256"]
    assert any(
        b["version"] == "7.7.7" for b in real_client.list_builds()["items"]
    )
    conn = _conn(tmp_db_path)
    try:
        target = store.get_target_build(conn)
    finally:
        conn.close()
    assert target["version"] == "7.7.7"
    real_client.delete_build(uploaded["build"]["id"])

    # Push-триггер: флаг виден в строках настроек области агента.
    row = _seed_agent_row(tmp_db_path, "phase2-host")
    triggered = real_client.trigger_agent_update(row["agent_id"])
    assert triggered["ok"] is True
    scoped = real_client.list_settings(agent=row["agent_id"])
    rows = {r["key"]: r["value"] for r in scoped["settings"]}
    assert rows.get("force_update") == "true"

    # Дашборд-маршруты: события и сканы.
    events = real_client.list_events(limit=5)
    assert "items" in events and "total" in events
    scans = real_client.list_scans(limit=5)
    assert "items" in scans
