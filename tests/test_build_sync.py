#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты синхронизации сборок агентов из репозитория (план v2.4.x, п. 4.5).

Сеть изолирована: GitHub API имитируется сессией-заглушкой
(:class:`FakeGitHub`), эндпоинт ``POST /api/admin/v1/builds/sync`` —
мокировкой ``build_sync.sync_builds``. Проверяются: регистрация новых
сборок (дедупликация по версии, ``is_target=0``), пропуск существующих
версий, битый zip (запись не создаётся), draft-релизы, ошибки токена/
сети/404, некорректный репозиторий, токен из переменной окружения,
ролевой доступ и ответ эндпоинта, контроллер GUI и CLI-парсер.
"""

import io
import os
import zipfile

import pytest
import requests

from ncheck import settings
from ncheck.admin_gui.core import AdminController
from ncheck.apiclient import ApiClientError
from ncheck.server import auth, build_sync, store
from ncheck.server.app import create_app


def _zip_bytes(payload=b"MZ-fake-exe"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ncheck-agent.exe", payload)
    return buf.getvalue()


class _FakeResponse:
    """Мини-ответ, совместимый с использованиями в build_sync."""

    def __init__(self, status_code=200, payload=None, content=b""):
        self.status_code = status_code
        self._payload = payload
        self._content = content
        self.text = "" if payload is None else str(payload)

    def json(self):
        if self._payload is None:
            raise ValueError("нет JSON")
        return self._payload

    def iter_content(self, chunk_size=8192):
        for start in range(0, len(self._content), chunk_size):
            yield self._content[start:start + chunk_size]

    def close(self):
        pass


class FakeGitHub:
    """Мок GitHub Releases API в роли requests-сессии.

    ``releases`` — тело ответа списка релизов; ``files`` — словарь
    URL asset-а в байты архива; ``status``/``download_status`` — коды
    ответа; ``error`` — исключение, поднимаемое на любом запросе.
    """

    def __init__(self, releases=None, files=None, status=200,
                 download_status=200, error=None):
        self.releases = releases if releases is not None else []
        self.files = files or {}
        self.status = status
        self.download_status = download_status
        self.error = error
        self.requests = []

    def get(self, url, params=None, headers=None, timeout=None,
            stream=False, **kwargs):
        self.requests.append({"url": url, "headers": dict(headers or {})})
        if self.error is not None:
            raise self.error
        if url.endswith("/releases"):
            return _FakeResponse(self.status, payload=self.releases)
        content = self.files.get(url)
        if content is None:
            return _FakeResponse(404)
        return _FakeResponse(self.download_status, content=content)


def _release(tag, names, draft=False):
    return {
        "tag_name": tag,
        "draft": draft,
        "assets": [
            {"name": name,
             "browser_download_url": f"https://github.invalid/dl/{name}"}
            for name in names
        ],
    }


@pytest.fixture
def db(tmp_db_path):
    store.init_server_db(tmp_db_path)
    return tmp_db_path


def _conn(db_path):
    return store.get_server_connection(db_path)


def _add_build(db_path, version, payload=b"MZ-fake-exe"):
    """Кладёт сборку штатным путём (CLI/store) для проверок дедупликации."""
    source = os.path.join(db_path + ".src", f"build-{version}.zip")
    os.makedirs(os.path.dirname(source), exist_ok=True)
    with open(source, "wb") as fh:
        fh.write(_zip_bytes(payload))
    conn = _conn(db_path)
    try:
        return store.add_agent_build(conn, db_path, source, version,
                                     notes="тест")
    finally:
        conn.close()


# ---------- модульный уровень: sync_builds на мок-ответах ----------

class TestSyncBuilds:
    def test_registers_new_agent_assets(self, db):
        gh = FakeGitHub(
            releases=[
                _release("v2.4.0",
                         ["ncheck-agent-win64-2.4.0.zip",
                          "other-asset.txt"]),
                _release("2.3.2", ["ncheck-agent-win64-2.3.2.zip"]),
            ],
            files={
                "https://github.invalid/dl/ncheck-agent-win64-2.4.0.zip":
                    _zip_bytes(b"a"),
                "https://github.invalid/dl/ncheck-agent-win64-2.3.2.zip":
                    _zip_bytes(b"b"),
            },
        )
        conn = _conn(db)
        try:
            result = build_sync.sync_builds(
                conn, db, "evlx87/NetworkCheck", session=gh)
        finally:
            conn.close()
        assert result["found"] == 2
        assert result["registered"] == 2
        assert result["skipped"] == 0
        assert result["errors"] == []

        conn = _conn(db)
        try:
            builds = store.list_agent_builds(conn)
        finally:
            conn.close()
        versions = {row["version"] for row in builds}
        assert versions == {"2.4.0", "2.3.2"}
        for row in builds:
            # promotion остаётся ручным: синхронизация не назначает цель.
            assert row["is_target"] == 0
            assert len(row["sha256"]) == 64
            assert row["size_bytes"] > 0
        # архивы легли в каталог сборок рядом с БД.
        stored = os.listdir(store.builds_dir(db))
        assert len(stored) == 2
        # без token_env запросы анонимные.
        assert all("Authorization" not in r["headers"] for r in gh.requests)

    def test_skips_existing_versions(self, db):
        _add_build(db, "2.4.0")
        gh = FakeGitHub(
            releases=[_release("v2.4.0", ["ncheck-agent-win64-2.4.0.zip"]),
                      _release("v2.4.1", ["ncheck-agent-win64-2.4.1.zip"])],
            files={
                "https://github.invalid/dl/ncheck-agent-win64-2.4.1.zip":
                    _zip_bytes(),
            },
        )
        conn = _conn(db)
        try:
            result = build_sync.sync_builds(
                conn, db, "owner/repo", session=gh)
        finally:
            conn.close()
        assert result["found"] == 2
        assert result["registered"] == 1
        assert result["skipped"] == 1
        assert result["errors"] == []

    def test_broken_zip_not_registered(self, db):
        gh = FakeGitHub(
            releases=[_release("v9.9.9", ["ncheck-agent-win64-9.9.9.zip"])],
            files={
                "https://github.invalid/dl/ncheck-agent-win64-9.9.9.zip":
                    b"not a zip archive at all",
            },
        )
        conn = _conn(db)
        try:
            result = build_sync.sync_builds(
                conn, db, "owner/repo", session=gh)
        finally:
            conn.close()
        assert result["registered"] == 0
        assert len(result["errors"]) == 1
        assert "9.9.9" in result["errors"][0]
        conn = _conn(db)
        try:
            assert store.list_agent_builds(conn) == []
        finally:
            conn.close()

    def test_draft_releases_ignored(self, db):
        gh = FakeGitHub(
            releases=[
                _release("v9.9.9", ["ncheck-agent-win64-9.9.9.zip"],
                         draft=True),
                _release("v2.4.1", ["ncheck-agent-win64-2.4.1.zip"]),
            ],
            files={
                "https://github.invalid/dl/ncheck-agent-win64-2.4.1.zip":
                    _zip_bytes(),
            },
        )
        conn = _conn(db)
        try:
            result = build_sync.sync_builds(
                conn, db, "owner/repo", session=gh)
        finally:
            conn.close()
        assert result["found"] == 1
        assert result["registered"] == 1

    def test_release_without_tag_reports_error(self, db):
        gh = FakeGitHub(
            releases=[_release("", ["ncheck-agent-win64-x.zip"])],
            files={
                "https://github.invalid/dl/ncheck-agent-win64-x.zip":
                    _zip_bytes(),
            },
        )
        conn = _conn(db)
        try:
            result = build_sync.sync_builds(
                conn, db, "owner/repo", session=gh)
        finally:
            conn.close()
        assert result["registered"] == 0
        assert len(result["errors"]) == 1
        assert "тега" in result["errors"][0]

    def test_releases_unauthorized_raises(self, db):
        gh = FakeGitHub(status=401)
        with pytest.raises(build_sync.GitHubSyncError):
            build_sync.sync_builds(_conn(db), db, "owner/repo", session=gh)

    def test_releases_not_found_raises(self, db):
        gh = FakeGitHub(status=404)
        with pytest.raises(build_sync.GitHubSyncError):
            build_sync.sync_builds(_conn(db), db, "owner/repo", session=gh)

    def test_network_error_raises(self, db):
        gh = FakeGitHub(error=requests.ConnectionError("нет сети"))
        with pytest.raises(build_sync.GitHubSyncError):
            build_sync.sync_builds(_conn(db), db, "owner/repo", session=gh)

    def test_download_error_reported_per_asset(self, db):
        gh = FakeGitHub(
            releases=[_release("v2.4.1", ["ncheck-agent-win64-2.4.1.zip"])],
            files={},  # asset отсутствует → 404 при скачивании
            download_status=200,
        )
        conn = _conn(db)
        try:
            result = build_sync.sync_builds(
                conn, db, "owner/repo", session=gh)
        finally:
            conn.close()
        assert result["registered"] == 0
        assert len(result["errors"]) == 1

    @pytest.mark.parametrize("repo", ["", "bad-repo", "a/b/c", "owner/"])
    def test_invalid_repo_rejected(self, db, repo):
        with pytest.raises(ValueError):
            build_sync.sync_builds(_conn(db), db, repo)

    def test_token_from_env_sent_as_bearer(self, db, monkeypatch):
        monkeypatch.setenv("NCHECK_TEST_GH_TOKEN", "secret123")
        token = build_sync.get_token("NCHECK_TEST_GH_TOKEN")
        assert token == "secret123"
        gh = FakeGitHub(releases=[])
        conn = _conn(db)
        try:
            build_sync.sync_builds(conn, db, "owner/repo", token=token,
                                   session=gh)
        finally:
            conn.close()
        assert gh.requests[0]["headers"]["Authorization"] == \
            "Bearer secret123"

    def test_get_token_without_env(self, monkeypatch):
        monkeypatch.delenv("NCHECK_GH_TOKEN_ABSENT", raising=False)
        assert build_sync.get_token("NCHECK_GH_TOKEN_ABSENT") == ""
        assert build_sync.get_token("") == ""
        assert build_sync.get_token(None) == ""


# ---------- эндпоинт POST /api/admin/v1/builds/sync ----------

@pytest.fixture
def api_env(tmp_db_path):
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        admin_key, _ = auth.create_api_key(
            conn, role="admin", label="t-admin")
        viewer_key, _ = auth.create_api_key(
            conn, role="viewer", label="t-viewer")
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
    }


def _headers(key):
    return {"Authorization": f"Bearer {key}"}


class TestSyncEndpoint:
    def test_requires_admin_role(self, api_env):
        resp = api_env["app"].test_client().post(
            "/api/admin/v1/builds/sync",
            headers=_headers(api_env["viewer"]), json={},
        )
        assert resp.status_code == 403

    def test_repo_not_configured_returns_400(self, api_env, monkeypatch):
        real_get = settings.get

        def fake_get(path, default=None):
            if path == "agent-updates.source_repo":
                return ""
            return real_get(path, default)

        monkeypatch.setattr(settings, "get", fake_get)
        resp = api_env["app"].test_client().post(
            "/api/admin/v1/builds/sync",
            headers=_headers(api_env["admin"]), json={},
        )
        assert resp.status_code == 400
        assert "source_repo" in resp.get_json()["error"]

    def test_sync_success_with_repo_override(self, api_env, monkeypatch):
        captured = {}

        def fake_sync(conn, db_path, repo, token="", session=None, **kwargs):
            captured["repo"] = repo
            captured["token"] = token
            return {"found": 1, "registered": 1, "skipped": 0,
                    "errors": []}

        monkeypatch.setattr(build_sync, "sync_builds", fake_sync)
        resp = api_env["app"].test_client().post(
            "/api/admin/v1/builds/sync",
            headers=_headers(api_env["admin"]),
            json={"repo": "owner/name"},
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["ok"] is True
        assert body["sync"]["registered"] == 1
        assert captured["repo"] == "owner/name"
        assert captured["token"] == ""

    def test_github_error_returns_502(self, api_env, monkeypatch):
        def fake_sync(*args, **kwargs):
            raise build_sync.GitHubSyncError(
                "GitHub отклонил запрос (401)")

        monkeypatch.setattr(build_sync, "sync_builds", fake_sync)
        resp = api_env["app"].test_client().post(
            "/api/admin/v1/builds/sync",
            headers=_headers(api_env["admin"]),
            json={"repo": "owner/name"},
        )
        assert resp.status_code == 502
        assert "401" in resp.get_json()["error"]

    def test_invalid_repo_returns_400(self, api_env):
        resp = api_env["app"].test_client().post(
            "/api/admin/v1/builds/sync",
            headers=_headers(api_env["admin"]),
            json={"repo": "не-репозиторий"},
        )
        assert resp.status_code == 400


# ---------- контроллер клиент-администратора ----------

class _FakeApi:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def sync_builds(self, repo=None):
        self.calls.append(repo)
        if self.error is not None:
            raise self.error
        return self.result


class TestControllerSync:
    def test_returns_server_result(self):
        api = _FakeApi(result={"found": 2, "registered": 1, "skipped": 1,
                               "errors": []})
        result = AdminController(api).sync_builds()
        assert result["registered"] == 1
        assert api.calls == [None]

    def test_repo_override_trimmed(self):
        api = _FakeApi(result={})
        AdminController(api).sync_builds("  owner/name  ")
        assert api.calls == ["owner/name"]

    def test_empty_repo_becomes_none(self):
        api = _FakeApi(result={})
        AdminController(api).sync_builds("   ")
        assert api.calls == [None]

    def test_unexpected_payload_raises(self):
        api = _FakeApi(result="не словарь")
        with pytest.raises(ValueError):
            AdminController(api).sync_builds()

    def test_api_error_propagates(self):
        api = _FakeApi(error=ApiClientError("сервер недоступен"))
        with pytest.raises(ApiClientError):
            AdminController(api).sync_builds()


# ---------- CLI-парсер ----------

def test_cli_parser_sync():
    from ncheck.server.cli import build_parser
    args = build_parser().parse_args(["agent", "build", "sync"])
    assert args.agent_build_command == "sync"
    assert args.repo is None
    args = build_parser().parse_args(
        ["agent", "build", "sync", "--repo", "owner/name"])
    assert args.repo == "owner/name"
