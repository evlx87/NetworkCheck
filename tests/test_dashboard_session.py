#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Серверная сессия дашборда (направление 4, пункт 4.8).

Решение пользователя: API-ключ вводится при логине и хранится
серверно (сессия), а не в localStorage браузера.

Контракт:
- ``POST /api/login {api_key}`` — проверка ключом RBAC, при успехе
  httpOnly-cookie ``ncheck_session`` (SameSite=Lax, Secure при TLS);
- ``POST /api/logout`` — уничтожение сессии (идемпотентно);
- ``GET /api/session`` — состояние сессии (публичный);
- защищённые /api/* принимают заголовочный ключ ИЛИ cookie-сессию;
- сессия хранит только id ключа: отзыв ключа убивает сессию;
- /api/login защищён счётчиком неудач по IP (429 после лимита);
- в дашборде нет хранения ключа в localStorage.
"""

from pathlib import Path

import pytest

from ncheck.server import auth, store
from ncheck.server.app import create_app
from ncheck.server.session import (
    LOGIN_MAX_FAILURES,
    SESSION_COOKIE_NAME,
)

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_PATH = ROOT / "ncheck" / "web" / "dashboard.html"
SRC_DIR = ROOT / "web-src"


def _make_app(tmp_db_path, auth_required=True, **kwargs):
    app = create_app(
        db_path=tmp_db_path,
        stale_after_seconds=900,
        history_limit=100,
        auth_required=auth_required,
        **kwargs,
    )
    app.config.update(TESTING=True)
    return app


@pytest.fixture
def env(tmp_db_path, api_keys):
    """Приложение с аутентификацией: клиент, ключи и хранилище сессий."""
    app = _make_app(tmp_db_path)
    return {
        "app": app,
        "client": app.test_client(),
        "keys": api_keys,
        "sessions": app.extensions["ncheck_sessions"],
    }


def _login(client, key):
    return client.post("/api/login", json={"api_key": key})


# --- POST /api/login ----------------------------------------------------------

def test_login_valid_key_creates_session(env):
    """Валидный ключ → 200, httpOnly-cookie сессии и запись в хранилище."""
    resp = _login(env["client"], env["keys"]["admin"])
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["authenticated"] is True
    assert data["role"] == "admin"
    assert data["label"] == "test-admin"
    assert data["auth_required"] is True
    cookie = resp.headers.get("Set-Cookie", "")
    assert SESSION_COOKIE_NAME + "=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert len(env["sessions"]._sessions) == 1


def test_login_bad_key_gives_401_and_audited(env, tmp_db_path):
    """Битый ключ → 401, сессия не создаётся, отказ в журнале аудита."""
    resp = _login(env["client"], "nk_neizvestnyy_klyuch")
    assert resp.status_code == 401
    assert resp.get_json()["ok"] is False
    assert SESSION_COOKIE_NAME not in resp.headers.get("Set-Cookie", "")
    assert env["sessions"]._sessions == {}
    conn = store.get_server_connection(tmp_db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE action = 'login_failed'"
        ).fetchall()
    finally:
        conn.close()
    assert len(rows) == 1


def test_login_empty_body_gives_401(env):
    resp = env["client"].post("/api/login", json={})
    assert resp.status_code == 401
    resp = env["client"].post("/api/login", data="not json",
                              content_type="text/plain")
    assert resp.status_code == 401


# --- GET /api/session ---------------------------------------------------------

def test_session_endpoint_anonymous(env):
    """До входа: authenticated=false (не 401) — дашборд рисует форму."""
    resp = env["client"].get("/api/session")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["authenticated"] is False
    assert data["auth_required"] is True


def test_session_endpoint_after_login(env):
    _login(env["client"], env["keys"]["viewer"])
    data = env["client"].get("/api/session").get_json()
    assert data["authenticated"] is True
    assert data["role"] == "viewer"
    assert data["label"] == "test-viewer"


# --- Защищённые запросы по cookie-сессии -------------------------------------

def test_cookie_authenticates_api_requests(env):
    """После логина /api/* работает по cookie — без заголовочного ключа."""
    _login(env["client"], env["keys"]["viewer"])
    assert env["client"].get("/api/devices").status_code == 200
    assert env["client"].get("/api/overview").status_code == 200


def test_session_role_enforced(env):
    """Роль сессии — роль ключа: viewer не читает аудит (403)."""
    _login(env["client"], env["keys"]["viewer"])
    assert env["client"].get("/api/audit").status_code == 403


def test_expired_session_rejected(env):
    """Истёкшая сессия (TTL прошёл) → 401."""
    _login(env["client"], env["keys"]["admin"])
    session_id = next(iter(env["sessions"]._sessions))
    env["sessions"]._sessions[session_id]["expires_at"] = \
        "2000-01-01T00:00:00+00:00"
    assert env["client"].get("/api/devices").status_code == 401
    assert env["client"].get("/api/session").get_json()["authenticated"] \
        is False


def test_revoked_key_kills_session(env, tmp_db_path):
    """Отзыв API-ключа немедленно убивает cookie-сессию."""
    _login(env["client"], env["keys"]["viewer"])
    conn = store.get_server_connection(tmp_db_path)
    try:
        row = conn.execute(
            "SELECT id FROM api_keys WHERE label = 'test-viewer'"
        ).fetchone()
        assert auth.revoke_api_key(conn, row["id"]) is True
    finally:
        conn.close()
    assert env["client"].get("/api/devices").status_code == 401


# --- POST /api/logout ----------------------------------------------------------

def test_logout_destroys_session(env):
    _login(env["client"], env["keys"]["admin"])
    resp = env["client"].post("/api/logout")
    assert resp.status_code == 200
    assert resp.get_json()["authenticated"] is False
    assert env["sessions"]._sessions == {}
    assert env["client"].get("/api/devices").status_code == 401


def test_logout_without_session_is_idempotent(env):
    resp = env["client"].post("/api/logout")
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True


# --- Обратная совместимость: заголовочный ключ --------------------------------

def test_header_key_still_works_alone(env):
    """Заголовочный ключ работает как раньше — без всякой сессии."""
    resp = env["client"].get(
        "/api/devices",
        headers={"Authorization": "Bearer " + env["keys"]["admin"]},
    )
    assert resp.status_code == 200


def test_header_key_works_beside_session(env):
    """Сессия не мешает заголовочному ключу (второй канал)."""
    _login(env["client"], env["keys"]["viewer"])
    resp = env["client"].get(
        "/api/audit",
        headers={"Authorization": "Bearer " + env["keys"]["admin"]},
    )
    assert resp.status_code == 200


# --- Brute-force защита /api/login ---------------------------------------------

def test_login_brute_force_guard_gives_429(env):
    """После LOGIN_MAX_FAILURES неудач IP блокируется (429, Retry-After)."""
    for _ in range(LOGIN_MAX_FAILURES):
        assert _login(env["client"], "nk_bad_key").status_code == 401
    resp = _login(env["client"], env["keys"]["admin"])
    assert resp.status_code == 429
    assert resp.headers.get("Retry-After")


# --- Открытый режим (auth_required = false) ------------------------------------

def test_open_mode_session_and_login(tmp_db_path, api_keys):
    """В открытом режиме /api/session сообщает auth_required=false;
    логин и cookie-сессия при этом работают."""
    app = _make_app(tmp_db_path, auth_required=False)
    client = app.test_client()
    data = client.get("/api/session").get_json()
    assert data["auth_required"] is False
    assert data["authenticated"] is False
    resp = _login(client, api_keys["viewer"])
    assert resp.status_code == 200
    assert resp.get_json()["auth_required"] is False
    assert client.get("/api/devices").status_code == 200


# --- Дашборд: форма логина, нет ключа в localStorage ---------------------------

def test_dashboard_login_form_in_artifact():
    """Артефакт дашборда содержит форму входа, индикатор и logout."""
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert 'id="login-controls"' in text
    assert 'id="login-key-input"' in text
    assert 'id="login-btn"' in text
    assert 'id="logout-btn"' in text
    assert 'id="session-info"' in text
    assert 'id="session-actor"' in text
    assert "'/api/login'" in text
    assert "'/api/logout'" in text
    assert "'/api/session'" in text


def test_dashboard_no_api_key_in_localstorage():
    """Ключ больше не хранится в localStorage: ни в частях, ни в артефакте."""
    for path in (
        TEMPLATE_PATH,
        SRC_DIR / "dashboard.html",
        SRC_DIR / "dashboard.js",
    ):
        text = path.read_text(encoding="utf-8")
        assert "ncheck_api_key" not in text, path
        assert "saveApiKey" not in text, path
        assert "getApiKey" not in text, path


def test_dashboard_static_snapshot_hides_login():
    """В статическом снимке элементы входа скрыты (как другие интерактивы)."""
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    static_part = text.split("function initStaticMode")[1]
    assert "hideAuthControls()" in static_part
    hide_part = text.split("function hideAuthControls")[1] \
        .split("async function checkSession")[0]
    assert "login-controls" in hide_part
    assert "logout-btn" in hide_part
    assert "session-info" in hide_part
