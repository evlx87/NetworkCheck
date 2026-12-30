#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дополнительное покрытие ``ncheck/server/app.py``.

Цель — ветки ошибок и валидации, которые не достигаются штатными
сценариями: некорректные параметры пагинации, отсутствие файла
дашборда, сбои журнала аудита, ошибки регистрации и отчёта агентов,
обработчики 404/405/413 и чтение конфигурации по умолчанию в
``create_app``. Реальный порт не поднимается: только ``test_client``,
временная БД (tmp_path) и без сетевых вызовов.
"""

import pytest

from ncheck import settings
from ncheck.agent_schema import REPORT_SCHEMA_VERSION
from ncheck.server import auth, store
from ncheck.server.app import create_app


def _report_payload(hostname="h", ip="192.0.2.5"):
    """Минимальный валидный отчёт агента для /api/v1/agents/report."""
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00+00:00",
        "agent_version": "t",
        "inventory": {
            "hostname": hostname,
            "macs": [],
            "primary_ip": ip,
            "cpu_logical_count": 4,
            "memory_total_bytes": 8 * 1024 ** 3,
            "uptime_seconds": 100,
        },
    }


@pytest.fixture
def open_app(tmp_db_path):
    """Приложение с выключенной аутентификацией и rate limiting."""
    app = create_app(db_path=tmp_db_path, auth_required=False,
                     rate_limit_enabled=False)
    app.config.update(TESTING=True)
    return app


def _enrolled_agent_token(tmp_db_path):
    """Регистрирует агента через store (заявка + одобрение), отдаёт токен."""
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        store.create_enroll_request(conn, "req-ext", hostname="ext-host")
        store.approve_enroll_request(conn, "req-ext")
        state = store.get_enroll_request(conn, "req-ext")
    finally:
        conn.close()
    return state["agent_token"]


def test_open_mode_export_audits_local_actor(open_app, tmp_db_path):
    """Открытый режим: выгрузка без ключа попадает в аудит с актором local."""
    response = open_app.test_client().get("/api/export/free-ips?format=json")
    assert response.status_code == 200
    conn = store.get_server_connection(tmp_db_path)
    try:
        rows = conn.execute(
            "SELECT actor, action FROM audit_log"
        ).fetchall()
    finally:
        conn.close()
    actions = {row["action"]: row["actor"] for row in rows}
    assert actions.get("export_free_ips") == "local"


class TestPaginationValidation:
    """Некорректные параметры пагинации дают 400, а не 500."""

    @pytest.mark.parametrize("url", [
        "/api/agents?limit=abc",
        "/api/devices?limit=0",
        "/api/scans?offset=-1",
        "/api/events?limit=x.y",
        "/api/audit?limit=nope",
    ])
    def test_bad_page_params_return_400(self, api_client, url):
        response = api_client.get(url)
        assert response.status_code == 400, url
        assert response.get_json()["ok"] is False

    def test_devices_bad_sort_returns_400(self, api_client):
        """Неизвестное поле сортировки — 400 (защита от инъекций)."""
        response = api_client.get("/api/devices?sort=bogus_field")
        assert response.status_code == 400
        assert "сортировк" in response.get_json()["error"].lower()

    def test_export_bad_format_returns_400(self, api_client):
        """Выгрузка с неизвестным format — 400."""
        response = api_client.get("/api/export/devices?format=pdf")
        assert response.status_code == 400
        assert "format" in response.get_json()["error"]


class TestDashboardAndStatic:
    """Дашборд и favicon: краевые случаи оболочки."""

    def test_dashboard_missing_file_returns_500(self, tmp_db_path, tmp_path):
        """Нет файла дашборда — 500 text/plain, приложение живо."""
        app = create_app(
            db_path=tmp_db_path, auth_required=False,
            rate_limit_enabled=False,
            dashboard_path=str(tmp_path / "missing-dashboard.html"),
        )
        app.config.update(TESTING=True)
        response = app.test_client().get("/")
        assert response.status_code == 500
        assert "не найден" in response.get_data(as_text=True)

    def test_favicon_returns_204(self, open_app):
        """Favicon — пустой ответ 204 (без тела и редиректа)."""
        response = open_app.test_client().get("/favicon.ico")
        assert response.status_code == 204
        assert response.get_data() == b""


class TestAuditResilience:
    """Журнал аудита не должен ронять основной запрос."""

    def test_audit_failure_does_not_break_request(self, tmp_db_path,
                                                  monkeypatch):
        """Сбой записи аудита — запрос всё равно получает свой ответ."""

        def boom(*args, **kwargs):
            raise RuntimeError("журнал аудита недоступен")

        monkeypatch.setattr(auth, "record_audit", boom)
        app = create_app(db_path=tmp_db_path, auth_required=True,
                         rate_limit_enabled=False)
        app.config.update(TESTING=True)
        response = app.test_client().get(
            "/api/overview", headers={"Authorization": "Bearer nk_bad"}
        )
        # аутентификация не удалась — 401, даже когда аудит сломан
        assert response.status_code == 401


class TestEnrollmentErrors:
    """/api/v1/agents/enroll: валидация тела заявки и конфликты."""

    def test_enroll_requires_json_object(self, open_app):
        """Не-объект JSON (список или битый текст) — 400."""
        client = open_app.test_client()
        response = client.post("/api/v1/agents/enroll", json=[1, 2])
        assert response.status_code == 400
        assert "JSON" in response.get_json()["error"]
        broken = client.post(
            "/api/v1/agents/enroll", data="это не json",
            content_type="application/json",
        )
        assert broken.status_code == 400

    def test_enroll_field_validation(self, open_app):
        """Пустой request_id и не-строковые поля — 400."""
        client = open_app.test_client()
        response = client.post("/api/v1/agents/enroll",
                               json={"request_id": "   ",
                                     "hostname": "host"})
        assert response.status_code == 400
        assert "request_id" in response.get_json()["error"]
        response = client.post("/api/v1/agents/enroll",
                               json={"request_id": "rid-x", "hostname": 7})
        assert response.status_code == 400
        assert "hostname/os_info" in response.get_json()["error"]
        response = client.post("/api/v1/agents/enroll",
                               json={"request_id": "rid-x", "os_info": 5})
        assert response.status_code == 400

    def test_enroll_replayed_request_returns_conflict(self, tmp_db_path):
        """Повтор уже обработанной заявки — 409."""
        store.init_server_db(tmp_db_path)
        conn = store.get_server_connection(tmp_db_path)
        try:
            store.create_enroll_request(conn, "rid-conf")
            store.reject_enroll_request(conn, "rid-conf")
        finally:
            conn.close()
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        app.config.update(TESTING=True)
        response = app.test_client().post(
            "/api/v1/agents/enroll",
            json={"request_id": "rid-conf", "hostname": "h"},
        )
        assert response.status_code == 409
        assert response.get_json()["ok"] is False

    def test_enroll_bad_ttl_config_returns_500(self, tmp_db_path):
        """Некорректная конфигурация ttl заявок — видимая ошибка 500."""
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False,
                         enroll_request_ttl_hours=0)
        response = app.test_client().post(
            "/api/v1/agents/enroll",
            json={"request_id": "rid-ttl", "hostname": "h"},
        )
        assert response.status_code == 500


class TestReportErrors:
    """/api/v1/agents/report: ветки ошибок авторизации и схемы."""

    def test_report_requires_bearer_token(self, open_app):
        """Без Authorization — 401 с подсказкой про Bearer."""
        response = open_app.test_client().post(
            "/api/v1/agents/report", json=_report_payload()
        )
        assert response.status_code == 401
        assert "Bearer" in response.get_json()["error"]

    def test_report_malformed_authorization_header(self, open_app):
        """Заголовок не-Bearer схемы трактуется как отсутствие токена."""
        response = open_app.test_client().post(
            "/api/v1/agents/report", json=_report_payload(),
            headers={"Authorization": "Basic dXNlcjpwYXNz"},
        )
        assert response.status_code == 401

    def test_report_requires_json_object(self, open_app):
        """JSON-массив вместо объекта — 400."""
        response = open_app.test_client().post(
            "/api/v1/agents/report", json=["не", "объект"],
            headers={"Authorization": "Bearer agnt_x"},
        )
        assert response.status_code == 400

    def test_report_unknown_agent_token(self, open_app):
        """Неизвестный токен — 401 без инструкции повторной регистрации."""
        response = open_app.test_client().post(
            "/api/v1/agents/report", json=_report_payload(),
            headers={"Authorization": "Bearer agnt_unknown"},
        )
        assert response.status_code == 401
        assert "Неизвестный токен" in response.get_json()["error"]

    def test_report_validation_error_returns_400(self, tmp_db_path):
        """Нарушение схемы отчёта — 400 с сообщением валидации."""
        token = _enrolled_agent_token(tmp_db_path)
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        app.config.update(TESTING=True)
        response = app.test_client().post(
            "/api/v1/agents/report", json=_report_payload(hostname=""),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 400
        assert response.get_json()["ok"] is False

    def test_report_agent_lookup_race_returns_401(self, tmp_db_path,
                                                  monkeypatch):
        """Статус токена ok, но агент не найден — 401 (гонка/rotация)."""
        token = _enrolled_agent_token(tmp_db_path)

        def nobody(conn, agent_token, now=None):
            return None

        monkeypatch.setattr(store, "authenticate_agent", nobody)
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        app.config.update(TESTING=True)
        response = app.test_client().post(
            "/api/v1/agents/report", json=_report_payload(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401
        assert "Неизвестный токен" in response.get_json()["error"]


class TestErrorHandlers:
    """Обработчики 404/405/413: JSON для /api/*, текст для страниц."""

    def test_404_api_route_returns_json(self, open_app):
        # при выключенной аутентификации до маршрутизации доходит 404
        response = open_app.test_client().get("/api/no-such-endpoint")
        assert response.status_code == 404
        assert response.get_json()["error"] == "Маршрут API не найден"

    def test_404_other_pages_return_plain_text(self, anon_client):
        response = anon_client.get("/no-such-page")
        assert response.status_code == 404
        assert response.mimetype == "text/plain"
        assert response.get_data(as_text=True) == "Не найдено"

    def test_405_api_route_returns_json(self, open_app):
        response = open_app.test_client().post("/api/health")
        assert response.status_code == 405
        assert response.get_json()["error"] == "Метод не поддерживается"

    def test_405_page_returns_plain_text(self, open_app):
        response = open_app.test_client().post("/")
        assert response.status_code == 405
        assert response.mimetype == "text/plain"

    def test_body_too_large_returns_413(self, tmp_db_path):
        """Тело больше MAX_CONTENT_LENGTH — 413 с пояснением."""
        app = create_app(db_path=tmp_db_path, auth_required=False,
                         rate_limit_enabled=False)
        app.config["MAX_CONTENT_LENGTH"] = 16
        app.config.update(TESTING=True)
        response = app.test_client().post(
            "/api/v1/agents/report", data=b"x" * 64,
            content_type="application/json",
            headers={"Authorization": "Bearer agnt_x"},
        )
        assert response.status_code == 413
        assert "большой" in response.get_json()["error"]


class TestCreateAppDefaults:
    """create_app при None-параметрах читает конфигурацию."""

    def test_reads_auth_required_and_retention_from_settings(
            self, tmp_path, monkeypatch):
        """auth_required=None — берутся из settings (обе ветки)."""
        real_get = settings.get
        state = {"auth_required": True}

        def fake_get(dotted, default=None):
            if dotted == "server.auth_required":
                return state["auth_required"]
            return real_get(dotted, default)

        monkeypatch.setattr(settings, "get", fake_get)
        locked = create_app(db_path=str(tmp_path / "locked.db"))
        locked.config.update(TESTING=True)
        # включённая аутентификация: без ключа — 401
        assert locked.test_client().get("/api/overview").status_code == 401

        state["auth_required"] = False
        unlocked = create_app(db_path=str(tmp_path / "unlocked.db"))
        unlocked.config.update(TESTING=True)
        # выключенная аутентификация: тот же запрос — 200
        assert unlocked.test_client().get("/api/overview").status_code == 200
