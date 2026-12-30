#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Режим «только API»: веб-дашборд отключается настройкой и флагом serve.

Проверяют:
• ``create_app(include_dashboard=False)`` — «/» и «/favicon.ico» отвечают
  404, а API (``/api/health``) продолжает работать;
• настройка ``server.dashboard_enabled`` и переменная окружения
  ``NCHECK_SERVER_DASHBOARD``;
• команда ``serve`` передаёт в ``create_app`` ``include_dashboard`` —
  со значением False при ``--no-dashboard`` и при выключенной настройке.
"""

import pytest

from ncheck import settings as settings_mod
from ncheck.server import cli
from ncheck.server.app import create_app


def test_dashboard_enabled_by_default(tmp_db_path):
    """По умолчанию дашборд работает: «/» отдаёт HTML, favicon — 204."""
    app = create_app(db_path=str(tmp_db_path))
    client = app.test_client()
    assert client.get("/").status_code == 200
    assert client.get("/favicon.ico").status_code == 204
    assert client.get("/api/health").status_code == 200


def test_dashboard_disabled_only_api(tmp_db_path):
    """include_dashboard=False: «/» и favicon → 404, API работает."""
    app = create_app(db_path=str(tmp_db_path), include_dashboard=False)
    client = app.test_client()
    response = client.get("/")
    assert response.status_code == 404
    assert b"API" in response.data
    assert client.get("/favicon.ico").status_code == 404
    assert client.get("/api/health").status_code == 200


def test_dashboard_setting_from_env(monkeypatch):
    """NCHECK_SERVER_DASHBOARD=0 выключает дашборд через конфигурацию."""
    monkeypatch.setenv("NCHECK_SERVER_DASHBOARD", "0")
    settings_mod.reset_settings()
    try:
        assert settings_mod.get("server.dashboard_enabled") is False
    finally:
        monkeypatch.delenv("NCHECK_SERVER_DASHBOARD")
        settings_mod.reset_settings()
    assert settings_mod.get("server.dashboard_enabled") is True


class _RecordingApp:
    """Заглушка Flask-приложения: run() прерывает сервер, как в privacy-тестах."""

    def run(self, **kwargs):
        raise KeyboardInterrupt()


def _run_serve(monkeypatch, tmp_path, extra_args=(), dashboard_enabled=True):
    """Запуск ``serve`` с заглушками; возвращает kwargs вызова create_app."""
    captured = {}
    overrides = {
        "storage.database": str(tmp_path / "srv.db"),
        "server.host": "127.0.0.1",
        "server.port": 8021,
        "server.auto_scan": False,
        "server.dashboard_enabled": dashboard_enabled,
    }
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)

    def fake_create_app(**kwargs):
        captured.update(kwargs)
        return _RecordingApp()

    monkeypatch.setattr(cli, "create_app", fake_create_app)
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)
    monkeypatch.setattr(
        cli, "NetworkScanScheduler",
        lambda **kwargs: pytest.fail("планировщик не должен создаваться"),
    )
    rc = cli.main(["serve", "--host", "127.0.0.1", "--port", "8021",
                   *extra_args])
    assert rc == 0
    return captured


def test_serve_dashboard_on_by_default(monkeypatch, tmp_path):
    kwargs = _run_serve(monkeypatch, tmp_path)
    assert kwargs["include_dashboard"] is True


def test_serve_no_dashboard_flag(monkeypatch, tmp_path):
    kwargs = _run_serve(monkeypatch, tmp_path, extra_args=["--no-dashboard"])
    assert kwargs["include_dashboard"] is False


def test_serve_dashboard_off_via_config(monkeypatch, tmp_path):
    kwargs = _run_serve(monkeypatch, tmp_path, dashboard_enabled=False)
    assert kwargs["include_dashboard"] is False
