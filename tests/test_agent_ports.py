#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты раздельных портов сервера (агентский контур на отдельном слуше).

Контур: WSGI-фильтр ``make_agents_only_app`` (матрица пропуска/отказа
путей и интеграция с реальным Flask-приложением), диагностика
``_check_port_free``, валидация аргументов ``serve --agents-port`` и
дефолт конфигурации ``server.agents_port``. Сокеты — только локальная
диагностика привязки port-free/port-busy.
"""

import json
import socket

import pytest
from werkzeug.test import EnvironBuilder

from ncheck import settings
from ncheck.server import cli
from ncheck.server.app import (
    AGENT_PATH_PREFIX,
    create_app,
    make_agents_only_app,
)


def _call(wsgi_app, path, method="GET"):
    """Вызывает WSGI-приложение напрямую; возвращает (status, тело)."""
    builder = EnvironBuilder(path=path, method=method)
    environ = builder.get_environ()
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = dict(headers)

    body = b"".join(wsgi_app(environ, start_response))
    return captured.get("status", ""), body


class TestAgentsOnlyFilter:
    def test_denies_non_agent_paths(self):
        sentinel_calls = []

        def sentinel_app(environ, start_response):
            sentinel_calls.append(environ.get("PATH_INFO"))
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"SENTINEL"]

        wrapped = make_agents_only_app(sentinel_app)
        for path in ("/", "/index.html", "/api/health", "/api/devices",
                     "/api/agent-builds", "/api/v1/agent-builds",
                     "/api/v1/agents", "/api/v1/agentsX/config",
                     "/dashboard"):
            status, body = _call(wrapped, path)
            assert status.startswith("404"), path
            data = json.loads(body)
            assert "агентском порте" in data["error"], path
        assert sentinel_calls == []

    def test_allows_agent_prefix_with_query(self):
        def sentinel_app(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"SENTINEL"]

        wrapped = make_agents_only_app(sentinel_app)
        status, body = _call(
            wrapped, AGENT_PATH_PREFIX + "config?verbose=1")
        assert status.startswith("200")
        assert body == b"SENTINEL"

    def test_real_app_delegation(self, tmp_db_path):
        """Агентские маршруты доходят до Flask; чужие отсекаются фильтром."""
        app = create_app(db_path=tmp_db_path, auth_required=True)
        app.config.update(TESTING=True)
        wrapped = make_agents_only_app(app)
        status, body = _call(wrapped, AGENT_PATH_PREFIX + "config")
        assert status.startswith("401")
        assert json.loads(body)["error"]
        status, _body = _call(wrapped, "/api/devices")
        assert status.startswith("404")


class TestCheckPortFree:
    def test_busy_then_free(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        try:
            reason = cli._check_port_free("127.0.0.1", port)
            assert reason, "занятый порт обязан сообщаться"
        finally:
            sock.close()
        assert cli._check_port_free("127.0.0.1", port) is None

    def test_free_ephemeral_port(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        assert cli._check_port_free("127.0.0.1", port) is None

    def test_ipv6_family_branch(self):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.bind(("::1", 0))
        port = sock.getsockname()[1]
        sock.close()
        assert cli._check_port_free("::1", port) is None


class TestServeValidation:
    @pytest.fixture(autouse=True)
    def _allow_remote_env(self, monkeypatch):
        # Guard приватности пропускается любым адресом: проверяем именно
        # валидацию портов, а не выбор адреса.
        monkeypatch.setenv("NC_ALLOW_REMOTE", "1")

    def _exit_code(self, argv):
        with pytest.raises(SystemExit) as exc_info:
            cli.main(argv)
        return exc_info.value.code

    def test_same_ports_rejected(self):
        assert self._exit_code(
            ["serve", "--port", "8080", "--agents-port", "8080"]) == 2

    def test_out_of_range_rejected(self):
        assert self._exit_code(
            ["serve", "--port", "8080", "--agents-port", "70000"]) == 2

    def test_negative_rejected(self):
        assert self._exit_code(
            ["serve", "--port", "8080", "--agents-port", "-1"]) == 2


class TestConfigDefault:
    def test_agents_port_default_zero(self):
        assert settings.DEFAULT_CONFIG["server"]["agents_port"] == 0
