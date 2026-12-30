#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты приватного режима сервера: bind только на loopback по умолчанию.

Проверяют guard в ``ncheck/server/cli.py`` (команда ``serve``) и хелпер
``_is_loopback_host``: не-loopback адрес без явного подтверждения
(``--allow-remote`` или окружение ``NC_ALLOW_REMOTE``) блокирует старт
сервера, чтобы приватный сетевой инвентарь случайно не оказался
доступным в сети.
"""

import pytest

from ncheck.server import cli


def _patch_settings(monkeypatch, tmp_path, **extra):
    """БД во временный файл; остальное — дефолты (как в test_server_cli_ext)."""
    db = str(tmp_path / "server.db")
    overrides = {
        "storage.database": db,
        "server.host": "127.0.0.1",
        "server.port": 8020,
        "server.agent_stale_after_seconds": 300,
        "server.auto_scan": False,
        "server.scan_interval_seconds": 3600,
        "server.report_history_limit": 50,
    }
    overrides.update(extra)
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)
    return db


class _FakeApp:
    """Заглушка Flask-приложения: run() фиксирует kwargs и прерывает сервер."""

    def __init__(self):
        self.run_kwargs = None

    def run(self, **kwargs):
        self.run_kwargs = kwargs
        raise KeyboardInterrupt()


def _mock_serve_deps(monkeypatch, app):
    """create_app → app; планировщик не создаётся; waitress выключен."""
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(
        cli, "NetworkScanScheduler",
        lambda **kwargs: pytest.fail("планировщик не должен создаваться"),
    )
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)


# ---------- _is_loopback_host ----------
@pytest.mark.parametrize("host,expected", [
    ("127.0.0.1", True),
    ("localhost", True),
    ("LOCALHOST", True),
    ("::1", True),
    ("127.5.5.5", True),          # весь 127.0.0.0/8 — loopback
    ("0.0.0.0", False),           # все интерфейсы — не приватный режим
    ("192.168.1.10", False),
    ("10.0.0.1", False),
    ("myserver.local", False),    # имя без явного IP — перестраховка
    ("", False),
    (None, False),
])
def test_is_loopback_host(host, expected):
    assert cli._is_loopback_host(host) is expected


# ---------- guard в serve ----------
def test_serve_blocks_non_loopback_without_allow_remote(
        monkeypatch, tmp_path, capsys):
    """Не-loopback без подтверждения — старт запрещён, код возврата 2."""
    _patch_settings(monkeypatch, tmp_path)
    monkeypatch.setattr(
        cli, "create_app",
        lambda **kwargs: pytest.fail("приложение не должно создаваться"),
    )
    monkeypatch.setattr(
        cli, "NetworkScanScheduler",
        lambda **kwargs: pytest.fail("планировщик не должен создаваться"),
    )

    rc = cli.main(["serve", "--host", "0.0.0.0", "--port", "9001"])

    assert rc == 2
    err = capsys.readouterr().err
    assert "не является loopback" in err
    assert "--allow-remote" in err


def test_serve_allows_non_loopback_with_flag(monkeypatch, tmp_path, capsys):
    """С --allow-remote внешний адрес разрешён, но с явным предупреждением."""
    _patch_settings(monkeypatch, tmp_path)
    app = _FakeApp()
    _mock_serve_deps(monkeypatch, app)

    rc = cli.main(["serve", "--host", "0.0.0.0", "--port", "9001",
                   "--allow-remote"])

    assert rc == 0
    err = capsys.readouterr().err
    assert "не loopback" in err
    assert app.run_kwargs["host"] == "0.0.0.0"


def test_serve_allows_non_loopback_with_env(monkeypatch, tmp_path):
    """Окружение NC_ALLOW_REMOTE=1 — то же подтверждение, что и флаг."""
    _patch_settings(monkeypatch, tmp_path)
    monkeypatch.setenv("NC_ALLOW_REMOTE", "1")
    app = _FakeApp()
    _mock_serve_deps(monkeypatch, app)

    rc = cli.main(["serve", "--host", "192.168.1.50", "--port", "9001"])

    assert rc == 0
    assert app.run_kwargs["host"] == "192.168.1.50"


def test_serve_loopback_ok_silently(monkeypatch, tmp_path, capsys):
    """Loopback-режим по умолчанию: старт без предупреждений о сети."""
    _patch_settings(monkeypatch, tmp_path)
    app = _FakeApp()
    _mock_serve_deps(monkeypatch, app)

    rc = cli.main(["serve", "--host", "127.0.0.1", "--port", "9001"])

    assert rc == 0
    assert app.run_kwargs["host"] == "127.0.0.1"
    err = capsys.readouterr().err
    assert "не loopback" not in err
