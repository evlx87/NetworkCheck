#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты точек входа пакетов (модули ``__main__``).

Покрывают ``ncheck/__main__.py``, ``ncheck/agent/__main__.py`` и
``ncheck/server/__main__.py`` через ``runpy.run_module(...,
run_name="__main__")``. Точка входа подменяется до запуска: ``cli.main``
заменён фейком, возвращающим 0, поэтому реальной сети/сервера нет.
Все три модуля вызывают ``sys.exit(main())`` — ожидаем ``SystemExit``
с кодом 0.
"""

import runpy

import pytest

from ncheck import cli as ncheck_cli


def test_ncheck_main_module_exits_with_cli_code(monkeypatch):
    """``python -m ncheck``: ``sys.exit(main())`` при успехе — код 0."""
    calls = []

    def fake_main():
        calls.append(True)
        return 0

    monkeypatch.setattr(ncheck_cli, "main", fake_main)

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("ncheck", run_name="__main__")

    assert calls == [True]
    assert excinfo.value.code == 0


def test_agent_main_module_exits_with_cli_code(monkeypatch):
    """``python -m ncheck.agent``: ``sys.exit(main())`` при успехе — код 0."""
    calls = []

    def fake_main():
        calls.append(True)
        return 0

    monkeypatch.setattr("ncheck.agent.cli.main", fake_main)

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("ncheck.agent", run_name="__main__")

    assert calls == [True]
    assert excinfo.value.code == 0


def test_server_main_module_exits_with_cli_code(monkeypatch):
    """``python -m ncheck.server``: ``sys.exit(main())`` при успехе — код 0."""
    calls = []

    def fake_main():
        calls.append(True)
        return 0

    monkeypatch.setattr("ncheck.server.cli.main", fake_main)

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("ncheck.server", run_name="__main__")

    assert calls == [True]
    assert excinfo.value.code == 0
