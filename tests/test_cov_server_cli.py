#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Целевое покрытие веток ошибок ``ncheck/server/cli.py::main``.

170–171: ``_server_log_file`` бросает OSError → ``log_file = None``,
запуск продолжается. 174–176: первый ``configure_logging`` с log_file
падает с OSError → повторный вызов без log_file. БД не пишется:
``store`` подменён заглушкой, ``configure_logging`` — записывающей
функцией; сеть не используется, тесты детерминированны.
"""

import logging

import ncheck.server.cli as scli


class _StubStore:
    """Заглушка модуля ``store``: ``init_server_db`` ничего не создаёт."""

    def init_server_db(self, *args, **kwargs):
        return None


def test_main_server_log_file_oserror_keeps_running(monkeypatch):
    """OSError из _server_log_file → log_file=None (170–171)."""
    calls = []

    def raiser():
        raise OSError("каталог логов недоступен")

    def recorder(level=None, log_file=None):
        calls.append({"level": level, "log_file": log_file})

    monkeypatch.setattr(scli, "_server_log_file", raiser)
    monkeypatch.setattr(scli, "configure_logging", recorder)
    monkeypatch.setattr(scli, "store", _StubStore())

    assert scli.main(["init-db"]) == 0
    assert calls == [{"level": logging.INFO, "log_file": None}]


def test_main_configure_logging_oserror_falls_back(monkeypatch):
    """Первый configure_logging с log_file падает → второй без log_file."""
    calls = []

    def recorder(*args, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise OSError("лог-файл не открылся")

    monkeypatch.setattr(
        scli, "_server_log_file", lambda: "/var/log/ncheck-fake/server.log"
    )
    monkeypatch.setattr(scli, "configure_logging", recorder)
    monkeypatch.setattr(scli, "store", _StubStore())

    assert scli.main(["init-db"]) == 0
    assert len(calls) == 2
    assert calls[0] == {
        "level": logging.INFO,
        "log_file": "/var/log/ncheck-fake/server.log",
    }
    assert calls[1] == {"level": logging.INFO}
