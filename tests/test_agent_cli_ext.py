#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ===== ROUND-4 COV-TAILS =====
"""Расширенные тесты CLI агента (``ncheck/agent/cli.py``).

Раунд 4: запасная ветка ``main()`` (строки 121–122) — печать справки
и код возврата 1 для команды, не совпадающей ни с одним известным
значением. Через argparse такой ввод невозможен (subparsers
required=True), поэтому парсер подменяется заглушкой. Сеть, файлы и
внешние команды не затрагиваются.
"""

import types

import pytest

from ncheck.agent import cli


class _StubParser:
    """Заглушка парсера: одна заготовленная команда и протокол справки."""

    def __init__(self, command):
        self._command = command
        self.help_printed = False

    def parse_args(self, argv=None):
        return types.SimpleNamespace(command=self._command)

    def print_help(self):
        self.help_printed = True


@pytest.mark.parametrize("command", ["collectt", "run!", ""])
def test_main_unknown_command_falls_back_to_help(monkeypatch, command):
    """Любая неизвестная команда — справка и возврат 1."""
    stub = _StubParser(command)
    monkeypatch.setattr(cli, "build_parser", lambda: stub)

    assert cli.main(["любой-argv"]) == 1
    assert stub.help_printed
