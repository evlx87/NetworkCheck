#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Общие pytest-фикстуры NetworkCheck.

Фикстуры изолируют тесты от реальных БД и конфигурации (план, раздел 7.3):
вместо ``ncheck.db`` / ``config.toml`` используются временные файлы из
``tmp_path``, поэтому прогон тестов никогда не трогает рабочую базу.
"""

import pytest

from ncheck.server.app import create_app


@pytest.fixture
def tmp_db_path(tmp_path):
    """Путь к временной SQLite-БД (схема ещё не инициализирована)."""
    return str(tmp_path / "ncheck-test.db")


@pytest.fixture
def api_client(tmp_db_path):
    """Flask ``test_client`` с временной БД и явными лимитами.

    ``stale_after_seconds``/``history_limit`` передаются явно, чтобы тесты
    не зависели от ``config.toml`` на диске разработчика.
    """
    app = create_app(
        db_path=tmp_db_path,
        stale_after_seconds=900,
        history_limit=100,
    )
    app.config.update(TESTING=True)
    return app.test_client()
