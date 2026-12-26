#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Общие pytest-фикстуры NetworkCheck.

Фикстуры изолируют тесты от реальных БД и конфигурации (план, раздел 7.3):
вместо ``ncheck.db`` / ``config.toml`` используются временные файлы из
``tmp_path``, поэтому прогон тестов никогда не трогает рабочую базу.
"""

import pytest

from ncheck.server import auth, store
from ncheck.server.app import create_app


@pytest.fixture
def tmp_db_path(tmp_path):
    """Путь к временной SQLite-БД (схема ещё не инициализирована)."""
    return str(tmp_path / "ncheck-test.db")


class _AuthedClient:
    """Обёртка ``test_client``, добавляющая Authorization к каждому запросу.

    Нужна потому, что ``werkzeug.Client`` не принимает общий заголовок
    на все запросы; остальные атрибуты/методы проксируются как есть.
    """

    def __init__(self, client, token):
        self._client = client
        self._headers = {"Authorization": f"Bearer {token}"}

    def _merge(self, kwargs):
        headers = dict(self._headers)
        headers.update(kwargs.pop("headers", None) or {})
        kwargs["headers"] = headers
        return kwargs

    def get(self, *args, **kwargs):
        return self._client.get(*args, **self._merge(kwargs))

    def post(self, *args, **kwargs):
        return self._client.post(*args, **self._merge(kwargs))

    def put(self, *args, **kwargs):
        return self._client.put(*args, **self._merge(kwargs))

    def delete(self, *args, **kwargs):
        return self._client.delete(*args, **self._merge(kwargs))

    def open(self, *args, **kwargs):
        return self._client.open(*args, **self._merge(kwargs))

    def __getattr__(self, name):
        return getattr(self._client, name)


@pytest.fixture
def api_keys(tmp_db_path):
    """Сырые API-ключи viewer/admin для временной БД (этап 4.1).

    Ключи создаются до запуска приложения: ``create_app`` выполняет
    миграции схемы, а ключи нужны уже аутентифицированным запросам.
    """
    store.init_server_db(tmp_db_path)
    conn = store.get_server_connection(tmp_db_path)
    try:
        admin_key, _ = auth.create_api_key(
            conn, role="admin", label="test-admin"
        )
        viewer_key, _ = auth.create_api_key(
            conn, role="viewer", label="test-viewer"
        )
    finally:
        conn.close()
    return {"admin": admin_key, "viewer": viewer_key}


def _make_app(tmp_db_path, auth_required):
    app = create_app(
        db_path=tmp_db_path,
        stale_after_seconds=900,
        history_limit=100,
        auth_required=auth_required,
    )
    app.config.update(TESTING=True)
    return app


@pytest.fixture
def api_client(tmp_db_path, api_keys):
    """Flask ``test_client`` с админским ключом в Authorization.

    ``stale_after_seconds``/``history_limit``/``auth_required`` передаются
    явно, чтобы тесты не зависели от ``config.toml`` на диске
    разработчика. Ключ подставляется через ``environ_base``, поэтому его
    не нужно поминать в каждом запросе.
    """
    app = _make_app(tmp_db_path, auth_required=True)
    return _AuthedClient(app.test_client(), api_keys["admin"])


@pytest.fixture
def viewer_client(tmp_db_path, api_keys):
    """``test_client`` с ключом роли viewer (чтение без экспорта/аудита)."""
    app = _make_app(tmp_db_path, auth_required=True)
    return _AuthedClient(app.test_client(), api_keys["viewer"])


@pytest.fixture
def anon_client(tmp_db_path):
    """``test_client`` без ключа — для проверок 401."""
    app = _make_app(tmp_db_path, auth_required=True)
    return app.test_client()


@pytest.fixture
def open_client(tmp_db_path):
    """``test_client`` при ``server.auth_required = false`` (старая модель)."""
    app = _make_app(tmp_db_path, auth_required=False)
    return app.test_client()
