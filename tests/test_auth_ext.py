#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дополнительное покрытие ``ncheck/server/auth.py``.

Фокус на ветках, которых нет в штатных сценариях: повреждённые даты
в БД, валидация пагинации журнала аудита и отключение retention.
"""

import pytest

from ncheck.server import auth, store


@pytest.fixture
def conn(tmp_db_path):
    """Открытое соединение с инициализированной временной БД."""
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


def test_broken_expiry_makes_key_expired(conn):
    """Некорректный expires_at в БД считается истечением (None)."""
    raw, _ = auth.create_api_key(conn, role="viewer", label="broken-exp")
    conn.execute(
        "UPDATE api_keys SET expires_at = 'не-дата'"
        " WHERE label = 'broken-exp'"
    )
    conn.commit()
    assert auth.authenticate_api_key(conn, raw) is None
    # заведомо валидный ключ с future-сроком продолжает приниматься
    good, _ = auth.create_api_key(conn, role="viewer", label="good",
                                  ttl_days=30)
    assert auth.authenticate_api_key(conn, good) is not None


def test_query_audit_rejects_bad_pagination(conn):
    """query_audit валидирует limit/offset (TypeError и ValueError)."""
    with pytest.raises(ValueError):
        auth.query_audit(conn, limit="abc")
    with pytest.raises(ValueError):
        auth.query_audit(conn, offset=None)
    with pytest.raises(ValueError):
        auth.query_audit(conn, limit=0)
    with pytest.raises(ValueError):
        auth.query_audit(conn, offset=-1)


def test_query_audit_success_shape(conn):
    """Успешный запрос аудита: список словарей и общее число."""
    auth.record_audit(conn, actor="tester", action="unit_test")
    items, total = auth.query_audit(conn, limit=10, offset=0)
    assert total >= 1
    assert items and set(items[0]) >= {"id", "actor", "action"}


def test_prune_audit_disabled_and_cleanup(conn):
    """retention <= 0 отключён; положительный удаляет старые записи."""
    assert auth.prune_audit(conn, None) == 0
    assert auth.prune_audit(conn, 0) == 0
    auth.record_audit(conn, actor="a", action="old",
                      now="2000-01-01T00:00:00+00:00")
    auth.record_audit(conn, actor="a", action="fresh")
    removed = auth.prune_audit(conn, 30, now="2026-01-01T00:00:00+00:00")
    assert removed == 1
    actions = [row["action"] for row in conn.execute(
        "SELECT action FROM audit_log").fetchall()]
    assert "old" not in actions
    assert "fresh" in actions
