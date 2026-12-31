#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты, убивающие выживших мутантов ``ncheck/server/auth.py``.

Мутационное тестирование (план развития, п. 5.5; см.
docs/mutation-testing.md): smoke-прогон mutmut 3.x нашёл выживших
мутантов, которые не являются эквивалентными или лог-шумом. Каждый тест
здесь закрывает свой класс мутантов:

- нестрочевой ключ при аутентификации (мутация ``or`` → ``and``);
- граничный момент истечения ключа ``expires_at == now`` (``<=`` → ``<``);
- валидация пагинации ``query_audit`` и её сообщения (границы ``limit``,
  текст ValueError);
- дефолтный ``limit`` и жёсткий кап ``query_audit`` (100 / 1000);
- учёт явного ``now`` при отзыве ключа и состав записи аудита
  (actor/action/details);
- границы ``prune_audit`` (retention 0/1 день, учёт ``now``) и контракт
  ``record_audit`` (пустые значения, обрезка полей, ip).
"""

import pytest

from ncheck.server import auth, store
from ncheck.timeutil import iso_utc, parse_time


@pytest.fixture
def conn(tmp_db_path):
    """Открытое соединение с инициализированной временной БД."""
    store.init_server_db(tmp_db_path)
    connection = store.get_server_connection(tmp_db_path)
    yield connection
    connection.close()


class TestAuthenticateEdgeCases:

    def test_non_string_key_returns_none(self, conn):
        """Нестрочевой ключ — это None, а не AttributeError."""
        for bad in (None, b"nk_key", 123, ["nk_key"]):
            assert auth.authenticate_api_key(conn, bad) is None, bad

    def test_key_expiring_exactly_now_is_rejected(self, conn):
        """Граница: expires_at == now — ключ уже истёк (``<=``, не ``<``)."""
        now0 = "2026-01-01T00:00:00+00:00"
        raw, expires_at = auth.create_api_key(
            conn, role="viewer", label="boundary", ttl_days=1, now=now0
        )
        assert expires_at == "2026-01-02T00:00:00+00:00"
        # За день до истечения ключ действует.
        assert auth.authenticate_api_key(conn, raw, now=now0) is not None
        # Ровно в момент истечения — уже нет.
        assert auth.authenticate_api_key(conn, raw, now=expires_at) is None


class TestQueryAuditPagination:

    def test_limit_one_is_valid(self, conn):
        """limit=1 — валидное значение (граница ``limit < 1``)."""
        auth.create_api_key(conn, role="viewer", label="one")
        items, total = auth.query_audit(conn, limit=1, offset=0)
        assert len(items) == 1
        assert total == 1

    def test_default_limit_and_hard_cap(self, conn):
        """Дефолтный limit=100 и жёсткий кап 1000 записей."""
        rows = [
            ("2026-01-01T00:00:00+00:00", "cli", "bulk", "", "")
            for _ in range(1001)
        ]
        conn.executemany(
            "INSERT INTO audit_log (created_at, actor, action, details, ip)"
            " VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
        items, total = auth.query_audit(conn)
        assert total == 1001
        assert len(items) == 100  # дефолтный limit
        items, _ = auth.query_audit(conn, limit=1500)
        assert len(items) == 1000  # жёсткий кап

    def test_validation_messages(self, conn):
        """Сообщения валидации пагинации — часть контракта ошибки."""
        with pytest.raises(
            ValueError, match=r"^limit и offset должны быть целыми числами$"
        ):
            auth.query_audit(conn, limit="abc")
        with pytest.raises(
            ValueError, match=r"^limit должен быть не меньше 1$"
        ):
            auth.query_audit(conn, limit=0)
        with pytest.raises(
            ValueError, match=r"^offset не может быть отрицательным$"
        ):
            auth.query_audit(conn, offset=-1)


class TestCreateApiKeyAuditTrail:

    def test_create_api_key_audit_trail(self, conn):
        """Выпуск ключа пишет полную запись аудита; метка обрезается до 128."""
        auth.create_api_key(conn, role="admin", label="lbl")
        entry = dict(conn.execute(
            "SELECT * FROM audit_log WHERE action = 'api_key_created'"
        ).fetchone())
        assert entry["actor"] == "cli"
        assert entry["details"] == "role=admin label=lbl"
        # Метка длиннее 128 символов обрезается и в БД, и в журнале аудита.
        auth.create_api_key(conn, role="viewer", label="л" * 200)
        row = conn.execute(
            "SELECT label FROM api_keys ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row["label"] == "л" * 128
        entry = dict(conn.execute(
            "SELECT details FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone())
        assert entry["details"] == f"role=viewer label={'л' * 128}"

    def test_empty_label_stored_empty(self, conn):
        """Пустая метка хранится пустой строкой и в аудите (не заглушкой)."""
        auth.create_api_key(conn, role="viewer")
        row = conn.execute(
            "SELECT label FROM api_keys ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row["label"] == ""
        entry = dict(conn.execute(
            "SELECT details FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone())
        assert entry["details"] == "role=viewer label="

    def test_validation_error_messages(self, conn):
        """Сообщения AuthError — часть контракта (их видит CLI/администратор)."""
        with pytest.raises(
            auth.AuthError,
            match=r"^Роль должна быть одной из: viewer, operator, admin$",
        ):
            auth.create_api_key(conn, role="superuser")
        with pytest.raises(
            auth.AuthError,
            match=r"^ttl_days должен быть больше нуля$",
        ):
            auth.create_api_key(conn, role="viewer", ttl_days=0)


class TestRevokeAuditTrail:

    def test_revoke_with_explicit_now_and_audit_row(self, conn):
        """Отзыв с явным ``now`` пишет точную метку и полную запись аудита."""
        raw, _ = auth.create_api_key(conn, role="viewer", label="to-revoke")
        keys = auth.list_api_keys(conn)
        key_id = next(k["id"] for k in keys if k["label"] == "to-revoke")
        now = "2026-06-01T12:00:00+00:00"
        assert auth.revoke_api_key(conn, key_id, now=now) is True
        row = conn.execute(
            "SELECT revoked_at FROM api_keys WHERE id = ?", (key_id,)
        ).fetchone()
        assert row["revoked_at"] == iso_utc(parse_time(now))
        audit = conn.execute(
            "SELECT * FROM audit_log WHERE action = 'api_key_revoked'"
        ).fetchall()
        assert len(audit) == 1
        entry = dict(audit[0])
        assert entry["actor"] == "cli"
        assert entry["details"] == f"id={key_id}"
        # Отозванный ключ больше не проходит аутентификацию.
        assert auth.authenticate_api_key(conn, raw) is None


class TestPruneAuditBoundaries:

    def test_zero_retention_deletes_nothing(self, conn):
        """retention_days=0/None — очистка отключена: старые записи остаются."""
        conn.execute(
            "INSERT INTO audit_log (created_at, actor, action, details, ip)"
            " VALUES ('2020-01-01T00:00:00+00:00', 'cli', 'old', '', '')"
        )
        conn.commit()
        assert auth.prune_audit(conn, 0) == 0
        assert auth.prune_audit(conn, None) == 0
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM audit_log"
        ).fetchone()["n"]
        assert count == 1

    def test_retention_with_explicit_now(self, conn):
        """retention_days и явный now: удаляются только записи старше срока.

        Покрывает границу ``retention_days <= 0`` (1 день — уже очистка) и
        учёт параметра ``now`` (cutoff считается от него, а не от текущего
        времени).
        """
        conn.executemany(
            "INSERT INTO audit_log (created_at, actor, action, details, ip)"
            " VALUES (?, 'cli', 'a', '', '')",
            [
                ("2026-05-01T00:00:00+00:00",),
                ("2026-05-20T00:00:00+00:00",),
            ],
        )
        conn.commit()
        now = "2026-06-01T00:00:00+00:00"
        # 2026-05-01 старше 30 дней — удаляется; 2026-05-20 — остаётся.
        assert auth.prune_audit(conn, 30, now=now) == 1
        left = [
            row["created_at"]
            for row in conn.execute(
                "SELECT created_at FROM audit_log"
            ).fetchall()
        ]
        assert left == ["2026-05-20T00:00:00+00:00"]
        # Граница: retention_days=1 — уже очистка (не отключена).
        assert auth.prune_audit(conn, 1, now=now) == 1


class TestRecordAuditContract:

    def test_empty_and_none_fields_are_empty_strings(self, conn):
        """Пустые и None-поля записываются пустыми строками."""
        # Значения по умолчанию details/ip — пустые строки.
        auth.record_audit(conn, actor="a", action="b")
        entry = dict(conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone())
        assert entry["details"] == ""
        assert entry["ip"] == ""
        # None-поля — те же пустые строки (не "None" и не заглушки).
        auth.record_audit(conn, actor=None, action=None,
                          details=None, ip=None)
        entry = dict(conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone())
        assert entry["actor"] == ""
        assert entry["action"] == ""
        assert entry["details"] == ""
        assert entry["ip"] == ""

    def test_fields_are_truncated(self, conn):
        """Поля обрезаются до контрактных длин (128/64/512/64 символов)."""
        auth.record_audit(
            conn,
            actor="а" * 200,
            action="b" * 100,
            details="c" * 600,
            ip="1" * 100,
        )
        entry = dict(conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone())
        assert len(entry["actor"]) == 128
        assert len(entry["action"]) == 64
        assert len(entry["details"]) == 512
        assert len(entry["ip"]) == 64
