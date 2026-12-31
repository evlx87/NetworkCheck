#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Хеш-цепочка журнала аудита (пункт плана развития 4.1).

Каждая запись ``audit_log`` хранит хеш предыдущей записи
(``prev_hash``) и собственный хеш (``hash``)::

    hash = SHA256(prev_hash + SEP + created_at + SEP + actor
                  + SEP + action + SEP + details + SEP + ip)

Каноническое представление записи — поля в фиксированном порядке
(``HASH_FIELDS``, совпадает с порядком колонок таблицы), склеенные
единичным разделителем ``SEP = '\\x1f'``: этот символ не может встречаться
в значениях журнала (поля усекаются по длине перед записью), поэтому
разделение канонично и не допускает «склейки» полей. Значения берутся
ровно в том виде, который сохранён в БД (после усечения). ``prev_hash``
первой записи — genesis-константа ``GENESIS_HASH``.

Цепочка позволяет ``ncheck-server audit verify-chain`` детектировать:
подмену полей записи (хеш перестаёт соответствовать содержимому),
удаление записи из середины или из начала (разрыв связности
``prev_hash``), подмену ``prev_hash``.

Retention (``auth.prune_audit``) законно удаляет старые записи: после
удаления цепочка перякоривается (``reanchor_chain``) — хеши всех
оставшихся записей пересчитываются от ``GENESIS_HASH``. Это точка
перезапуска цепочки: хеши существующих записей меняются, но цепочка
остаётся валидной. Миграция схемы v9 добавляет колонки ``prev_hash``/
``hash`` и дозаполняет хеши старых записей (``backfill_audit_chain``).
"""

import hashlib
import logging
import sqlite3

logger = logging.getLogger(__name__)

# Разделитель канонических полей: unit separator U+001F не встречается
# в значениях журнала аудита (поля усекаются по длине перед записью).
FIELD_SEPARATOR = "\x1f"

# Genesis-константа: prev_hash первой записи цепочки.
GENESIS_HASH = "0" * 64

# Канонический порядок полей записи для хеширования (первым идёт
# prev_hash, затем поля в порядке колонок audit_log).
HASH_FIELDS = ("created_at", "actor", "action", "details", "ip")


def canonical_payload(prev_hash, created_at, actor, action, details, ip):
    """Каноническое строковое представление записи для хеширования.

    Порядок склейки задокументирован в ``HASH_FIELDS``; значения
    подставляются как есть (строки, усечённые до записи в БД).
    """
    return FIELD_SEPARATOR.join((
        str(prev_hash or ""),
        str(created_at or ""),
        str(actor or ""),
        str(action or ""),
        str(details or ""),
        str(ip or ""),
    ))


def compute_record_hash(prev_hash, created_at, actor, action, details, ip):
    """SHA256 канонического представления записи (hex, нижний регистр)."""
    payload = canonical_payload(
        prev_hash, created_at, actor, action, details, ip
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _iter_rows(conn):
    return conn.execute(
        """
        SELECT id, created_at, actor, action, details, ip, prev_hash, hash
        FROM audit_log
        ORDER BY id
        """
    ).fetchall()


def _rewrite_chain(conn, rows, only_missing):
    """Пересчитывает цепочку по строкам журнала, возвращает число UPDATE.

    ``only_missing`` — дозаполняет только пустые ``prev_hash``/``hash``
    (бэкфилл старых записей, миграция v9), записи с готовым хешем не
    трогает. Иначе пересчитывает все записи (перякоривание после
    retention-очистки).
    """
    expected_prev = GENESIS_HASH
    updates = []
    for row in rows:
        prev_hash = row["prev_hash"]
        record_hash = row["hash"]
        if only_missing:
            if prev_hash and record_hash:
                expected_prev = record_hash
                continue
            if not prev_hash:
                prev_hash = expected_prev
        else:
            # Перякоривание: prev_hash всегда становится хешем
            # предыдущей оставшейся записи (или genesis у первой).
            prev_hash = expected_prev
        record_hash = compute_record_hash(
            prev_hash, row["created_at"], row["actor"], row["action"],
            row["details"], row["ip"],
        )
        updates.append((prev_hash, record_hash, row["id"]))
        expected_prev = record_hash
    if updates:
        conn.executemany(
            "UPDATE audit_log SET prev_hash = ?, hash = ? WHERE id = ?",
            updates,
        )
    return len(updates)


def backfill_audit_chain(conn):
    """Дозаполняет хеши старых записей без хешей (миграция v9).

    Идемпотентна: записи с готовым хешем не меняются. Первая запись
    получает ``prev_hash = GENESIS_HASH``. Возвращает число записанных
    строк; при отсутствии таблицы ``audit_log`` — 0.
    """
    try:
        rows = _iter_rows(conn)
    except sqlite3.OperationalError:
        # Таблица журнала ещё не создана (схема не применена).
        return 0
    updated = _rewrite_chain(conn, rows, only_missing=True)
    if updated:
        conn.commit()
        logger.info(
            "Цепочка журнала аудита: дозаполнены хеши %s старых записей",
            updated,
        )
    return updated


def reanchor_chain(conn):
    """Перякоривает цепочку после законного удаления записей (retention).

    Пересчитывает ``prev_hash``/``hash`` всех оставшихся записей от
    ``GENESIS_HASH``, чтобы ``verify_chain`` не сообщал о разрыве в
    начале журнала после ``prune_audit``. Возвращает число обновлённых
    записей.
    """
    rows = _iter_rows(conn)
    updated = _rewrite_chain(conn, rows, only_missing=False)
    if updated:
        conn.commit()
    return updated


def verify_chain(conn):
    """Проверяет целостность хеш-цепочки журнала аудита.

    Возвращает ``(ok, problems)``: ``ok`` — True, если цепочка валидна
    (пустой журнал считается валидным); ``problems`` — список словарей
    ``{'id': id_записи, 'reason': описание}`` по каждому нарушению:

    - запись без хеша (старая запись, цепочка не заполнена);
    - ``prev_hash`` не совпадает с хешем предыдущей записи — запись
      удалена из начала/середины журнала или подменён ``prev_hash``;
    - ``hash`` не соответствует содержимому записи — подмена полей.
    """
    try:
        rows = _iter_rows(conn)
    except sqlite3.OperationalError:
        return True, []
    problems = []
    expected_prev = GENESIS_HASH
    for row in rows:
        reasons = []
        stored_prev = row["prev_hash"] or ""
        stored_hash = row["hash"]
        if not stored_hash:
            reasons.append("запись без хеша (старая запись)")
        else:
            if stored_prev != expected_prev:
                reasons.append(
                    "разрыв цепочки: prev_hash не совпадает с хешем"
                    " предыдущей записи (запись удалена или подменён"
                    " prev_hash)"
                )
            computed = compute_record_hash(
                stored_prev, row["created_at"], row["actor"],
                row["action"], row["details"], row["ip"],
            )
            if computed != stored_hash:
                reasons.append(
                    "подмена полей записи: хеш не соответствует"
                    " содержимому"
                )
        problems.extend(
            {"id": row["id"], "reason": reason} for reason in reasons
        )
        if stored_hash:
            expected_prev = stored_hash
    return not problems, problems
