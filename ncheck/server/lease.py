#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Аренда планировщика — взаимное исключение процессов (риск R12).

Когда над одной базой работают несколько копий сервера или
планировщика, сканировать должен только один из них. Аренда — строка в
SQLite (таблица ``scheduler_leases``) с владельцем и временем жизни
(``expires_at``):

* перед каждым сканом планировщик пытается захватить или продлить
  аренду;
* если её держит другой процесс с живой (неистёкшей) арендой — тик
  пропускается;
* если процесс умер, аренда истекает по ``expires_at`` и на следующем
  tick захватывает её другой экземпляр.

Таблица создаётся серверной миграцией v4 (``ncheck/server/store.py``)
и ``_ensure_table`` для старых баз без миграции.
"""

import logging
import os
import socket
from datetime import timedelta

from ncheck import db, metrics
from ncheck.timeutil import iso_utc, parse_time, utc_now


logger = logging.getLogger(__name__)

# Имя аренды по умолчанию: на базу — одна аренда «скана».
LEASE_NAME_DEFAULT = "network-scan"


def default_owner():
    """Владелец аренды по умолчанию: имя хоста и id процесса."""
    return f"{socket.gethostname()}:{os.getpid()}"


def _ensure_table(conn):
    """Создаёт таблицу аренд, если её ещё нет (старая база без миграции)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scheduler_leases (
            name TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            heartbeat_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """
    )


def acquire(db_path, owner, name=LEASE_NAME_DEFAULT, ttl_seconds=600.0,
            now=None):
    """Захватывает или продлевает аренду.

    Возвращает True, если аренда захвачена/продлена ``owner`` (или её
    не было), и False, если её держит другой процесс с неистёкшей
    арендой. ``now`` — текущее время UTC; можно передать в тестах.
    """
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds должен быть больше нуля")
    now = now if now is not None else utc_now()
    expires = now + timedelta(seconds=float(ttl_seconds))
    conn = db.get_connection(db_path)
    try:
        _ensure_table(conn)
        # BEGIN IMMEDIATE: проверка «чья аренда» и запись — в одной
        # транзакции, поэтому два процесса не могут захватить аренду
        # одновременно.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT owner, expires_at FROM scheduler_leases WHERE name = ?",
            (name,),
        ).fetchone()
        if row is not None and row["owner"] != owner:
            if parse_time(row["expires_at"]) > now:
                conn.rollback()
                metrics.LEASE_EVENTS.inc(event="skipped")
                logger.debug(
                    "Аренда %r держится %r до %s — не захвачена",
                    name, row["owner"], row["expires_at"])
                return False
        if row is None:
            lease_event = "acquired"
            conn.execute(
                "INSERT INTO scheduler_leases"
                " (name, owner, heartbeat_at, expires_at)"
                " VALUES (?, ?, ?, ?)",
                (name, owner, iso_utc(now), iso_utc(expires)),
            )
        else:
            lease_event = "extended"
            conn.execute(
                "UPDATE scheduler_leases"
                " SET owner = ?, heartbeat_at = ?, expires_at = ?"
                " WHERE name = ?",
                (owner, iso_utc(now), iso_utc(expires), name),
            )
        conn.commit()
        metrics.LEASE_EVENTS.inc(event=lease_event)
        logger.debug("Аренда %r захвачена %r до %s", name, owner,
                     iso_utc(expires))
        return True
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def release(db_path, owner, name=LEASE_NAME_DEFAULT):
    """Снимает аренду, если она принадлежит ``owner``. Best effort."""
    try:
        conn = db.get_connection(db_path)
        try:
            cursor = conn.execute(
                "DELETE FROM scheduler_leases WHERE name = ? AND owner = ?",
                (name, owner),
            )
            conn.commit()
            if cursor.rowcount:
                metrics.LEASE_EVENTS.inc(event="released")
        finally:
            conn.close()
    except Exception:
        # Снять аренду — best effort: при сбое она всё равно истечёт
        # сама по expires_at.
        logger.debug("Не удалось снять аренду %r", name, exc_info=True)


def status(db_path, name=LEASE_NAME_DEFAULT):
    """Текущее состояние аренды для диагностики.

    Возвращает словарь с ``owner``, ``heartbeat_at``, ``expires_at`` и
    ``held`` (аренда не истекла на текущий момент) либо None, если
    строки с таким именем нет.
    """
    conn = db.get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT owner, heartbeat_at, expires_at FROM scheduler_leases"
            " WHERE name = ?",
            (name,),
        ).fetchone()
    except Exception:
        # Нет таблицы (база без миграции v4) — аренды нет.
        logger.debug("Тблица аренд недоступна", exc_info=True)
        return None
    finally:
        conn.close()
    if row is None:
        return None
    return {
        "owner": row["owner"],
        "heartbeat_at": row["heartbeat_at"],
        "expires_at": row["expires_at"],
        "held": parse_time(row["expires_at"]) > utc_now(),
    }
