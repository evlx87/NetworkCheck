#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Аутентификация API, роли RBAC и журнал аудита (этап 4.1, риск R26).

Модель доступа:
- API-ключи выпускаются администратором через CLI (`ncheck-server key`),
  в БД хранится только SHA-256-хеш сырого ключа (как у токенов агентов);
- роли: ``viewer`` < ``operator`` < ``admin`` (упорядоченные уровни);
- каждый запрос к защищённым /api/* обязан нести
  ``Authorization: Bearer <ключ>``; без ключа — 401, с недостаточной
  ролью — 403;
- значимые действия (выпуск/отзыв ключей, неудачная аутентификация)
  пишутся в таблицу ``audit_log``.

Токены агентов (``agnt_``/``enr_``) живут отдельным контуром
(``store.enroll_agent``/``authenticate_agent``) и здесь не проверяются.
"""

import hashlib
import logging
import secrets
from datetime import timedelta

from ncheck.timeutil import iso_utc, parse_time, utc_now


logger = logging.getLogger(__name__)

# Упорядоченные уровни ролей: чем больше число, тем шире доступ.
ROLE_LEVELS = {
    "viewer": 1,
    "operator": 2,
    "admin": 3,
}

ROLES = tuple(ROLE_LEVELS)

# Префикс сырого API-ключа (видимая часть, хеш в БД).
API_KEY_PREFIX = "nk_"

# Схема этапа 4.1: серверная миграция v2 (таблицы ключей и аудита).
AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'viewer',
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_api_keys_role
    ON api_keys(role);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created
    ON audit_log(created_at DESC);
"""


class AuthError(ValueError):
    """Ключ отсутствует, истёк, отозван или принадлежит неизвестной роли."""


def _key_hash(raw_key):
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def role_at_least(role, required):
    """True, если роль ``role`` не ниже ``required``; неизвестная роль — False."""
    level = ROLE_LEVELS.get(str(role or ""))
    needed = ROLE_LEVELS.get(str(required or ""))
    if level is None or needed is None:
        return False
    return level >= needed


def create_api_key(conn, role="viewer", label="", ttl_days=None, now=None):
    """Выпускает API-ключ. Возвращает (сырой_ключ, expires_at или None).

    Сырой ключ не сохраняется и показывается один раз. ``ttl_days`` —
    срок жизни в днях (None — бессрочный ключ).
    """
    if role not in ROLE_LEVELS:
        logger.warning("Выпуск API-ключа отклонён: неизвестная роль %r", role)
        raise AuthError(
            f"Роль должна быть одной из: {', '.join(ROLES)}"
        )
    now_dt = parse_time(now) if now is not None else utc_now()
    expires_at = None
    if ttl_days is not None:
        if ttl_days <= 0:
            raise AuthError("ttl_days должен быть больше нуля")
        expires_at = iso_utc(now_dt + timedelta(days=int(ttl_days)))

    raw_key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    cur = conn.execute(
        """
        INSERT INTO api_keys (
            key_hash, label, role, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            _key_hash(raw_key),
            str(label or "").strip()[:128],
            role,
            iso_utc(now_dt),
            expires_at,
        ),
    )
    conn.commit()
    logger.info(
        "Выпущен API-ключ: id=%s, роль=%s, метка=%s, действует до=%s",
        cur.lastrowid, role, str(label or "").strip()[:128] or "—",
        expires_at or "бессрочно",
    )
    record_audit(
        conn,
        actor="cli",
        action="api_key_created",
        details=f"role={role} label={str(label or '').strip()[:128]}",
    )
    return raw_key, expires_at


def authenticate_api_key(conn, raw_key, now=None):
    """Проверяет сырой ключ; возвращает строку api_keys или None.

    None для пустого/неизвестного ключа, истёкшего и отозванного.
    Успешная проверка обновляет ``last_used_at``.
    """
    if not isinstance(raw_key, str) or not raw_key.strip():
        logger.debug("Аутентификация отклонена: ключ не передан")
        return None
    row = conn.execute(
        "SELECT * FROM api_keys WHERE key_hash = ?",
        (_key_hash(raw_key.strip()),),
    ).fetchone()
    if row is None:
        logger.warning("Аутентификация отклонена: неизвестный API-ключ")
        return None
    now_dt = parse_time(now) if now is not None else utc_now()
    if row["revoked_at"]:
        logger.warning(
            "Аутентификация отклонена: отозванный API-ключ id=%s "
            "(метка=%s)", row["id"], row["label"] or "—",
        )
        return None
    if row["expires_at"]:
        try:
            if parse_time(row["expires_at"]) <= now_dt:
                logger.warning(
                    "Аутентификация отклонена: истёкший API-ключ id=%s "
                    "(срок до %s)", row["id"], row["expires_at"],
                )
                return None
        except (TypeError, ValueError):
            logger.warning(
                "Аутентификация отклонена: некорректный срок действия "
                "API-ключа id=%s (%r)", row["id"], row["expires_at"],
            )
            return None
    conn.execute(
        "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
        (iso_utc(now_dt), row["id"]),
    )
    conn.commit()
    logger.debug(
        "API-ключ принят: id=%s, роль=%s, метка=%s",
        row["id"], row["role"], row["label"] or "—",
    )
    return row


def revoke_api_key(conn, key_id, now=None):
    """Отзывает ключ по id. True, если ключ найден и не был отозван ранее."""
    now_dt = parse_time(now) if now is not None else utc_now()
    cur = conn.execute(
        """
        UPDATE api_keys SET revoked_at = ?
        WHERE id = ? AND revoked_at IS NULL
        """,
        (iso_utc(now_dt), int(key_id)),
    )
    conn.commit()
    if cur.rowcount == 1:
        logger.info("Отозван API-ключ: id=%s", int(key_id))
        record_audit(conn, actor="cli", action="api_key_revoked",
                     details=f"id={int(key_id)}")
        return True
    logger.warning("Отзыв API-ключа: id=%s не найден или уже отозван",
                   int(key_id))
    return False


def list_api_keys(conn):
    """Список ключей без хешей (для CLI и дашборда)."""
    rows = conn.execute(
        """
        SELECT id, label, role, created_at, expires_at, revoked_at,
               last_used_at
        FROM api_keys
        ORDER BY id
        """
    ).fetchall()
    return [dict(row) for row in rows]


def record_audit(conn, actor, action, details="", ip="", now=None):
    """Пишет запись журнала аудита. Ошибки журнала не должны ломать
    основной запрос: вызывающий код оборачивает вызов в try/except.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    conn.execute(
        """
        INSERT INTO audit_log (created_at, actor, action, details, ip)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            iso_utc(now_dt),
            str(actor or "")[:128],
            str(action or "")[:64],
            str(details or "")[:512],
            str(ip or "")[:64],
        ),
    )
    conn.commit()


def prune_audit(conn, retention_days, now=None):
    """Удаляет записи аудит-журнала старше ``retention_days`` дней.

    ``retention_days <= 0`` — очистка отключена (журнал растёт навсегда).
    Возвращает число удалённых записей.
    """
    if retention_days is None or int(retention_days) <= 0:
        return 0
    now_dt = parse_time(now) if now is not None else utc_now()
    cutoff = iso_utc(now_dt - timedelta(days=int(retention_days)))
    cur = conn.execute(
        "DELETE FROM audit_log WHERE created_at < ?", (cutoff,)
    )
    conn.commit()
    logger.info(
        "Очистка журнала аудита: удалено %s записей старше %s дней",
        cur.rowcount, int(retention_days),
    )
    return cur.rowcount


def query_audit(conn, limit=100, offset=0):
    """Записи аудита с пагинацией (только admin). Возвращает (items, total)."""
    try:
        limit = int(limit)
        offset = int(offset)
    except (TypeError, ValueError):
        raise ValueError("limit и offset должны быть целыми числами")
    if limit < 1:
        raise ValueError("limit должен быть не меньше 1")
    if offset < 0:
        raise ValueError("offset не может быть отрицательным")
    total = conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
    rows = conn.execute(
        """
        SELECT id, created_at, actor, action, details, ip
        FROM audit_log
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        (min(limit, 1000), offset),
    ).fetchall()
    return [dict(row) for row in rows], int(total)
