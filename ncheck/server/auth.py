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

Токен агента (``agnt_``) живёт отдельным контуром
(``store.authenticate_agent``) и здесь не проверяются.
"""

import hashlib
import json
import logging
import secrets
from datetime import timedelta

from ncheck import audit_chain, db
from ncheck.timeutil import iso_utc, parse_time, utc_now


logger = logging.getLogger(__name__)

# Пункт 4.4: порог предупреждения об истечении API-ключа, дни. Ключ с
# TTL, который истекает в пределах этого срока, даёт событие
# API_KEY_EXPIRING в очереди уведомлений (дедупликация —
# notifications.dedup_window_hours, по умолчанию одно на ключ в сутки).
API_KEY_EXPIRY_WARN_DAYS = 7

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


def key_row_active(conn, key_id, now=None):
    """Строка ключа по id, если ключ активен (не отозван, не истёк).

    Используется серверными сессиями дашборда (пункт 4.8): сессия
    хранит только id ключа, а его актуальное состояние проверяется в
    БД при каждом запросе — отзыв или истечение ключа немедленно
    делает сессию недействительной. Возвращает строку ``api_keys``
    или None.
    """
    row = conn.execute(
        "SELECT * FROM api_keys WHERE id = ?", (int(key_id),)
    ).fetchone()
    if row is None:
        return None
    now_dt = parse_time(now) if now is not None else utc_now()
    if row["revoked_at"]:
        return None
    if row["expires_at"]:
        try:
            if parse_time(row["expires_at"]) <= now_dt:
                return None
        except (TypeError, ValueError, OverflowError):
            return None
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


def api_key_days_left(expires_at, now=None):
    """Полных дней до истечения ключа (округление вниз); None — без срока.

    Отрицательное значение означает, что ключ уже истёк. Ошибочная метка
    ``expires_at`` трактуется как отсутствие срока (None): битая метка не
    должна ронять список ключей.
    """
    if not expires_at:
        return None
    try:
        expires_dt = parse_time(expires_at)
    except (TypeError, ValueError, OverflowError):
        return None
    now_dt = parse_time(now) if now is not None else utc_now()
    return int((expires_dt - now_dt).total_seconds() // 86400)


def list_api_keys(conn, now=None):
    """Список ключей без хешей (для CLI и дашборда).

    Каждый словарь дополнен полем ``expires_in_days`` (пункт 4.4): число
    дней до истечения срока (для истёкших ключей — отрицательное); у
    бессрочных ключей и ключей с битой меткой — ``None``.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    rows = conn.execute(
        """
        SELECT id, label, role, created_at, expires_at, revoked_at,
               last_used_at
        FROM api_keys
        ORDER BY id
        """
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["expires_in_days"] = api_key_days_left(
            item.get("expires_at"), now=now_dt
        )
        result.append(item)
    return result


def list_expiring_api_keys(conn, warn_days=API_KEY_EXPIRY_WARN_DAYS,
                           now=None):
    """Активные ключи с истекающим сроком (пункт 4.4).

    Возвращает строки ``list_api_keys`` (с ``expires_in_days``) у которых
    срок истечения в пределах ``warn_days`` дней. Отозванные и бессрочные
    ключи не включаются; уже истёкшие тоже (они и так отклоняются
    аутентификацией).
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    expiring = []
    for key in list_api_keys(conn, now=now_dt):
        if key.get("revoked_at"):
            continue
        days_left = key.get("expires_in_days")
        if days_left is None or days_left < 0 or days_left > int(warn_days):
            continue
        expiring.append(key)
    return expiring


def record_expiring_api_key_events(conn=None, db_path=None,
                                   warn_days=API_KEY_EXPIRY_WARN_DAYS,
                                   now=None, dedup_hours=None):
    """Фиксирует события API_KEY_EXPIRING для ключей с истекающим сроком.

    Для каждого активного ключа с TTL, истекающего в пределах
    ``warn_days`` дней, пишет событие в таблицу ``events``. В поле ``ip``
    — служебный идентификатор ключа ``api-key:<id>``: дедупликация
    ``db.record_event`` не даёт одному ключу плодить события чаще, чем
    раз в ``dedup_window_hours`` (по умолчанию 24 часа — одно
    уведомление на ключ в сутки). Сырой токен и его хеш в событие не
    попадают: только метка/идентификатор, роль, срок и остаток дней.
    Возвращает число новых записанных событий.
    """
    own_conn = conn is None
    if own_conn:
        conn = db.get_connection(db_path)
    try:
        recorded = 0
        for key in list_expiring_api_keys(conn, warn_days=warn_days,
                                          now=now):
            event_id = db.record_event(
                conn, "API_KEY_EXPIRING",
                ip=f"api-key:{key['id']}",
                details=json.dumps(
                    {
                        "key_id": key["id"],
                        "label": key.get("label") or "",
                        "role": key.get("role") or "",
                        "expires_at": key.get("expires_at") or "",
                        "days_left": key.get("expires_in_days"),
                    },
                    ensure_ascii=False,
                ),
                dedup_hours=dedup_hours,
            )
            if event_id is None:
                continue
            recorded += 1
            logger.info(
                "Предупреждение об истечении API-ключа: id=%s "
                "(метка=%s), действует до %s, осталось %s дн.",
                key["id"], key.get("label") or "—",
                key.get("expires_at") or "—", key.get("expires_in_days"),
            )
        if recorded:
            conn.commit()
        return recorded
    finally:
        if own_conn:
            conn.close()


def record_audit(conn, actor, action, details="", ip="", now=None):
    """Пишет запись журнала аудита (пункт 4.1: хеш-цепочка).

    Ошибки журнала не должны ломать основной запрос: вызывающий код
    оборачивает вызов в try/except. Каждая запись хранит prev_hash
    (хеш предыдущей записи; у первой — genesis-константа) и hash —
    каноническое представление задокументировано в ncheck/audit_chain.py.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    values = (
        iso_utc(now_dt),
        str(actor or "")[:128],
        str(action or "")[:64],
        str(details or "")[:512],
        str(ip or "")[:64],
    )
    own_transaction = not conn.in_transaction
    if own_transaction:
        # BEGIN IMMEDIATE сериализует пару «чтение хвоста цепочки —
        # запись записи» между процессами: две копии сервера над одной
        # БД не могут получить один и тот же prev_hash.
        conn.execute("BEGIN IMMEDIATE")
    try:
        tail = conn.execute(
            "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = (
            tail["hash"]
            if tail is not None and tail["hash"]
            else audit_chain.GENESIS_HASH
        )
        record_hash = audit_chain.compute_record_hash(prev_hash, *values)
        conn.execute(
            """
            INSERT INTO audit_log (
                created_at, actor, action, details, ip, prev_hash, hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (*values, prev_hash, record_hash),
        )
        conn.commit()
    except Exception:
        if own_transaction and conn.in_transaction:
            conn.rollback()
        raise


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
    removed = cur.rowcount or 0
    if removed:
        # Retention законно удаляет старые записи: перякориваем хеш-
        # цепочку (пункт 4.1), чтобы verify-chain не сообщал о разрыве
        # в начале журнала.
        audit_chain.reanchor_chain(conn)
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
