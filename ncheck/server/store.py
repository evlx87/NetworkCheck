#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Хранилище централизованного режима: агенты, токены и их отчёты.

Серверные таблицы версионируются отдельно от клиентской схемы: их
версия хранится в schema_meta (ключ 'server'), а не в PRAGMA
user_version, общей для всего файла базы.
"""

import hashlib
import json
import logging
import os
import secrets
import shutil
import time
from datetime import timedelta

from ncheck import __version__, audit_chain, db, dedup, topology
from ncheck.completeness import (
    completeness_from_row,
    device_completeness,
    network_gaps,
)
from ncheck.agent_schema import (
    REPORT_INTERVAL_MAX_SECONDS,
    REPORT_INTERVAL_MIN_SECONDS,
    REPORT_SCHEMA_VERSION,
    ReportValidationError,
    validate_report_payload,
)
from ncheck.config import STATUS_CONFLICT, STATUS_OCCUPIED
from ncheck.server import auth
from ncheck.timeutil import iso_utc, parse_time, utc_now


logger = logging.getLogger(__name__)

# Порог «тяжёлого» запроса к БД: дольше — WARNING (журнал аномалий).
_SLOW_QUERY_MS = 500.0

SERVER_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL DEFAULT '',
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    agent_version TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen TEXT,
    last_ip TEXT,
    latest_collected_at TEXT,
    latest_inventory_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_agents_device
    ON agents(device_id);

CREATE INDEX IF NOT EXISTS idx_agents_last_seen
    ON agents(last_seen);

CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS agent_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_pk INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    received_at TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_reports_agent
    ON agent_reports(agent_pk, id DESC);
"""


# Версия серверной части схемы хранится отдельно от клиентской: обе живут
# в одном файле SQLite, а PRAGMA user_version одна на базу. Поэтому серверная
# версия лежит в таблице schema_meta с ключом 'server'.
# v2 (этап 4.1): API-ключи RBAC и журнал аудита (ncheck/server/auth.py).
# v3 (этап 4.2): срок жизни/отзыв/ротация токенов агентов.
# v6: заявки на регистрацию с одобрением на сервере — вместо токенов
# регистрации (agent_enrollment_tokens legacy, не используются).
# v7 (направление 6.2): настройки агентов — server-driven конфигурация
# (интервал отчётов и другие параметры; таблица agent_settings).
# v8 (направление 6.3): сборки агентов на сервере (pull-обновления):
# таблица agent_builds и колонки статусов обновлений в agents.
# v10 (пункт 5.1): распределённое сканирование агентами — назначения
# сегментов (scan_assignments) и источник скан-снимка
# (scan_runs.source_agent_id).

# Этап 4.2: отзыв токенов регистрации и жизненный цикл постоянных токенов
# агентов (срок жизни, ротация, отзыв). Колонки добавляются к существующим
# таблицам; для новой базы применяются все миграции по порядку.
TOKEN_LIFETIME_SCHEMA = """
ALTER TABLE agent_enrollment_tokens ADD COLUMN revoked_at TEXT;
ALTER TABLE agents ADD COLUMN revoked_at TEXT;
ALTER TABLE agents ADD COLUMN token_expires_at TEXT;
ALTER TABLE agents ADD COLUMN rotated_at TEXT;
"""

# R12: аренда планировщика — взаимное исключение процессов. Когда над
# одной базой работают несколько копий сервера или планировщика, только
# один из них выполняет скан; остальные пропускают тик (ncheck/server/
# lease.py). Таблица служебная: строка на имя аренды с временем жизни.
SCHEDULER_LEASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS scheduler_leases (
    name TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""

# Развитие дашборда: состояния событий (ack/resolve). Таблица вспомогательная:
# строка на событие, прошедшее через workflow; события без строки считаются
# открытыми. Отдельная таблица, а не колонка в events: клиентская схема
# events не меняется и не требует миграции.
EVENT_STATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS event_states (
    event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    state TEXT NOT NULL DEFAULT 'open',
    actor TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
"""

# Одобрение регистрации на сервере: агент отправляет заявку (request_id,
# имя ПК, ОС), администратор одобряет её через CLI (ncheck-server agent
# pending/approve/reject) и сервер сам выдаёт постоянный токен агента.
# Токены регистрации (agent_enrollment_tokens) больше не используются;
# таблица сохраняется в схемах как legacy.
ENROLL_REQUEST_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_enroll_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL DEFAULT '',
    os_info TEXT NOT NULL DEFAULT '',
    remote_ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    decided_at TEXT,
    decided_by TEXT NOT NULL DEFAULT '',
    agent_pk INTEGER REFERENCES agents(id) ON DELETE SET NULL,
    issued_token TEXT
);

CREATE INDEX IF NOT EXISTS idx_enroll_requests_status
    ON agent_enroll_requests(status);
"""

# Направление 6.2: server-driven конфигурация агентов. Глобальные
# настройки (agent_id = '') и переопределения по конкретному агенту;
# актуальные значения сервер отдаёт агенту через
# GET /api/v1/agents/config. Значения валидируются при записи
# (set_agent_setting); неизвестные ключи в выдачу не попадают.
AGENT_SETTINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL DEFAULT '',
    key TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(agent_id, key)
);

CREATE INDEX IF NOT EXISTS idx_agent_settings_agent
    ON agent_settings(agent_id);
"""

# Направление 6.3: обновления агентов с сервера (pull-модель). Сервер
# хранит сборки агента (zip + SHA256) в каталоге agent-builds рядом с БД;
# загрузка и назначение целевой сборки — через CLI (ncheck-server agent
# build ...), выдача агенту — через GET /api/v1/agents/config и
# GET /api/v1/agents/builds/download. Колонки update_* в agents фиксируют
# последний отчёт агента о применённом обновлении.
AGENT_BUILDS_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_builds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version TEXT NOT NULL UNIQUE,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    is_target INTEGER NOT NULL DEFAULT 0,
    uploaded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_builds_target
    ON agent_builds(is_target);

ALTER TABLE agents ADD COLUMN update_status TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN update_detail TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN update_reported_at TEXT;
"""

# Пункт 4.1 «Hash-chain журнал аудита»: хеш-цепочка записей audit_log.
# Каждая запись хранит prev_hash (хеш предыдущей записи; у первой —
# genesis-константа) и hash (SHA256 канонического представления записи
# — порядок полей задокументирован в ncheck/audit_chain.py). Колонки
# nullable: старые записи дозаполняются бэкфиллом
# (audit_chain.backfill_audit_chain) сразу после применения миграций.
AUDIT_CHAIN_SCHEMA = """
ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN hash TEXT;
"""

# Пункт 5.1 плана развития: распределённое сканирование агентами. Сервер
# назначает подсети (CIDR) enrolled-агентам; агент получает задачу,
# сканирует сегмент и отправляет результат, который сервер сохраняет как
# обычный скан-снимок (mode='agent_scan', scan_runs.source_agent_id).
# Уникальный частичный индекс не дает назначить один и тот же активный
# сегмент двум агентам; строки хранят историю назначений (assigned ->
# completed/failed/revoked).
SCAN_DISPATCH_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subnet TEXT NOT NULL,
    agent_pk INTEGER REFERENCES agents(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'assigned',
    assigned_at TEXT NOT NULL,
    assigned_by TEXT NOT NULL DEFAULT '',
    claimed_at TEXT,
    completed_at TEXT,
    note TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_assignments_active_subnet
    ON scan_assignments(subnet) WHERE status = 'assigned';

CREATE INDEX IF NOT EXISTS idx_scan_assignments_agent
    ON scan_assignments(agent_pk);

ALTER TABLE scan_runs ADD COLUMN source_agent_id TEXT NOT NULL DEFAULT '';
"""

SERVER_MIGRATIONS = (
    (1, SERVER_SCHEMA),
    (2, auth.AUTH_SCHEMA),
    (3, TOKEN_LIFETIME_SCHEMA),
    (4, SCHEDULER_LEASE_SCHEMA),
    (5, EVENT_STATE_SCHEMA),
    (6, ENROLL_REQUEST_SCHEMA),
    (7, AGENT_SETTINGS_SCHEMA),
    (8, AGENT_BUILDS_SCHEMA),
    (9, AUDIT_CHAIN_SCHEMA),
    (10, SCAN_DISPATCH_SCHEMA),
)

# Актуальная версия серверной схемы.
SERVER_SCHEMA_VERSION = SERVER_MIGRATIONS[-1][0]


def _ensure_schema_meta(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            version INTEGER NOT NULL
        )
        """
    )


def _has_server_tables(conn):
    """Есть ли в базе серверные таблицы (признак прежней версии схемы)."""
    row = conn.execute(
        "SELECT COUNT(*) FROM sqlite_master"
        " WHERE type = 'table' AND name IN ("
        "'agents', 'agent_reports', 'agent_enrollment_tokens',"
        " 'api_keys', 'audit_log')"
    ).fetchone()
    return bool(row and row[0])


def server_schema_version(conn):
    """Возвращает версию серверной схемы (0 — таблицы ещё нет)."""
    try:
        row = conn.execute(
            "SELECT version FROM schema_meta WHERE key = 'server'"
        ).fetchone()
    except Exception:
        logger.debug("Версия серверной схемы недоступна (новая база)")
        return 0
    return int(row["version"]) if row else 0


def pending_server_migrations(conn):
    """Список (версия, SQL) серверных миграций, которых ещё нет в базе."""
    current = server_schema_version(conn)
    return [
        (version, sql) for version, sql in SERVER_MIGRATIONS if version > current
    ]


def migrate_server_schema(conn, db_path=None, backup=True):
    """Применяет недостающие серверные миграции.

    Возвращает список применённых версий. Клиентский PRAGMA user_version
    не изменяется.
    """
    _ensure_schema_meta(conn)

    current = server_schema_version(conn)

    if current > SERVER_SCHEMA_VERSION:
        logger.critical(
            "Серверная схема новее программы: v%s > v%s — запуститься "
            "невозможно", current, SERVER_SCHEMA_VERSION,
        )
        raise db.SchemaVersionError(
            "Серверная схема новее программы: "
            f"{current} > {SERVER_SCHEMA_VERSION}. Обновите NetworkCheck."
        )

    pending = pending_server_migrations(conn)

    if not pending:
        # Бэкфилл хеш-цепочки идемпотентен и дёшев: подстраховка для
        # баз, где колонки уже есть, а записи не заполнены (например,
        # вставка в обход record_audit).
        audit_chain.backfill_audit_chain(conn)
        conn.commit()
        return []

    # Резервируем только базу, где серверные таблицы уже были: для нового
    # файла терять нечего.
    if backup and _has_server_tables(conn):
        conn.commit()
        logger.info("Резервное копирование БД перед миграцией схемы")
        db.backup_database(conn, db_path, label=f"server-v{current}")

    applied = []

    for version, sql in pending:
        script = "\n".join((
            "BEGIN IMMEDIATE;",
            sql,
            "INSERT INTO schema_meta (key, version)",
            f"VALUES ('server', {int(version)})",
            "ON CONFLICT(key) DO UPDATE SET version = excluded.version;",
            "COMMIT;",
        ))
        try:
            logger.info("Применяется серверная миграция v%s", version)
            conn.executescript(script)
        except Exception:
            logger.exception("Сбой серверной миграции v%s", version)
            if conn.in_transaction:
                conn.rollback()
            raise
        applied.append(version)

    # Миграция v9 добавляет колонки хеш-цепочки журнала аудита:
    # дозаполняем хеши старых записей (для новых баз — no-op).
    audit_chain.backfill_audit_chain(conn)
    conn.commit()
    return applied


class EnrollmentError(ValueError):
    """Ошибка регистрации агента: заявка или токен недействительны,
    истекли или уже обработаны."""


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# Пункт 4.5 плана развития: безопасные права на файлы БД.
# Платформенная ветка — через flag модуля: глобальный os.name патчить
# нельзя (pathlib выбирает класс пути по нему, и monkeypatch os.name
# ломает pathlib/machinery pytest во всём процессе). В тестах flag
# подменяется точечно: monkeypatch.setattr(store, "_IS_POSIX", ...).
_IS_POSIX = os.name != "nt"
_DB_FILE_MODE = 0o600   # файл БД — чтение/запись только владельцем
_DB_DIR_MODE = 0o700    # каталог БД — доступ только владельцу


def _db_file_targets(path):
    """Файл БД и существующие спутники WAL-режима (-wal/-shm)."""
    targets = [path]
    for suffix in ("-wal", "-shm"):
        sidecar = path.with_name(path.name + suffix)
        if sidecar.exists():
            targets.append(sidecar)
    return targets


def _chmod_db_file_best_effort(path):
    """Выставляет 0600 на один файл БД; ошибка — только предупреждение."""
    try:
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            logger.warning(
                "Чрезмерно широкие права на файл БД %s: %04o \u2192 %04o",
                path, mode, _DB_FILE_MODE,
            )
        if mode != _DB_FILE_MODE:
            os.chmod(path, _DB_FILE_MODE)
    except OSError as exc:
        logger.warning(
            "Не удалось выставить права на файл БД %s: %s", path, exc)


def ensure_db_file_permissions(db_path=None):
    """Безопасные права на файл БД при старте сервера (пункт 4.5).

    POSIX (os.name != "nt"): 0600 на файл ncheck.db и его WAL-спутники
    (-wal/-shm); при чрезмерно широких правах (биты группы/остальных)
    логируется предупреждение. Отсутствие файла или ошибка chmod не
    фатальны — только предупреждение в журнал, без исключения.

    Windows: POSIX-права не выставляются автоматически — логируется
    информационное сообщение с рекомендацией ограничить доступ ACL.

    Возвращает True, если файл найден и права обрабатывались.
    """
    path = db.get_db_path(db_path)
    if not _IS_POSIX:
        logger.info(
            "Права файла БД на Windows не выставляются автоматически: "
            "ограничьте доступ к %s (ACL только для текущего "
            "пользователя).", path,
        )
        return False
    if not path.exists():
        return False
    for target in _db_file_targets(path):
        _chmod_db_file_best_effort(target)
    return True


def _chmod_db_dir_best_effort(directory):
    """0700 на каталог БД, только если он создан этим запуском."""
    if not _IS_POSIX:
        return
    try:
        os.chmod(directory, _DB_DIR_MODE)
        logger.debug(
            "Права каталога БД %s: %04o", directory, _DB_DIR_MODE)
    except OSError as exc:
        logger.warning(
            "Не удалось выставить права на каталог БД %s: %s",
            directory, exc)


def init_server_db(db_path=None):
    """Создаёт базовую схему и обновляет серверные таблицы.

    Сначала применяются клиентские миграции (PRAGMA user_version),
    затем серверные (schema_meta). Возвращает словарь с применёнными
    версиями: {"client": [...], "server": [...]}.

    После инициализации выставляет безопасные права на файлы БД
    (пункт 4.5): 0600 на файл (POSIX), 0700 на каталог, если он
    создан этим запуском.
    """
    path = db.get_db_path(db_path)
    dir_created = not path.parent.exists()
    client_applied = db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        server_applied = migrate_server_schema(conn, db_path)
        conn.commit()
    finally:
        conn.close()
    ensure_db_file_permissions(db_path)
    if dir_created:
        _chmod_db_dir_best_effort(path.parent)
    logger.info(
        "Серверная схема готова: клиентские миграции %s, серверные %s",
        client_applied or "без изменений",
        server_applied or "без изменений",
    )
    return {"client": client_applied, "server": server_applied}


def get_server_connection(db_path=None):
    conn = db.get_connection(db_path)
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def _purge_expired_requests(conn, now_dt):
    """Удаляет заявки с истёкшим сроком действия (любого статуса).

    Вызывается при создании каждой новой заявки: просроченные pending-
    заявки не накапливаются, а выданные, но не забранные токены не
    остаются в БД дольше срока жизни заявки.
    """
    cur = conn.execute(
        "DELETE FROM agent_enroll_requests WHERE expires_at <= ?",
        (iso_utc(now_dt),),
    )
    removed = cur.rowcount or 0
    if removed:
        logger.info("Удалено просроченных заявок на регистрацию: %s", removed)
    return removed


def _request_expired(row, now_dt):
    """Истёк ли срок действия заявки (строка БД)."""
    try:
        return parse_time(row["expires_at"]) <= now_dt
    except (TypeError, ValueError):
        return True


def create_enroll_request(conn, request_id, hostname="", os_info="",
                          remote_ip="", ttl_hours=24, now=None):
    """Создаёт заявку на регистрацию агента (идемпотентно по request_id).

    Агент генерирует request_id (UUID) и передаёт его вместе с именем
    компьютера и ОС; администратор одобряет заявку на сервере
    (``approve_enroll_request``) или отклоняет. Повторная передача с тем
    же request_id возвращает текущее состояние заявки без дублирования;
    истёкшая заявка с тем же идентификатором требует нового enroll.
    """
    if not isinstance(request_id, str) or not request_id.strip():
        raise EnrollmentError("Некорректный идентификатор заявки")
    request_id = request_id.strip()
    if int(ttl_hours) <= 0:
        raise ValueError("ttl_hours должен быть больше нуля")

    now_dt = parse_time(now) if now is not None else utc_now()
    _purge_expired_requests(conn, now_dt)

    row = conn.execute(
        "SELECT * FROM agent_enroll_requests WHERE request_id = ?",
        (request_id,),
    ).fetchone()
    if row is not None:
        if row["status"] == "pending":
            if _request_expired(row, now_dt):
                raise EnrollmentError(
                    "Заявка истекла — выполните enroll заново"
                )
            logger.debug("Заявка уже существует: request_id=%s", request_id)
            return _request_view(row)
        if row["status"] == "approved":
            return _request_view(row)
        raise EnrollmentError("Заявка уже обработана администратором")

    now_iso = iso_utc(now_dt)
    expires_iso = iso_utc(now_dt + timedelta(hours=int(ttl_hours)))
    conn.execute(
        """
        INSERT INTO agent_enroll_requests (
            request_id, hostname, os_info, remote_ip,
            created_at, expires_at, status
        ) VALUES (?, ?, ?, ?, ?, ?, 'pending')
        """,
        (
            request_id,
            str(hostname or "").strip()[:255],
            str(os_info or "").strip()[:255],
            str(remote_ip or "")[:64],
            now_iso,
            expires_iso,
        ),
    )
    conn.commit()
    auth.record_audit(
        conn,
        actor=str(remote_ip or "")[:64]
        or str(hostname or "").strip()[:64] or "?",
        action="enroll_request_created",
        details=f"request_id={request_id}",
        ip=str(remote_ip or "")[:64],
    )
    logger.info(
        "Создана заявка на регистрацию: request_id=%s, имя=%s, ОС=%s, "
        "IP=%s, действует до %s",
        request_id, str(hostname or "").strip()[:64] or "—",
        str(os_info or "").strip()[:64] or "—", remote_ip or "?",
        expires_iso,
    )
    return _request_view(
        conn.execute(
            "SELECT * FROM agent_enroll_requests WHERE request_id = ?",
            (request_id,),
        ).fetchone()
    )


def _request_view(row):
    """Словарь-представление заявки для ответа агенту и CLI."""
    return {
        "request_id": row["request_id"],
        "status": row["status"],
        "hostname": row["hostname"],
        "os_info": row["os_info"],
        "remote_ip": row["remote_ip"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "decided_at": row["decided_at"],
        "decided_by": row["decided_by"],
    }


def get_enroll_request(conn, request_id, now=None):
    """Состояние заявки по request_id; None — если заявка не найдена.

    Для pending вычисляется истечение срока (статус ``expired`` без
    записи в БД). Для approved с невыданным токеном токен добавляется
    в ответ и выдаётся ровно один раз (issued_token очищается).
    """
    if not isinstance(request_id, str) or not request_id.strip():
        logger.debug("Запрос состояния заявки: пустой request_id")
        return None
    now_dt = parse_time(now) if now is not None else utc_now()
    row = conn.execute(
        """
        SELECT r.*, a.agent_id AS agent_id
        FROM agent_enroll_requests r
        LEFT JOIN agents a ON a.id = r.agent_pk
        WHERE r.request_id = ?
        """,
        (request_id.strip(),),
    ).fetchone()
    if row is None:
        logger.debug("Заявка на регистрацию не найдена: request_id=%s",
                     request_id.strip())
        return None
    result = _request_view(row)
    result["agent_id"] = row["agent_id"]
    if result["status"] == "pending" and _request_expired(row, now_dt):
        result["status"] = "expired"
    if result["status"] == "approved" and row["issued_token"]:
        result["agent_token"] = row["issued_token"]
        conn.execute(
            "UPDATE agent_enroll_requests SET issued_token = NULL "
            "WHERE request_id = ?",
            (row["request_id"],),
        )
        conn.commit()
        logger.info("Токен агента выдан один раз: request_id=%s",
                    row["request_id"])
    return result


def approve_enroll_request(conn, request_id, label="", actor="cli",
                           token_ttl_days=None, now=None):
    """Одобряет заявку: создаёт агента и выдаёт постоянный токен.

    Токен передаётся агенту при следующей проверке состояния
    (``get_enroll_request``), ровно один раз. Возвращает
    ``{agent_id, request_id, hostname}``; ``EnrollmentError`` — заявка
    не найдена, истекла или уже обработана.
    """
    if not isinstance(request_id, str) or not request_id.strip():
        raise EnrollmentError("Некорректный идентификатор заявки")
    now_dt = parse_time(now) if now is not None else utc_now()
    row = conn.execute(
        "SELECT * FROM agent_enroll_requests WHERE request_id = ?",
        (request_id.strip(),),
    ).fetchone()
    if (row is None or row["status"] != "pending"
            or _request_expired(row, now_dt)):
        raise EnrollmentError(
            "Заявка не найдена, истекла или уже обработана"
        )

    token_expires_at = None
    if token_ttl_days is not None and int(token_ttl_days) > 0:
        token_expires_at = iso_utc(now_dt + timedelta(days=int(token_ttl_days)))
    agent_id = "agt_" + secrets.token_hex(8)
    agent_token = "agnt_" + secrets.token_urlsafe(32)
    hostname = str(label or "").strip()[:255] or row["hostname"]

    try:
        with conn:
            conn.execute(
                """
                INSERT INTO agents (
                    agent_id, token_hash, hostname, created_at,
                    last_ip, agent_version, token_expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    _token_hash(agent_token),
                    hostname,
                    iso_utc(now_dt),
                    row["remote_ip"],
                    "",
                    token_expires_at,
                ),
            )
            cur = conn.execute(
                """
                UPDATE agent_enroll_requests
                SET status = 'approved', decided_at = ?, decided_by = ?,
                    agent_pk = last_insert_rowid(), issued_token = ?
                WHERE request_id = ? AND status = 'pending'
                """,
                (iso_utc(now_dt), str(actor or "cli")[:128], agent_token,
                 row["request_id"]),
            )
            if cur.rowcount != 1:
                raise EnrollmentError(
                    "Заявка не найдена, истекла или уже обработана"
                )
    except EnrollmentError:
        raise
    except Exception:
        conn.rollback()
        logger.exception(
            "Ошибка БД при одобрении заявки (request_id=%s)", request_id
        )
        raise

    auth.record_audit(
        conn, actor=str(actor or "cli")[:128],
        action="enroll_request_approved",
        details=f"request_id={row['request_id']}, agent_id={agent_id}",
    )
    logger.info(
        "Заявка на регистрацию одобрена: request_id=%s — агент %s "
        "(имя=%s)", row["request_id"], agent_id, hostname or "—",
    )
    return {
        "agent_id": agent_id,
        "request_id": row["request_id"],
        "hostname": hostname,
    }


def reject_enroll_request(conn, request_id, actor="cli", now=None):
    """Отклоняет pending-заявку. True — если найдена и обработана."""
    if not isinstance(request_id, str) or not request_id.strip():
        logger.warning("Отклонение заявки: пустой request_id")
        return False
    now_dt = parse_time(now) if now is not None else utc_now()
    cur = conn.execute(
        """
        UPDATE agent_enroll_requests
        SET status = 'rejected', decided_at = ?, decided_by = ?
        WHERE request_id = ? AND status = 'pending'
        """,
        (iso_utc(now_dt), str(actor or "cli")[:128], request_id.strip()),
    )
    conn.commit()
    if cur.rowcount == 1:
        auth.record_audit(
            conn, actor=str(actor or "cli")[:128],
            action="enroll_request_rejected",
            details=f"request_id={request_id.strip()}",
        )
        logger.info("Заявка на регистрацию отклонена: request_id=%s",
                    request_id.strip())
        return True
    logger.warning(
        "Отклонение заявки %s: не найдена или уже обработана",
        request_id.strip(),
    )
    return False


def list_enroll_requests(conn, now=None):
    """Неистёкшие pending-заявки, отсортированные по времени создания."""
    now_dt = parse_time(now) if now is not None else utc_now()
    rows = conn.execute(
        """
        SELECT * FROM agent_enroll_requests
        WHERE status = 'pending'
        ORDER BY created_at, id
        """
    ).fetchall()
    items = []
    for row in rows:
        if _request_expired(row, now_dt):
            continue
        items.append(_request_view(row))
    return items


def authenticate_agent(conn, token, now=None):
    """Возвращает запись агента по Bearer-токену или None.

    None для неизвестного, отозванного и истёкшего токена (этап 4.2).
    """
    if not isinstance(token, str) or not token:
        logger.debug("Аутентификация агента: токен не передан")
        return None
    row = conn.execute(
        "SELECT * FROM agents WHERE token_hash = ?",
        (_token_hash(token),),
    ).fetchone()
    if row is None:
        logger.debug("Аутентификация агента: неизвестный токен")
        return None
    now_dt = parse_time(now) if now is not None else utc_now()
    if row["revoked_at"]:
        logger.warning(
            "Аутентификация агента отклонена: токен отозван "
            "(agent_id=%s)", row["agent_id"],
        )
        return None
    if row["token_expires_at"]:
        try:
            if parse_time(row["token_expires_at"]) <= now_dt:
                logger.warning(
                    "Аутентификация агента отклонена: токен истёк "
                    "(agent_id=%s, срок до %s)",
                    row["agent_id"], row["token_expires_at"],
                )
                return None
        except (TypeError, ValueError):
            logger.warning(
                "Аутентификация агента: некорректный срок токена "
                "(agent_id=%s)", row["agent_id"],
            )
            return None
    logger.debug("Агент аутентифицирован: agent_id=%s", row["agent_id"])
    return row


def agent_token_status(conn, token, now=None):
    """Статус токена агента: ``ok``/``unknown``/``revoked``/``expired``.

    Нужен API для точного ответа 401: отозванному/истёкшему токену
    объясняют повторную регистрацию, неизвестному — просто отказ.
    """
    if not isinstance(token, str) or not token:
        return "unknown"
    row = conn.execute(
        "SELECT * FROM agents WHERE token_hash = ?",
        (_token_hash(token),),
    ).fetchone()
    if row is None:
        return "unknown"
    now_dt = parse_time(now) if now is not None else utc_now()
    if row["revoked_at"]:
        return "revoked"
    if row["token_expires_at"]:
        try:
            if parse_time(row["token_expires_at"]) <= now_dt:
                return "expired"
        except (TypeError, ValueError):
            return "expired"
    return "ok"


def rotate_agent_token(conn, agent_id, now=None):
    """Ротирует постоянный токен агента. Возвращает (сырой_токен, когда).

    Старый токен немедленно недействителен: token_hash заменяется.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    row = conn.execute(
        "SELECT id FROM agents WHERE agent_id = ?", (str(agent_id),)
    ).fetchone()
    if row is None:
        logger.warning("Ротация токена: агент не найден: %s", agent_id)
        raise ValueError(f"Агент не найден: {agent_id}")
    agent_token = "agnt_" + secrets.token_urlsafe(32)
    rotated_at = iso_utc(now_dt)
    conn.execute(
        "UPDATE agents SET token_hash = ?, rotated_at = ? WHERE id = ?",
        (_token_hash(agent_token), rotated_at, row["id"]),
    )
    conn.commit()
    logger.info("Токен агента ротирован: agent_id=%s", agent_id)
    auth.record_audit(conn, actor="cli", action="agent_token_rotated",
                      details=f"agent_id={agent_id}")
    return agent_token, rotated_at


def revoke_agent(conn, agent_id, now=None):
    """Отзывает агента: его постоянный токен перестаёт приниматься.

    True, если агент найден и не был отозван ранее.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    cur = conn.execute(
        """
        UPDATE agents SET revoked_at = ?
        WHERE agent_id = ? AND revoked_at IS NULL
        """,
        (iso_utc(now_dt), str(agent_id)),
    )
    conn.commit()
    if cur.rowcount == 1:
        logger.info("Агент отозван: agent_id=%s", agent_id)
        auth.record_audit(conn, actor="cli", action="agent_revoked",
                          details=f"agent_id={agent_id}")
        return True
    logger.warning("Отзыв агента: %s не найден или уже отозван", agent_id)
    return False


# ---------- Направление 6.2: server-driven конфигурация агентов ----------

# Допустимые ключи настроек. Значения валидируются при записи; при
# выдаче агенту (effective_agent_config) неизвестные ключи отбрасываются.
AGENT_SETTING_KEYS = (
    "report_interval_seconds", "auto_update", "force_update",
)


def _validate_agent_setting(key, value):
    """Проверяет пару (ключ, значение) настройки агента.

    Возвращает нормализованное значение (строка). ValueError — для
    неизвестного ключа или некорректного значения.
    """
    if key not in AGENT_SETTING_KEYS:
        raise ValueError(
            f"Неизвестный ключ настройки: {key}. Допустимые: "
            + ", ".join(AGENT_SETTING_KEYS)
        )
    raw = str(value).strip()
    if key == "report_interval_seconds":
        try:
            interval = int(raw)
        except ValueError as exc:
            raise ValueError(
                f"Значение {key} должно быть целым числом: {value!r}"
            ) from exc
        if not (REPORT_INTERVAL_MIN_SECONDS <= interval
                <= REPORT_INTERVAL_MAX_SECONDS):
            raise ValueError(
                f"Значение {key} должно быть в диапазоне "
                f"{REPORT_INTERVAL_MIN_SECONDS}–"
                f"{REPORT_INTERVAL_MAX_SECONDS} секунд"
            )
        raw = str(interval)
    if key in ("auto_update", "force_update"):
        lowered = raw.lower()
        if lowered in ("true", "1", "yes", "on"):
            return "true"
        if lowered in ("false", "0", "no", "off"):
            return "false"
        raise ValueError(
            f"Значение {key} должно быть true или false: {value!r}"
        )
    return raw


def set_agent_setting(conn, agent_id, key, value, actor="cli", now=None):
    """Сохраняет настройку агента; agent_id='' — глобальная настройка.

    Per-agent запись требует существующего агента. Возвращает запись
    настройки; делает запись в журнал аудита.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    normalized = _validate_agent_setting(key, value)
    agent_id = str(agent_id or "").strip()
    if agent_id:
        row = conn.execute(
            "SELECT id FROM agents WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"Агент не найден: {agent_id}")
    updated_at = iso_utc(now_dt)
    conn.execute(
        """
        INSERT INTO agent_settings (agent_id, key, value, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(agent_id, key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at
        """,
        (agent_id, key, normalized, updated_at),
    )
    conn.commit()
    scope = agent_id or "(глобально)"
    logger.info("Настройка агента %s сохранена: %s=%s",
                scope, key, normalized)
    auth.record_audit(
        conn, actor=actor, action="agent_setting_set",
        details=f"agent_id={agent_id or '*'} {key}={normalized}",
    )
    return {
        "agent_id": agent_id,
        "key": key,
        "value": normalized,
        "updated_at": updated_at,
    }


def unset_agent_setting(conn, agent_id, key, actor="cli"):
    """Удаляет настройку (глобальную или агентскую).

    True, если запись найдена и удалена: далее действует глобальная
    настройка или значение из конфигурации сервера.
    """
    cur = conn.execute(
        "DELETE FROM agent_settings WHERE agent_id = ? AND key = ?",
        (str(agent_id or "").strip(), key),
    )
    conn.commit()
    if cur.rowcount:
        logger.info("Настройка агента удалена: agent_id=%s key=%s",
                    agent_id or "(глобально)", key)
        auth.record_audit(
            conn, actor=actor, action="agent_setting_unset",
            details=f"agent_id={agent_id or '*'} {key}",
        )
        return True
    return False


def list_agent_settings(conn, agent_id=None):
    """Список записей настроек: все, глобальные или по конкретному агенту."""
    if agent_id is None:
        rows = conn.execute(
            "SELECT * FROM agent_settings ORDER BY agent_id, key"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM agent_settings WHERE agent_id = ? ORDER BY key",
            (str(agent_id).strip(),),
        ).fetchall()
    return [dict(row) for row in rows]


def trigger_agent_update(conn, agent_id, actor="cli", now=None):
    """Push-триггер обновления агента (направление 6.4, фаза 2).

    Устанавливает агентскую настройку ``force_update=true``: агент
    получит её при следующем опросе конфигурации и немедленно
    подготовит обновление до целевой сборки, минуя сравнение версий
    и кулдаун. Флаг снимается, когда агент отчитается о результате
    (clear_agent_update_trigger). ValueError — агент не найден.
    """
    agent_id = str(agent_id or "").strip()
    row = conn.execute(
        "SELECT id FROM agents WHERE agent_id = ?", (agent_id,)
    ).fetchone()
    if row is None:
        raise ValueError(f"Агент не найден: {agent_id}")
    return set_agent_setting(
        conn, agent_id, "force_update", "true", actor=actor, now=now
    )


def clear_agent_update_trigger(conn, agent_id, actor="agent"):
    """Снимает флаг ``force_update`` агента (после отчёта об обновлении).

    True, если флаг был установлен и удалён. Глобальные настройки и
    прочие ключи не затрагиваются.
    """
    return unset_agent_setting(
        conn, str(agent_id or "").strip(), "force_update", actor=actor
    )


def effective_agent_config(conn, agent_id, defaults=None):
    """Актуальная конфигурация агента (направление 6.2).

    Приоритет: настройка агента > глобальная настройка > значение из
    ``defaults`` (конфигурация сервера). Неизвестные ключи и некорректные
    записи в БД не попадают в результат — агент всегда получает
    валидную конфигурацию.
    """
    cfg = dict(defaults or {})
    agent_id = str(agent_id or "").strip()
    rows = conn.execute(
        "SELECT agent_id, key, value FROM agent_settings"
        " WHERE agent_id IN ('', ?)"
        " ORDER BY (agent_id = '') DESC",
        (agent_id,),
    ).fetchall()
    for row in rows:
        key = row["key"]
        if key not in cfg:
            continue
        try:
            cfg[key] = _validate_agent_setting(key, row["value"])
        except ValueError:
            logger.warning(
                "Некорректная настройка в БД пропущена: agent_id=%s,"
                " key=%s, value=%s", row["agent_id"], key, row["value"],
            )
    try:
        cfg["report_interval_seconds"] = int(
            cfg.get("report_interval_seconds")
        )
    except (TypeError, ValueError):
        pass
    if "auto_update" in cfg:
        cfg["auto_update"] = str(cfg["auto_update"]).lower() == "true"
    if "force_update" in cfg:
        cfg["force_update"] = str(cfg["force_update"]).lower() == "true"
    return cfg


# --- Сборки агентов и статусы обновлений (направление 6.3) -------------

# Допустимый формат версии сборки: буквы/цифры плюс . - _, начинается
# и заканчивается буквой или цифрой, длина до 64 символов.
_BUILD_VERSION_ALLOWED = frozenset(
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789.-_"
)

# Статусы отчётов агента об обновлении (POST /api/v1/agents/update-status).
UPDATE_STATUSES = ("applied", "failed", "rolled_back", "skipped")


def _validate_build_version(version):
    """Проверяет строку версии сборки; возвращает очищенное значение."""
    version = str(version or "").strip()
    if not version or len(version) > 64:
        raise ValueError("Версия сборки: непустая строка до 64 символов")
    if not (version[0].isalnum() and version[-1].isalnum()):
        raise ValueError(
            "Версия сборки должна начинаться и заканчиваться буквой или цифрой"
        )
    if any(ch not in _BUILD_VERSION_ALLOWED for ch in version):
        raise ValueError("Версия сборки: допустимы буквы, цифры, . - _")
    return version


def builds_dir(db_path):
    """Каталог хранения сборок агентов: agent-builds рядом с файлом БД."""
    directory = os.path.dirname(os.path.abspath(str(db_path)))
    return os.path.join(directory, "agent-builds")


def _build_file_path(db_path, build_id):
    return os.path.join(builds_dir(db_path), f"build-{int(build_id)}.zip")


def add_agent_build(conn, db_path, source_path, version, notes="",
                    actor="cli"):
    """Регистрирует сборку агента: проверяет zip, считает SHA256, копирует.

    ``source_path`` — путь к архиву на диске (загрузка через CLI
    ``ncheck-server agent build upload``). Дубликат версии запрещён.
    Возвращает запись сборки; делает запись в журнал аудита.
    """
    version = _validate_build_version(version)
    source_path = str(source_path)
    if not os.path.isfile(source_path):
        raise ValueError(f"Файл сборки не найден: {source_path}")
    with open(source_path, "rb") as fh:
        if fh.read(4) != b"PK\x03\x04":
            raise ValueError("Файл сборки не является ZIP-архивом")
    digest = hashlib.sha256()
    size = 0
    with open(source_path, "rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    sha256 = digest.hexdigest()
    existing = conn.execute(
        "SELECT id FROM agent_builds WHERE version = ?", (version,)
    ).fetchone()
    if existing is not None:
        raise ValueError(
            f"Сборка с версией {version} уже существует "
            f"(id={existing['id']})"
        )
    cur = conn.execute(
        """
        INSERT INTO agent_builds
            (version, filename, sha256, size_bytes, notes, uploaded_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (version, os.path.basename(source_path), sha256, size,
         str(notes or "")[:512], iso_utc(utc_now())),
    )
    build_id = int(cur.lastrowid)
    try:
        os.makedirs(builds_dir(db_path), exist_ok=True)
        shutil.copyfile(source_path, _build_file_path(db_path, build_id))
    except OSError:
        conn.execute("DELETE FROM agent_builds WHERE id = ?", (build_id,))
        conn.commit()
        raise
    conn.commit()
    logger.info(
        "Сборка агента загружена: версия=%s, id=%d, %d байт",
        version, build_id, size,
    )
    auth.record_audit(
        conn, actor=actor, action="agent_build_upload",
        details=f"id={build_id} version={version} sha256={sha256[:12]}",
    )
    return get_build_by_id(conn, build_id)


def list_agent_builds(conn):
    """Список всех сборок, новые сверху."""
    rows = conn.execute(
        "SELECT * FROM agent_builds ORDER BY id DESC"
    ).fetchall()
    return [dict(row) for row in rows]


def get_build_by_id(conn, build_id):
    row = conn.execute(
        "SELECT * FROM agent_builds WHERE id = ?", (int(build_id),)
    ).fetchone()
    return dict(row) if row is not None else None


def get_target_build(conn):
    """Текущая целевая сборка или None (целевая сборка не назначена)."""
    row = conn.execute(
        "SELECT * FROM agent_builds WHERE is_target = 1 "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return dict(row) if row is not None else None


def set_target_build(conn, build_id, actor="cli"):
    """Назначает сборку целевой: агенты с auto_update обновятся до неё.

    Одновременно целевой может быть только одна сборка. Журнал аудита.
    """
    row = get_build_by_id(conn, build_id)
    if row is None:
        raise ValueError(f"Сборка не найдена: {build_id}")
    conn.execute("UPDATE agent_builds SET is_target = 0")
    conn.execute(
        "UPDATE agent_builds SET is_target = 1 WHERE id = ?",
        (int(build_id),),
    )
    conn.commit()
    logger.info("Целевая сборка назначена: id=%s, версия=%s",
                build_id, row["version"])
    auth.record_audit(
        conn, actor=actor, action="agent_build_promote",
        details=f"id={build_id} version={row['version']}",
    )
    return get_build_by_id(conn, build_id)


def delete_agent_build(conn, build_id, db_path=None, actor="cli"):
    """Удаляет сборку: запись в БД и (если передан db_path) файл на диске.

    True, если запись найдена. Удаление целевой сборки прекращает
    автоматические обновления, пока не назначена новая.
    """
    row = get_build_by_id(conn, build_id)
    if row is None:
        return False
    conn.execute("DELETE FROM agent_builds WHERE id = ?", (int(build_id),))
    conn.commit()
    if db_path:
        try:
            os.remove(_build_file_path(db_path, build_id))
        except FileNotFoundError:
            logger.warning("Файл сборки уже отсутствует: id=%s", build_id)
        except OSError as exc:
            logger.warning("Не удалось удалить файл сборки: id=%s: %s",
                           build_id, exc)
    logger.info("Сборка агента удалена: id=%s, версия=%s",
                build_id, row["version"])
    auth.record_audit(
        conn, actor=actor, action="agent_build_delete",
        details=f"id={build_id} version={row['version']}",
    )
    return True


def record_agent_update_status(conn, agent_pk, status, detail=""):
    """Сохраняет отчёт агента о результате обновления (направление 6.3).

    ``status`` — один из UPDATE_STATUSES; результат виден в карточке
    агента (CLI/дашборд/клиент-администратор). ValueError — неизвестный
    статус.
    """
    status = str(status or "").strip().lower()
    if status not in UPDATE_STATUSES:
        raise ValueError(
            f"Неизвестный статус обновления: {status}. Допустимые: "
            + ", ".join(UPDATE_STATUSES)
        )
    reported_at = iso_utc(utc_now())
    conn.execute(
        """
        UPDATE agents
        SET update_status = ?, update_detail = ?, update_reported_at = ?
        WHERE id = ?
        """,
        (status, str(detail or "")[:512], reported_at, int(agent_pk)),
    )
    conn.commit()
    logger.debug("Статус обновления агента: agent_pk=%s, статус=%s",
                 agent_pk, status)
    return {
        "agent_pk": int(agent_pk),
        "status": status,
        "detail": str(detail or "")[:512],
        "reported_at": reported_at,
    }


def _valid_ipv4(value):
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        from ipaddress import IPv4Address

        return str(IPv4Address(value.strip()))
    except ValueError:
        return ""


def record_agent_report(conn, agent, payload, remote_ip="", history_limit=100,
                        now=None):
    """Сохраняет отчёт агента и обогащает таблицу devices.

    Устройство ищется/создаётся через db.upsert_device: по MAC, затем по IP.
    Сырые токены и пароли в БД не попадают.
    """
    if history_limit < 1:
        raise ValueError("history_limit должен быть не меньше 1")
    try:
        validate_report_payload(payload)
    except ReportValidationError:
        raise

    now_dt = parse_time(now) if now is not None else utc_now()
    now_iso_value = iso_utc(now_dt)
    inventory = payload["inventory"]
    hostname = inventory["hostname"].strip()[:255]
    agent_version = str(payload.get("agent_version") or "")[:64]

    raw_macs = list(inventory.get("macs") or [])
    for iface in inventory.get("network_interfaces") or []:
        mac = iface.get("mac")
        if mac and mac not in raw_macs:
            raw_macs.append(mac)
    macs = db._normalize_macs(raw_macs)

    ip = _valid_ipv4(inventory.get("primary_ip")) or _valid_ipv4(remote_ip)

    os_family = str(inventory.get("os_family") or "").strip().lower()
    os_text = " ".join(
        part.strip() for part in (
            inventory.get("os_name"),
            inventory.get("os_version"),
        ) if isinstance(part, str) and part.strip()
    )[:500]
    device_type = ""
    if os_family == "windows":
        device_type = "windows_pc"
    elif os_family == "linux":
        device_type = "linux_server"

    profile = {
        "hostname": (inventory.get("fqdn")
                     or inventory.get("hostname") or hostname)[:255],
        "friendly_name": "",
        "manufacturer": str(inventory.get("manufacturer") or "")[:255],
        "device_type": device_type,
        "model": str(inventory.get("model") or "")[:255],
        "os": os_text,
        "confidence": 0.95 if device_type else 0.80,
    }

    payload_json = json.dumps(payload, ensure_ascii=False)
    inventory_json = json.dumps(inventory, ensure_ascii=False)

    device_id = None
    try:
        with conn:
            if ip:
                device_id = db.upsert_device(
                    conn,
                    ip=ip,
                    macs=macs,
                    profile=profile,
                    status=STATUS_OCCUPIED,
                    timestamp=now_iso_value,
                )

            conn.execute(
                """
                UPDATE agents
                SET hostname = ?,
                    device_id = COALESCE(?, device_id),
                    agent_version = CASE
                        WHEN ? != '' THEN ? ELSE agent_version END,
                    last_seen = ?,
                    last_ip = ?,
                    latest_collected_at = ?,
                    latest_inventory_json = ?
                WHERE id = ?
                """,
                (
                    hostname,
                    device_id,
                    agent_version,
                    agent_version,
                    now_iso_value,
                    ip or str(remote_ip or "")[:64],
                    payload["collected_at"],
                    inventory_json,
                    agent["id"],
                ),
            )
            conn.execute(
                """
                INSERT INTO agent_reports (
                    agent_pk, received_at, collected_at,
                    schema_version, payload_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    agent["id"],
                    now_iso_value,
                    payload["collected_at"],
                    REPORT_SCHEMA_VERSION,
                    payload_json,
                ),
            )
            conn.execute(
                """
                DELETE FROM agent_reports
                WHERE agent_pk = ?
                  AND id NOT IN (
                      SELECT id FROM agent_reports
                      WHERE agent_pk = ?
                      ORDER BY id DESC
                      LIMIT ?
                  )
                """,
                (agent["id"], agent["id"], int(history_limit)),
            )
    except Exception:
        conn.rollback()
        logger.exception("Ошибка БД при сохранении отчёта агента %s",
                         agent["agent_id"])
        raise

    logger.debug(
        "Отчёт агента сохранён: agent_id=%s, хост=%s, device_id=%s",
        agent["agent_id"], hostname, device_id,
    )
    return {
        "accepted": True,
        "agent_id": agent["agent_id"],
        "device_id": device_id,
        "received_at": now_iso_value,
    }


def list_agents(conn, stale_after_seconds=900, now=None):
    """Возвращает агентов с расшифрованным последним инвентарём и статусом."""
    now_dt = parse_time(now) if now is not None else utc_now()
    rows = conn.execute(
        """
        SELECT * FROM agents
        ORDER BY COALESCE(last_seen, created_at) DESC, id DESC
        """
    ).fetchall()

    result = []
    for row in rows:
        inventory = {}
        try:
            loaded = json.loads(row["latest_inventory_json"] or "{}")
            if isinstance(loaded, dict):
                inventory = loaded
        except (TypeError, ValueError):
            inventory = {}

        status = "revoked" if row["revoked_at"] else "pending"
        if status != "revoked" and row["last_seen"]:
            try:
                age = now_dt - parse_time(row["last_seen"])
                status = ("online" if age.total_seconds() <= stale_after_seconds
                          else "offline")
            except (TypeError, ValueError, OverflowError):
                status = "offline"

        result.append({
            "agent_id": row["agent_id"],
            "hostname": row["hostname"],
            "device_id": row["device_id"],
            "agent_version": row["agent_version"],
            "created_at": row["created_at"],
            "last_seen": row["last_seen"],
            "last_ip": row["last_ip"],
            "latest_collected_at": row["latest_collected_at"],
            "status": status,
            "token_expires_at": row["token_expires_at"],
            "revoked_at": row["revoked_at"],
            "rotated_at": row["rotated_at"],
            "inventory": inventory,
        })
    return result


def list_devices(conn):
    """Устройства из общей базы с данными активов для дашборда."""
    rows = conn.execute(
        """
        SELECT
            d.id,
            d.current_ip AS ip,
            d.primary_mac AS mac,
            d.hostname,
            d.friendly_name,
            d.manufacturer,
            d.device_type,
            d.model,
            d.os,
            d.confidence,
            d.status,
            d.first_seen,
            d.last_seen,
            a.inventory_number,
            a.location,
            a.responsible_person
        FROM devices d
        LEFT JOIN assets a ON a.device_id = d.id
        ORDER BY
            CASE WHEN d.status IN ('occupied', 'conflict') THEN 0 ELSE 1 END,
            CASE WHEN d.current_ip IS NULL OR d.current_ip = '' THEN 1 ELSE 0 END,
            d.last_seen DESC,
            d.id
        """
    ).fetchall()
    return [dict(row) for row in rows]


def list_scan_runs(conn, limit=20):
    limit = max(1, min(int(limit), 100))
    rows = conn.execute(
        """
        SELECT id, started_at, finished_at, subnet, mode, total_hosts,
               online_count, offline_count, conflict_count, duration_sec
        FROM scan_runs
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


# --- Пагинация/фильтры/сортировка API (этап 3.1, риск R14) ---

DEFAULT_PAGE_LIMIT = 100
MAX_PAGE_LIMIT = 1000

# Разрешённые поля сортировки устройств: имя в API -> колонка SQL.
# Белый список исключает SQL-инъекции через параметр sort.
DEVICE_SORT_FIELDS = {
    "ip": "d.current_ip",
    "mac": "d.primary_mac",
    "hostname": "d.hostname",
    "friendly_name": "d.friendly_name",
    "manufacturer": "d.manufacturer",
    "device_type": "d.device_type",
    "model": "d.model",
    "os": "d.os",
    "status": "d.status",
    "confidence": "d.confidence",
    "first_seen": "d.first_seen",
    "last_seen": "d.last_seen",
    # Доступность (направление 2, п. 2.2): сортировка по % сканов «в сети»
    # за окно — вычисляемая колонка availability_pct запроса query_devices.
    "availability": "availability_pct",
}

_DEVICE_COLUMNS = (
    "d.id, d.current_ip AS ip, d.primary_mac AS mac, d.hostname,"
    " d.friendly_name, d.manufacturer, d.device_type, d.model, d.os,"
    " d.confidence, d.status, d.first_seen, d.last_seen,"
    " a.inventory_number, a.location, a.building, a.rack, a.room,"
    " a.responsible_person,"
    " u.switch_ip AS uplink_switch, u.port_name AS uplink_port"
)

# LEFT JOIN device_uplinks — привязка к порту коммутатора (пункт 5.3);
# device_id — первичный ключ таблицы, строка не более одной на устройство.
_DEVICE_FROM = (
    "FROM devices d"
    " LEFT JOIN assets a ON a.device_id = d.id"
    " LEFT JOIN device_uplinks u ON u.device_id = d.id"
)

# Флаги обогащения для индикатора полноты (пункт 2.7): есть ли у
# устройства SSH host keys, TLS-сертификат и инвентарь агента
# (agents.latest_inventory_json — пустой '{}' означает «нет данных»).
# Таблица ``agents`` существует только в серверной схеме; в клиентских
# БД (CLI-скан без сервера) флаг инвентаря агента честно равен 0.
def _enrich_flags_sql(conn):
    flags = (
        ", EXISTS (SELECT 1 FROM device_ssh_keys sk"
        " WHERE sk.device_id = d.id) AS has_ssh_keys"
        ", EXISTS (SELECT 1 FROM device_certificates dc"
        " WHERE dc.device_id = d.id) AS has_certificate"
    )
    has_agents = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table'"
        " AND name = 'agents'"
    ).fetchone()
    if has_agents:
        flags += (
            ", EXISTS (SELECT 1 FROM agents ag"
            " WHERE ag.device_id = d.id"
            " AND ag.latest_inventory_json IS NOT NULL"
            " AND ag.latest_inventory_json NOT IN ('', '{}', 'null'))"
            " AS has_agent_inventory"
        )
    else:
        flags += ", 0 AS has_agent_inventory"
    return flags

# Колонки текстового поиска q. SQLite LOWER/LIKE регистронезависимы для ASCII;
# для не-ASCII регистра точное совпадение подстрок всё равно работает.
_DEVICE_Q_COLUMNS = (
    "d.current_ip", "d.primary_mac", "d.hostname", "d.friendly_name",
    "d.manufacturer", "d.device_type", "d.model", "d.os",
    "a.inventory_number", "a.location", "a.responsible_person",
    "a.building", "a.rack",
)


def _parse_open_ports(raw):
    """Содержимое колонки devices.open_ports -> список портов.

    Пустое/битое JSON — пустой список: дашборд показывает «—», а не падает.
    """
    if not raw:
        return []
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _port_numbers(dev):
    """Номера открытых портов устройства снимка скана (для сравнения)."""
    numbers = set()
    for item in dev.get("open_ports") or []:
        if isinstance(item, dict):
            try:
                numbers.add(int(item.get("port")))
            except (TypeError, ValueError):
                continue
    return numbers


def clamp_page_limit(limit, offset=0):
    """Приводит limit/offset к допустимым целым числам.

    Бросает ValueError при нечисловом значении, limit < 1 или offset < 0.
    limit ограничен сверху MAX_PAGE_LIMIT. Возвращает (limit, offset).
    """
    try:
        limit = int(limit)
        offset = int(offset)
    except (TypeError, ValueError):
        raise ValueError("limit и offset должны быть целыми числами")
    if limit < 1:
        raise ValueError("limit должен быть не меньше 1")
    if offset < 0:
        raise ValueError("offset не может быть отрицательным")
    return min(limit, MAX_PAGE_LIMIT), offset


def _device_order_by(sort):
    """Строит ORDER BY из параметра sort; '-поле' — сортировка по убыванию.

    Пустой sort — прежний порядок дашборда (занятые/конфликт вначале, затем
    по last_seen). Неизвестное поле — ValueError (защита от инъекций).
    """
    if not sort:
        return (
            "ORDER BY CASE WHEN d.status IN ('occupied', 'conflict')"
            " THEN 0 ELSE 1 END,"
            " CASE WHEN d.current_ip IS NULL OR d.current_ip = ''"
            " THEN 1 ELSE 0 END, d.last_seen DESC, d.id"
        )
    parts = []
    for token in str(sort).split(","):
        token = token.strip()
        if not token:
            continue
        descending = token.startswith("-")
        field = token[1:].strip() if descending else token
        column = DEVICE_SORT_FIELDS.get(field)
        if column is None:
            raise ValueError(f"Недопустимое поле сортировки: {field!r}")
        if field == "availability":
            # Устройства без сканов (availability_pct IS NULL) не считаются
            # ни худшими, ни лучшими: всегда в конце списка.
            nulls_last = ("CASE WHEN availability_pct IS NULL"
                          " THEN 1 ELSE 0 END ASC")
            direction = "DESC" if descending else "ASC"
            parts.append(f"{nulls_last}, {column} {direction}")
        else:
            parts.append(f"{column} DESC" if descending else f"{column} ASC")
    if not parts:
        raise ValueError("Не указано поле сортировки")
    # d.id в конце — детерминированный тай-брейк для стабильной пагинации.
    return "ORDER BY " + ", ".join(parts) + ", d.id"


def query_devices(conn, status=None, q=None, sort=None,
                  limit=DEFAULT_PAGE_LIMIT, offset=0,
                  availability_below=None, availability_days=None,
                  has_ports=None, port=None):
    """Устройства с фильтрами, сортировкой, пагинацией и доступностью.

    Возвращает (items, total): items — запрошенная страница, total — полное
    число устройств, попавших под фильтр (независимо от limit/offset).
    ``limit=None`` — выгрузка всех строк без пагинации (экспорт, этап 3.4).

    Доступность (направление 2, п. 2.2): каждая строка дополняется
    ``availability_pct`` (% сканов «в сети» за окно ``availability_days``
    дней, по умолчанию 30) и ``availability_scans`` (число сканов в окне).
    ``availability_below`` оставляет только устройства с доступностью ниже
    порога (0–100); устройства без сканов в окно «проблемных» не попадают —
    о них просто нет данных.

    Порты (ступень 1 дашборда): ``has_ports`` оставляет только устройства с
    непустым ``open_ports``; ``port`` (1–65535) — устройства, у которых этот
    порт открыт (SQLite json_each). Каждая строка дополняется ``open_ports``
    (список) и ``ports_count``.
    """
    if limit is not None:
        limit, offset = clamp_page_limit(limit, offset)
    order_sql = _device_order_by(sort)  # валидация сортировки до запросов
    try:
        days = (db.AVAILABILITY_DEFAULT_DAYS
                if availability_days is None
                else int(availability_days))
    except (TypeError, ValueError):
        raise ValueError("availability_days должно быть целым числом")
    if not 1 <= days <= db.AVAILABILITY_MAX_DAYS:
        raise ValueError(
            "availability_days должно быть от 1 до "
            f"{db.AVAILABILITY_MAX_DAYS}"
        )
    below = None
    if availability_below is not None:
        try:
            below = float(availability_below)
        except (TypeError, ValueError):
            raise ValueError(
                "availability_below должно быть числом от 0 до 100"
            )
        if not 0.0 <= below <= 100.0:
            raise ValueError(
                "availability_below должно быть числом от 0 до 100"
            )
    cutoff = iso_utc(utc_now() - timedelta(days=days))
    online_sql = ", ".join(
        "'{}'".format(status_name) for status_name in db.ONLINE_STATUSES
    )
    # Агрегат по сканам «в сети» за окно: один LEFT JOIN вместо
    # N+1 запросов на страницу устройств.
    from_sql = (
        _DEVICE_FROM
        + " LEFT JOIN device_ports dp ON dp.device_id = d.id"
        + " LEFT JOIN ("
        " SELECT sd.device_id,"
        "  COUNT(*) AS av_scans,"
        "  SUM(CASE WHEN sd.status IN (" + online_sql + ")"
        "   THEN 1 ELSE 0 END) AS av_online"
        " FROM scan_devices sd"
        " JOIN scan_runs sr ON sr.id = sd.run_id"
        " WHERE sd.device_id IS NOT NULL AND sr.started_at >= ?"
        " GROUP BY sd.device_id"
        " ) av ON av.device_id = d.id"
    )
    params = [cutoff]
    conditions = []
    if status:
        conditions.append("d.status = ?")
        params.append(str(status))
    if q:
        needle = f"%{str(q).strip().lower()}%"
        like_parts = " OR ".join(
            f"LOWER({column}) LIKE ?" for column in _DEVICE_Q_COLUMNS
        )
        conditions.append(f"({like_parts})")
        params.extend([needle] * len(_DEVICE_Q_COLUMNS))
    if below is not None:
        conditions.append(
            "av.av_scans > 0"
            " AND (100.0 * av.av_online / av.av_scans) < ?"
        )
        params.append(below)
    if has_ports:
        conditions.append(
            "dp.open_ports IS NOT NULL AND dp.open_ports != '[]'"
        )
    if port is not None:
        try:
            port_number = int(port)
        except (TypeError, ValueError):
            raise ValueError("port должен быть целым числом")
        if not 1 <= port_number <= 65535:
            raise ValueError("port должен быть от 1 до 65535")
        conditions.append(
            "EXISTS (SELECT 1 FROM json_each(dp.open_ports) p"
            " WHERE json_extract(p.value, '$.port') = ?)"
        )
        params.append(port_number)
    where_sql = " WHERE " + " AND ".join(conditions) if conditions else ""

    started = time.perf_counter()
    total = conn.execute(
        f"SELECT COUNT(*) AS n {from_sql}{where_sql}", params
    ).fetchone()["n"]
    columns = _DEVICE_COLUMNS + _enrich_flags_sql(conn) + (
        ", dp.open_ports,"
        " CASE WHEN av.av_scans > 0"
        " THEN ROUND(100.0 * av.av_online / av.av_scans, 1)"
        " END AS availability_pct,"
        " av.av_scans AS availability_scans"
    )
    select_sql = (
        f"SELECT {columns} {from_sql}{where_sql} {order_sql}"
    )
    if limit is None:
        rows = conn.execute(select_sql, params).fetchall()
    else:
        rows = conn.execute(
            select_sql + " LIMIT ? OFFSET ?", params + [limit, offset]
        ).fetchall()
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    if elapsed_ms >= _SLOW_QUERY_MS:
        logger.warning(
            "Тяжёлый запрос устройств: %.1f мс, всего %s строк "
            "(фильтр status=%s, q=%s)",
            elapsed_ms, total, status, q,
        )
    else:
        logger.debug(
            "Запрос устройств выполнен: %.1f мс, строк %s из %s",
            elapsed_ms, len(rows), total,
        )
    items = []
    for row in rows:
        item = dict(row)
        item["open_ports"] = _parse_open_ports(item.pop("open_ports", None))
        item["ports_count"] = len(item["open_ports"])
        # Индикатор полноты карточки (пункт 2.7): X из 12 полей
        # заполнено и чем — сканером, агентом или вручную.
        item["completeness"] = device_completeness(
            completeness_from_row(item)
        )
        items.append(item)
    return items, int(total)


# --- Предложения дедупликации (план развития, п. 2.8) ---

def dedup_registry_records(conn):
    """Записи реестра для предложений дедупликации (план, п. 2.8).

    Для каждого устройства собирает hostname, все наблюдавшиеся MAC
    (primary + mac_addresses), текущий IP, открытые порты
    (device_ports) и отпечатки SSH host keys (device_ssh_keys).
    Формат записей — вход для ``dedup.find_dedup_suggestions``.
    """
    rows = conn.execute(
        "SELECT d.id, d.hostname, d.primary_mac AS mac,"
        " d.current_ip AS ip, d.status"
        " FROM devices d ORDER BY d.id"
    ).fetchall()
    devices = []
    for row in rows:
        device = dict(row)
        device["macs"] = [device.pop("mac")] if device.get("mac") else []
        device["ports"] = []
        device["ssh_keys"] = []
        devices.append(device)
    if not devices:
        return devices

    mac_rows = conn.execute(
        "SELECT device_id, mac FROM mac_addresses ORDER BY device_id, id"
    ).fetchall()
    extra_macs = {}
    for row in mac_rows:
        extra_macs.setdefault(row["device_id"], []).append(row["mac"])

    ports_rows = conn.execute(
        "SELECT device_id, open_ports FROM device_ports"
    ).fetchall()
    ports_map = {
        row["device_id"]: _parse_open_ports(row["open_ports"])
        for row in ports_rows
    }

    key_rows = conn.execute(
        "SELECT device_id, fingerprint FROM device_ssh_keys"
        " WHERE fingerprint != '' ORDER BY device_id, port"
    ).fetchall()
    keys_map = {}
    for row in key_rows:
        keys_map.setdefault(row["device_id"], []).append(row["fingerprint"])

    for device in devices:
        # primary_mac дублируется в mac_addresses: убираем повторы,
        # сохраняя исходный порядок (первый MAC — primary).
        macs, seen = [], set()
        for value in device["macs"] + extra_macs.get(device["id"], []):
            key = str(value or "").strip().upper()
            if key and key not in seen:
                seen.add(key)
                macs.append(value)
        device["macs"] = macs
        device["ports"] = sorted(_port_numbers(
            {"open_ports": ports_map.get(device["id"], [])}
        ))
        device["ssh_keys"] = keys_map.get(device["id"], [])
    return devices


def query_dedup_suggestions(conn, limit=None, offset=0):
    """Предложения дедупликации с пагинацией (план, п. 2.8).

    Возвращает (items, total): items — запрошенная страница предложений
    (отсортированы по уверенности: high раньше medium), total — полное
    число предложений. ``limit=None`` — все предложения без пагинации.
    Число записей реестра невелико, поэтому сравнение пар и пагинация
    выполняются в Python (``dedup.find_dedup_suggestions``).
    """
    suggestions = dedup.find_dedup_suggestions(dedup_registry_records(conn))
    total = len(suggestions)
    if limit is None:
        return suggestions[offset:], total
    return suggestions[offset:offset + limit], total
def enrichment_gaps(conn, status=None):
    """Отчёт «пробелы обогащения» по сети (пункт 2.7).

    Заполненность каждого поля карточки (с источником: сканер/агент/
    вручную) и устройства с наименьшей полнотой. ``status`` фильтрует
    реестр (например, только online-устройства).
    """
    conditions = []
    params = []
    if status:
        conditions.append("d.status = ?")
        params.append(str(status))
    where_sql = " WHERE " + " AND ".join(conditions) if conditions else ""
    flags_sql = _enrich_flags_sql(conn)
    rows = conn.execute(
        f"SELECT {_DEVICE_COLUMNS}{flags_sql}, dp.open_ports"
        f" {_DEVICE_FROM} LEFT JOIN device_ports dp"
        " ON dp.device_id = d.id"
        f"{where_sql}",
        params,
    ).fetchall()
    devices = []
    for row in rows:
        item = dict(row)
        item["open_ports"] = _parse_open_ports(item.pop("open_ports", None))
        item["completeness"] = device_completeness(
            completeness_from_row(item)
        )
        devices.append(item)
    return network_gaps(devices)


def query_agents(conn, status=None, limit=DEFAULT_PAGE_LIMIT, offset=0,
                 stale_after_seconds=900, now=None):
    """Агенты с фильтром по статусу и пагинацией.

    Статус агента вычисляется (online/offline/pending), поэтому фильтрация
    и пагинация выполняются в Python после расчёта статусов: число агентов
    обычно невелико. Возвращает (items, total).
    """
    limit, offset = clamp_page_limit(limit, offset)
    agents = list_agents(conn, stale_after_seconds=stale_after_seconds, now=now)
    if status:
        wanted = str(status).strip().lower()
        agents = [agent for agent in agents if agent["status"] == wanted]
    total = len(agents)
    return agents[offset:offset + limit], total


def query_scan_runs(conn, limit=20, offset=0):
    """История сканирований с пагинацией. Возвращает (items, total)."""
    limit, offset = clamp_page_limit(limit, offset)
    total = conn.execute("SELECT COUNT(*) AS n FROM scan_runs").fetchone()["n"]
    rows = conn.execute(
        """
        SELECT id, started_at, finished_at, subnet, mode, total_hosts,
               online_count, offline_count, conflict_count, duration_sec
        FROM scan_runs
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        (limit, offset),
    ).fetchall()
    return [dict(row) for row in rows], int(total)


def _run_summary_row(conn, run_id):
    """Сводка одного скана (строка scan_runs по id) или None."""
    row = conn.execute(
        """
        SELECT id, started_at, finished_at, subnet, mode, total_hosts,
               online_count, offline_count, conflict_count, duration_sec
        FROM scan_runs WHERE id = ?
        """,
        (run_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def _load_run_devices(conn, run_id):
    """Устройства снимка как {ip: dev}; битый raw_json пропускается."""
    rows = conn.execute(
        "SELECT ip, raw_json FROM scan_devices WHERE run_id = ? ORDER BY id",
        (run_id,),
    ).fetchall()
    devices = {}
    for row in rows:
        try:
            dev = json.loads(row["raw_json"])
        except (TypeError, ValueError):
            continue
        ip = str(dev.get("ip") or row["ip"] or "").strip()
        if ip:
            devices[ip] = dev
    return devices


def _ip_sort_key(ip):
    """Ключ сортировки: IPv4 по октетам, остальное — лексикой в конец."""
    text = str(ip or "")
    parts = text.split(".")
    if len(parts) == 4 and all(part.isascii() and part.isdigit()
                               for part in parts):
        return (0, tuple(int(part) for part in parts), "")
    return (1, text)


# Поля, сравниваемые между сканами (вкладка «История сканов» дашборда).
SCAN_COMPARE_FIELDS = ("status", "hostname", "macs", "manufacturer",
                       "model", "os", "device_type")


def compare_scans(conn, run_a, run_b):
    """Сравнение двух снимков: A — более старый, B — более новый.

    Возвращает сводки обоих сканов и три группы изменений: ``added``
    (появились в B), ``removed`` (исчезли из B), ``changed`` (отличаются
    поля из SCAN_COMPARE_FIELDS; наборы MAC сравниваются без учёта
    порядка; открытые порты — как множества номеров портов). None, если
    один из сканов не найден.
    """
    summary_a = _run_summary_row(conn, run_a)
    summary_b = _run_summary_row(conn, run_b)
    if summary_a is None or summary_b is None:
        return None
    devices_a = _load_run_devices(conn, run_a)
    devices_b = _load_run_devices(conn, run_b)

    def brief(dev):
        return {
            "ip": str(dev.get("ip") or ""),
            "hostname": str(dev.get("hostname") or ""),
            "macs": list(dev.get("macs") or []),
            "status": str(dev.get("status") or ""),
        }

    ips_a, ips_b = set(devices_a), set(devices_b)
    added = [brief(devices_b[ip])
             for ip in sorted(ips_b - ips_a, key=_ip_sort_key)]
    removed = [brief(devices_a[ip])
               for ip in sorted(ips_a - ips_b, key=_ip_sort_key)]
    changed = []
    for ip in sorted(ips_a & ips_b, key=_ip_sort_key):
        dev_a, dev_b = devices_a[ip], devices_b[ip]
        fields = []
        for field in SCAN_COMPARE_FIELDS:
            old_val = dev_a.get(field)
            new_val = dev_b.get(field)
            if field == "macs":
                if sorted(old_val or []) != sorted(new_val or []):
                    fields.append({"field": field,
                                   "from": list(old_val or []),
                                   "to": list(new_val or [])})
            elif str(old_val or "") != str(new_val or ""):
                fields.append({"field": field,
                               "from": str(old_val or ""),
                               "to": str(new_val or "")})
        # Открытые порты (ступень 1 дашборда): сравниваются как множества
        # номеров портов снимков.
        ports_a = _port_numbers(dev_a)
        ports_b = _port_numbers(dev_b)
        if ports_a != ports_b:
            fields.append({"field": "ports",
                           "from": sorted(ports_a),
                           "to": sorted(ports_b)})
        if fields:
            entry = brief(dev_b)
            entry["changes"] = fields
            changed.append(entry)
    return {
        "run_a": summary_a,
        "run_b": summary_b,
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def get_scan_snapshot(conn, run_id):
    """Снимок скана по id (scan_runs + scan_devices.raw_json) или None.

    Формат снимка совпадает с восстановлением ``db._run_to_snapshot``:
    используется отчётами API (/api/reports/download) и тестами.
    """
    row = _run_summary_row(conn, run_id)
    if row is None:
        return None
    devices = []
    for drow in conn.execute(
        "SELECT raw_json FROM scan_devices WHERE run_id = ? ORDER BY id",
        (run_id,),
    ).fetchall():
        try:
            devices.append(json.loads(drow["raw_json"]))
        except (TypeError, ValueError):
            continue
    return {
        "timestamp": row["started_at"],
        "subnet": row["subnet"],
        "mode": row["mode"],
        "total_hosts": row["total_hosts"],
        "online_count": row["online_count"],
        "offline_count": row["offline_count"],
        "conflict_count": row["conflict_count"],
        "duration_sec": row["duration_sec"],
        "devices": devices,
    }


def list_scan_snapshots_upto(conn, run_id, limit=30):
    """Снимки сканов до и включая run_id: старые → новые (timeline)."""
    rows = conn.execute(
        "SELECT id FROM scan_runs WHERE id <= ? ORDER BY id DESC LIMIT ?",
        (int(run_id), int(limit)),
    ).fetchall()
    snapshots = []
    for rrow in reversed(rows):
        snap = get_scan_snapshot(conn, rrow["id"])
        if snap is not None:
            snapshots.append(snap)
    return snapshots


def previous_scan_snapshot(conn, run_id):
    """Снимок скана, непосредственно предшествующего run_id, или None."""
    row = conn.execute(
        "SELECT id FROM scan_runs WHERE id < ? ORDER BY id DESC LIMIT 1",
        (int(run_id),),
    ).fetchone()
    if row is None:
        return None
    return get_scan_snapshot(conn, row["id"])


# --- События (этап 3.2: вкладка «События/алерты»; R24) ----------------------

# Допустимые состояния ack/resolve workflow (вкладка «События» дашборда).
EVENT_STATES = ("open", "ack", "resolved")


def query_events(conn, event_type=None, limit=DEFAULT_PAGE_LIMIT, offset=0,
                 state=None, device_id=None):
    """События из таблицы events с фильтрами и пагинацией.

    Возвращает (items, total). К событиям присоединяются hostname и
    friendly_name устройства (events.device_id -> devices) и состояние
    ack/resolve из event_states (событие без строки считается 'open').
    Фильтры event_type и state точные; state='open' включает и события
    без строки в event_states; device_id — события конкретного устройства.
    ``limit=None`` — выгрузка всех строк без пагинации (экспорт, 3.4).
    """
    if limit is not None:
        limit, offset = clamp_page_limit(limit, offset)
    conditions = []
    params = []
    if event_type:
        conditions.append("e.event_type = ?")
        params.append(str(event_type))
    if device_id is not None:
        conditions.append("e.device_id = ?")
        params.append(int(device_id))
    if state:
        if state == "open":
            conditions.append("(es.event_id IS NULL OR es.state = 'open')")
        else:
            conditions.append("es.state = ?")
            params.append(str(state))
    where_sql = " WHERE " + " AND ".join(conditions) if conditions else ""

    total = conn.execute(
        "SELECT COUNT(*) AS n FROM events e"
        " LEFT JOIN event_states es ON es.event_id = e.id"
        f"{where_sql}",
        params,
    ).fetchone()["n"]
    select_sql = f"""
        SELECT e.id, e.created_at, e.event_type, e.device_id, e.ip,
               e.details, d.hostname, d.friendly_name,
               COALESCE(es.state, 'open') AS ack_state,
               es.actor AS ack_actor, es.updated_at AS ack_updated_at
        FROM events e
        LEFT JOIN devices d ON d.id = e.device_id
        LEFT JOIN event_states es ON es.event_id = e.id
        {where_sql}
        ORDER BY e.id DESC
    """
    if limit is None:
        rows = conn.execute(select_sql, params).fetchall()
    else:
        rows = conn.execute(
            select_sql + " LIMIT ? OFFSET ?", params + [limit, offset]
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["hostname"] = item.get("hostname") or ""
        item["friendly_name"] = item.get("friendly_name") or ""
        item["ack_state"] = item.get("ack_state") or "open"
        items.append(item)
    return items, int(total)


def count_devices(conn):
    """Всего устройств в базе (метрика ``ncheck_devices_total``, п. 3.2).

    При недоступной таблице (старая БД без миграций) возвращает 0 —
    счётчик метрик не должен ронять ``/metrics``.
    """
    try:
        return int(conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0])
    except Exception:
        logger.debug("Таблица devices недоступна для счётчика метрик",
                     exc_info=True)
        return 0


# Направление 1, п. 1.2: единая лента изменений сети — хронология
# инвентарных событий. Источники уже наполняются существующими
# механизмами (record_event, record_device_changes, регистрация агента);
# здесь — только чтение, без новых таблиц и миграций.
CHANGE_EVENT_TYPES = (
    "DEVICE_NEW",
    "DEVICE_OFFLINE",
    "DEVICE_ONLINE",
    "IP_CONFLICT",
    "UPLINK_CHANGED",
    "CERT_EXPIRING",
)

# Нормализованные типы строк device_changes и agents в объединении.
FIELD_CHANGE_TYPE = "FIELD_CHANGE"
AGENT_REGISTERED_TYPE = "AGENT_REGISTERED"

# Объединение трёх источников в плоский набор колонок (kind/source_id/ts/
# device_id/ip/event_type/field/old_value/new_value/details/hostname/
# friendly_name). Плейсхолдеры IN — первое звено параметров запроса.
_CHANGES_UNION_SQL = """
    SELECT 'event' AS kind, e.id AS source_id, e.created_at AS ts,
           e.device_id AS device_id, e.ip AS ip,
           e.event_type AS event_type, '' AS field,
           '' AS old_value, '' AS new_value,
           COALESCE(e.details, '') AS details,
           COALESCE(d.hostname, '') AS hostname,
           COALESCE(d.friendly_name, '') AS friendly_name
    FROM events e
    LEFT JOIN devices d ON d.id = e.device_id
    WHERE e.event_type IN ({placeholders})
    UNION ALL
    SELECT 'field_change', dc.id, COALESCE(dc.changed_at, ''),
           dc.device_id, dc.ip,
           '{field_type}', COALESCE(dc.field, ''),
           COALESCE(dc.old_value, ''), COALESCE(dc.new_value, ''),
           '',
           COALESCE(d.hostname, ''), COALESCE(d.friendly_name, '')
    FROM device_changes dc
    LEFT JOIN devices d ON d.id = dc.device_id
    UNION ALL
    SELECT 'agent_registration', a.id, COALESCE(a.created_at, ''),
           a.device_id, a.last_ip,
           '{agent_type}', '', '', '',
           'agent ' || COALESCE(a.agent_id, ''),
           COALESCE(a.hostname, ''), COALESCE(d.friendly_name, '')
    FROM agents a
    LEFT JOIN devices d ON d.id = a.device_id
"""


def query_changes(conn, event_type=None, device=None, ts_from=None,
                  ts_to=None, limit=DEFAULT_PAGE_LIMIT, offset=0):
    """Единая лента изменений сети (направление 1, п. 1.2).

    Одна хронология инвентарных изменений: события типов изменения
    (DEVICE_NEW/DEVICE_OFFLINE/DEVICE_ONLINE/IP_CONFLICT/UPLINK_CHANGED/
    CERT_EXPIRING), пополевиные изменения из ``device_changes`` (IP, имя,
    MAC, статус, ОС, порты) и новые регистрации агентов. Возвращает
    ``(items, total)``, свежие сверху.

    Фильтры: ``event_type`` — точный тип (включая нормализованные
    ``FIELD_CHANGE`` и ``AGENT_REGISTERED``); ``device`` — id устройства
    (целое) либо IP; ``ts_from``/``ts_to`` — ISO-метки (границы
    включительно). ``limit=None`` — выгрузка без пагинации (отчёты).
    """
    if limit is not None:
        limit, offset = clamp_page_limit(limit, offset)
    placeholders = ",".join("?" for _ in CHANGE_EVENT_TYPES)
    union_sql = _CHANGES_UNION_SQL.format(
        placeholders=placeholders,
        field_type=FIELD_CHANGE_TYPE,
        agent_type=AGENT_REGISTERED_TYPE,
    )
    conditions = []
    params = list(CHANGE_EVENT_TYPES)
    if event_type:
        conditions.append("c.event_type = ?")
        params.append(str(event_type))
    if device is not None:
        device = str(device).strip()
        if device.isdigit():
            conditions.append("c.device_id = ?")
            params.append(int(device))
        else:
            conditions.append("c.ip = ?")
            params.append(device)
    if ts_from:
        conditions.append("c.ts >= ?")
        params.append(iso_utc(parse_time(ts_from)))
    if ts_to:
        conditions.append("c.ts <= ?")
        params.append(iso_utc(parse_time(ts_to)))
    where_sql = " WHERE " + " AND ".join(conditions) if conditions else ""

    total = conn.execute(
        f"SELECT COUNT(*) AS n FROM ({union_sql}) c{where_sql}", params
    ).fetchone()["n"]
    # REPLACE нормализует «дефис-пробел» datetime('now') к ISO-форме,
    # иначе лексикографическая сортировка строк смешала бы форматы.
    order_sql = " ORDER BY REPLACE(c.ts, ' ', 'T') DESC, c.source_id DESC"
    select_sql = f"SELECT c.* FROM ({union_sql}) c{where_sql}{order_sql}"
    if limit is None:
        rows = conn.execute(select_sql, params).fetchall()
    else:
        rows = conn.execute(
            select_sql + " LIMIT ? OFFSET ?", params + [limit, offset]
        ).fetchall()
    return [dict(row) for row in rows], int(total)


def build_overview(conn, stale_after_seconds=900, now=None):
    """Сводка для KPI-карточек дашборда."""
    now_dt = parse_time(now) if now is not None else utc_now()
    agents = list_agents(conn, stale_after_seconds, now=now_dt)
    agent_counts = {"total": len(agents), "online": 0, "offline": 0,
                    "pending": 0}
    for agent in agents:
        agent_counts[agent["status"]] = agent_counts.get(agent["status"], 0) + 1

    status_rows = conn.execute(
        "SELECT status, COUNT(*) AS cnt FROM devices GROUP BY status"
    ).fetchall()
    by_status = {row["status"] or "": row["cnt"] for row in status_rows}
    total_devices = sum(by_status.values())
    online_devices = by_status.get("occupied", 0) + by_status.get("conflict", 0)
    offline_devices = by_status.get("offline", 0)

    scan_total = conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
    last_scan_row = conn.execute(
        "SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    last_scan = dict(last_scan_row) if last_scan_row else None

    # Предупреждение об истечении API-ключей (пункт 4.4): число активных
    # ключей с TTL, истекающих в ближайшие API_KEY_EXPIRY_WARN_DAYS дней
    # (баннер дашборда).
    expiring_keys = auth.list_expiring_api_keys(conn, now=now_dt)

    return {
        "time": iso_utc(now_dt),
        "version": __version__,
        "devices": {
            "total": total_devices,
            "online": online_devices,
            "offline": offline_devices,
            "conflict": by_status.get("conflict", 0),
        },
        "agents": agent_counts,
        "scans": {
            "total": scan_total,
            "last": last_scan,
        },
        "api_keys": {
            "expiring_soon": len(expiring_keys),
            "warn_days": auth.API_KEY_EXPIRY_WARN_DAYS,
        },
    }


# --- Развитие дашборда: аналитика, карточка устройства, ack событий ---------

def _top_device_groups(conn, column, limit=8):
    """Топ значений колонки devices (пустое значение -> 'Неизвестно')."""
    rows = conn.execute(
        f"""
        SELECT COALESCE(NULLIF(TRIM({column}), ''), 'Неизвестно') AS name,
               COUNT(*) AS cnt
        FROM devices
        GROUP BY name
        ORDER BY cnt DESC, name
        LIMIT ?
        """,
        (int(limit),),
    ).fetchall()
    return [{"name": row["name"], "count": row["cnt"]} for row in rows]


def _daily_event_counts(conn, now_dt, days):
    """Число событий по дням за последние ``days`` дней (пустые дни включены)."""
    since = (now_dt - timedelta(days=days - 1)).date()
    rows = conn.execute(
        """
        SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM events
        WHERE substr(created_at, 1, 10) >= ?
        GROUP BY day
        """,
        (since.isoformat(),),
    ).fetchall()
    counts = {row["day"]: row["cnt"] for row in rows}
    result = []
    day = since
    while day <= now_dt.date():
        key = day.isoformat()
        result.append({"day": key, "count": counts.get(key, 0)})
        day += timedelta(days=1)
    return result


def build_stats(conn, scans_limit=30, events_days=14, now=None):
    """Данные вкладки «Аналитика» дашборда.

    timeline — последние ``scans_limit`` сканов в хронологическом порядке;
    by_status/by_os/by_manufacturer/by_type — распределение активов;
    events — активность событий: по типам (с числом открытых), по дням
    за последние ``events_days`` дней и итоговые состояния ack/resolve.
    """
    now_dt = parse_time(now) if now is not None else utc_now()
    scans_limit = max(1, min(int(scans_limit), 200))
    events_days = max(1, min(int(events_days), 90))

    rows = conn.execute(
        """
        SELECT id, started_at, finished_at, subnet, total_hosts,
               online_count, offline_count, conflict_count
        FROM scan_runs
        ORDER BY id DESC
        LIMIT ?
        """,
        (scans_limit,),
    ).fetchall()
    timeline = [dict(row) for row in reversed(rows)]

    status_rows = conn.execute(
        """
        SELECT COALESCE(NULLIF(TRIM(status), ''), 'неизвестно') AS status,
               COUNT(*) AS cnt
        FROM devices GROUP BY status ORDER BY cnt DESC, status
        """
    ).fetchall()
    by_status = {row["status"]: row["cnt"] for row in status_rows}

    type_rows = conn.execute(
        """
        SELECT e.event_type AS type, COUNT(*) AS cnt,
               SUM(CASE WHEN es.event_id IS NULL OR es.state = 'open'
                        THEN 1 ELSE 0 END) AS open_cnt
        FROM events e
        LEFT JOIN event_states es ON es.event_id = e.id
        GROUP BY e.event_type
        ORDER BY cnt DESC, type
        """
    ).fetchall()
    by_type = [
        {"type": row["type"], "count": row["cnt"], "open": row["open_cnt"]}
        for row in type_rows
    ]

    state_rows = conn.execute(
        """
        SELECT COALESCE(es.state, 'open') AS state, COUNT(*) AS cnt
        FROM events e
        LEFT JOIN event_states es ON es.event_id = e.id
        GROUP BY state
        """
    ).fetchall()
    state_totals = {row["state"]: row["cnt"] for row in state_rows}

    agent_os = {}
    for row in conn.execute("SELECT latest_inventory_json FROM agents"):
        try:
            inventory = json.loads(row["latest_inventory_json"] or "{}")
        except (TypeError, ValueError):
            continue
        name = str(inventory.get("os_name") or "").strip() or "Неизвестно"
        agent_os[name] = agent_os.get(name, 0) + 1
    agents_by_os = [
        {"name": name, "count": count}
        for name, count in sorted(agent_os.items(),
                                  key=lambda kv: (-kv[1], kv[0]))[:8]
    ]

    return {
        "generated_at": iso_utc(now_dt),
        "timeline": timeline,
        "devices": {
            "by_status": by_status,
            "by_os": _top_device_groups(conn, "os"),
            "by_manufacturer": _top_device_groups(conn, "manufacturer"),
            "by_type": _top_device_groups(conn, "device_type"),
        },
        "agents": {"by_os": agents_by_os},
        "events": {
            "by_type": by_type,
            "daily": _daily_event_counts(conn, now_dt, events_days),
            "open": state_totals.get("open", 0),
            "acked": state_totals.get("ack", 0),
            "resolved": state_totals.get("resolved", 0),
        },
    }


_DEVICE_DETAIL_COLUMNS = (
    "d.id, d.uid, d.current_ip AS ip, d.primary_mac AS mac, d.hostname,"
    " d.friendly_name, d.manufacturer, d.device_type, d.model, d.os,"
    " d.confidence, d.status, d.first_seen, d.last_seen, d.notes,"
    " a.inventory_number, a.location, a.building, a.rack, a.room,"
    " a.responsible_person"
)

# Поля сравнения снимков скана для карточки устройства:
# (ключ, метка для UI, геттер из raw_json, колонка devices).
_DEVICE_CHANGE_FIELDS = (
    ("ip", "IP", lambda raw: str(raw.get("ip") or ""), "ip"),
    ("status", "Статус", lambda raw: str(raw.get("status") or ""), "status"),
    ("hostname", "Имя хоста",
     lambda raw: str(raw.get("hostname") or ""), "hostname"),
    ("mac", "MAC",
     lambda raw: ", ".join(raw.get("macs") or []), "mac"),
    ("os", "ОС", lambda raw: str(raw.get("os") or ""), "os"),
)


def _has_agent_inventory(conn, device_id):
    """Есть ли у устройства инвентарь от агента (пункт 2.7).

    Пустой ``latest_inventory_json`` (``''``/``'{}'``/``'null'``)
    означает «агент ещё не отчитался» и полнотой не считается.
    """
    row = conn.execute(
        "SELECT 1 FROM agents WHERE device_id = ?"
        " AND latest_inventory_json IS NOT NULL"
        " AND latest_inventory_json NOT IN ('', '{}', 'null') LIMIT 1",
        (int(device_id),),
    ).fetchone()
    return row is not None


def device_detail(conn, device_id):
    """Карточка устройства: текущие данные, история сканов, изменения
    между двумя последними сканами, метрика доступности, TLS-сертификаты
    и события устройства.

    Возвращает None, если устройство не найдено.
    """
    device_id = int(device_id)
    row = conn.execute(
        f"SELECT {_DEVICE_DETAIL_COLUMNS} {_DEVICE_FROM} WHERE d.id = ?",
        (device_id,),
    ).fetchone()
    if row is None:
        return None
    device = dict(row)
    ports_row = conn.execute(
        "SELECT open_ports FROM device_ports WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    device["open_ports"] = _parse_open_ports(
        ports_row["open_ports"] if ports_row else None
    )

    history_rows = conn.execute(
        """
        SELECT sd.id, sd.run_id, sr.started_at, sr.finished_at,
               sd.ip, sd.status, sd.raw_json
        FROM scan_devices sd
        JOIN scan_runs sr ON sr.id = sd.run_id
        WHERE sd.device_id = ?
        ORDER BY sd.id DESC
        LIMIT 50
        """,
        (device_id,),
    ).fetchall()
    history = []
    latest_raw = {}
    previous_raw = {}
    for index, history_row in enumerate(history_rows):
        item = dict(history_row)
        raw = item.pop("raw_json", None)
        try:
            parsed = json.loads(raw) if raw else {}
        except (TypeError, ValueError):
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        if index == 0:
            latest_raw = parsed
        elif index == 1:
            previous_raw = parsed
        # Порты по сканам (ступень 1 дашборда): история карточки показывает,
        # какие порты были у устройства на каждом скане.
        ports = parsed.get("open_ports")
        item["ports"] = ports if isinstance(ports, list) else []
        history.append(item)

    # Изменения — между двумя последними сканами, в которых было устройство.
    changes = []
    if latest_raw and previous_raw:
        for key, label, getter, _column in _DEVICE_CHANGE_FIELDS:
            old = getter(previous_raw)
            new = getter(latest_raw)
            if old != new:
                changes.append(
                    {"field": key, "label": label, "old": old, "new": new}
                )

    appearances = conn.execute(
        "SELECT COUNT(*) AS n FROM scan_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()["n"]

    events, _total = query_events(conn, device_id=device_id, limit=20)

    # Материализованная история изменений полей (направление 2, п. 2.1):
    # «когда устройство сменило IP/имя/MAC» — из device_changes, а не
    # пересчёт между двумя последними сканами.
    change_log, change_total = db.query_device_changes(
        conn, device_id=device_id, limit=20
    )

    # Метрика доступности (направление 2, п. 2.2): % сканов «в сети»
    # за окно по умолчанию и точки для графика в карточке.
    availability = db.device_availability(conn, device_id)

    # TLS-сертификаты (направление 2, п. 2.3): issuer, срок действия и SAN
    # на HTTPS-портах устройства плюс дней до истечения на момент чтения.
    certificates = db.query_device_certificates(conn, device_id=device_id)

    # SSH host keys (направление 2, п. 2.4): устойчивый отпечаток
    # устройства на SSH-портах.
    ssh_keys = db.query_device_ssh_keys(conn, device_id=device_id)

    # Индикатор полноты карточки (пункт 2.7): X из 12 полей заполнено;
    # SSH-ключи и сертификат уже загружены выше, инвентарь агента —
    # отдельный EXISTS-запрос.
    completeness = device_completeness(
        completeness_from_row({
            **device,
            "has_ssh_keys": bool(ssh_keys),
            "has_certificate": bool(certificates),
            "has_agent_inventory": _has_agent_inventory(conn, device_id),
        })
    )

    # Привязка к порту коммутатора (пункт 5.3): данные SNMP-опроса
    # FDB-таблицы управляемых коммутаторов (ncheck/topology.py).
    uplink = topology.get_uplink(conn, device_id)

    return {
        "completeness": completeness,
        "device": device,
        "history": history,
        "appearances": int(appearances),
        "changes": changes,
        "change_log": change_log,
        "change_total": int(change_total),
        "availability": availability,
        "certificates": certificates,
        "ssh_keys": ssh_keys,
        "events": events,
        "uplink": uplink,
    }


def set_event_state(conn, event_id, state, actor="", now=None):
    """Устанавливает состояние ack/resolve события (workflow дашборда).

    ``state`` — одно из EVENT_STATES ('open' возвращает событие в открытые).
    Если событие не найдено — возвращает None. Коммитит транзакцию.
    """
    state = str(state or "").strip()
    if state not in EVENT_STATES:
        raise ValueError("state должен быть одним из: " + ", ".join(EVENT_STATES))
    event_id = int(event_id)
    exists = conn.execute(
        "SELECT id FROM events WHERE id = ?", (event_id,)
    ).fetchone()
    if exists is None:
        return None
    now_dt = parse_time(now) if now is not None else utc_now()
    updated_at = iso_utc(now_dt)
    conn.execute(
        """
        INSERT INTO event_states (event_id, state, actor, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(event_id) DO UPDATE SET
            state = excluded.state,
            actor = excluded.actor,
            updated_at = excluded.updated_at
        """,
        (event_id, state, str(actor or "")[:200], updated_at),
    )
    conn.commit()
    return {
        "event_id": event_id,
        "state": state,
        "actor": str(actor or ""),
        "updated_at": updated_at,
    }


# ---------- Распределённое сканирование агентами (пункт 5.1) ----------

DISPATCH_STATUSES = ("assigned", "completed", "failed", "revoked")


class DispatchError(ValueError):
    """Некорректная операция назначения/результата сегмента."""


class DispatchNotFound(DispatchError):
    """Назначение или агент не найдены."""


class DispatchConflict(DispatchError):
    """Конфликт назначения: дубль сегмента, чужое/завершённое назначение."""


def _canonical_cidr(subnet):
    """Каноническая строка CIDR; DispatchError при некорректном значении."""
    import ipaddress

    try:
        network = ipaddress.ip_network(str(subnet).strip(), strict=False)
    except ValueError as exc:
        raise DispatchError(f"Некорректная подсеть {subnet!r}: {exc}") from exc
    return str(network)


_ASSIGNMENT_SELECT = (
    "SELECT a.*, g.agent_id AS agent_id, g.hostname AS agent_hostname "
    "FROM scan_assignments a "
    "LEFT JOIN agents g ON g.id = a.agent_pk"
)


def _assignment_view(row):
    """Строка scan_assignments -> словарь для API/CLI."""
    return {
        "id": row["id"],
        "subnet": row["subnet"],
        "agent_pk": row["agent_pk"],
        "agent_id": row["agent_id"],
        "hostname": row["agent_hostname"],
        "status": row["status"],
        "assigned_at": row["assigned_at"],
        "assigned_by": row["assigned_by"],
        "claimed_at": row["claimed_at"],
        "completed_at": row["completed_at"],
        "note": row["note"],
    }


def _find_agent_by_id(conn, agent_id):
    return conn.execute(
        "SELECT * FROM agents WHERE agent_id = ?",
        (str(agent_id or "").strip(),),
    ).fetchone()


def create_scan_assignment(conn, subnet, agent_id, actor="cli", now=None,
                           note=""):
    """Назначает сегмент (CIDR) enrolled-агенту.

    Защита от дублей: один и тот же активный сегмент не может быть
    назначен двум агентам (проверка до вставки + уникальный частичный
    индекс ``idx_scan_assignments_active_subnet``). Возвращает
    созданное назначение (словарь вида :func:`_assignment_view`).
    """
    canonical = _canonical_cidr(subnet)
    agent = _find_agent_by_id(conn, agent_id)
    if agent is None:
        raise DispatchNotFound(f"Агент {agent_id} не найден")
    if agent["revoked_at"]:
        raise DispatchConflict(f"Агент {agent_id} отозван")
    active = conn.execute(
        "SELECT id FROM scan_assignments"
        " WHERE subnet = ? AND status = 'assigned'",
        (canonical,),
    ).fetchone()
    if active is not None:
        raise DispatchConflict(
            f"Сегмент {canonical} уже назначен (назначение id={active['id']})"
        )
    now_dt = parse_time(now) if now is not None else utc_now()
    cur = conn.execute(
        """
        INSERT INTO scan_assignments (
            subnet, agent_pk, status, assigned_at, assigned_by, note
        ) VALUES (?, ?, 'assigned', ?, ?, ?)
        """,
        (
            canonical,
            agent["id"],
            iso_utc(now_dt),
            str(actor or "")[:200],
            str(note or "")[:500],
        ),
    )
    conn.commit()
    row = conn.execute(
        _ASSIGNMENT_SELECT + " WHERE a.id = ?", (cur.lastrowid,)
    ).fetchone()
    logger.info(
        "Сегмент назначен: subnet=%s, agent_id=%s, назначение id=%d",
        canonical, agent["agent_id"], cur.lastrowid,
    )
    return _assignment_view(row)


def get_scan_assignment(conn, assignment_id):
    """Назначение по id или None."""
    row = conn.execute(
        _ASSIGNMENT_SELECT + " WHERE a.id = ?",
        (int(assignment_id),),
    ).fetchone()
    return _assignment_view(row) if row is not None else None


def list_scan_assignments(conn, status=None, agent_id=None, subnet=None,
                          limit=DEFAULT_PAGE_LIMIT, offset=0):
    """История назначений с фильтрами. Возвращает (items, total)."""
    where = []
    params = []
    if status is not None:
        status = str(status).strip()
        if status not in DISPATCH_STATUSES:
            raise ValueError(
                "status должен быть одним из: " + ", ".join(DISPATCH_STATUSES)
            )
        where.append("a.status = ?")
        params.append(status)
    if agent_id:
        where.append("g.agent_id = ?")
        params.append(str(agent_id).strip())
    if subnet:
        where.append("a.subnet = ?")
        params.append(_canonical_cidr(subnet))
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(
        "SELECT COUNT(*) AS n FROM scan_assignments a"
        " LEFT JOIN agents g ON g.id = a.agent_pk" + clause,
        params,
    ).fetchone()["n"]
    rows = conn.execute(
        _ASSIGNMENT_SELECT + clause
        + " ORDER BY a.id DESC LIMIT ? OFFSET ?",
        params + [int(limit), int(offset)],
    ).fetchall()
    return [_assignment_view(row) for row in rows], total


def revoke_scan_assignment(conn, assignment_id, actor="cli", now=None):
    """Отзывает активное назначение (сегмент можно назначить другому)."""
    row = conn.execute(
        "SELECT * FROM scan_assignments WHERE id = ?",
        (int(assignment_id),),
    ).fetchone()
    if row is None:
        raise DispatchNotFound(f"Назначение {assignment_id} не найдено")
    if row["status"] != "assigned":
        raise DispatchConflict(
            f"Назначение {assignment_id} уже имеет статус {row['status']}"
        )
    now_dt = parse_time(now) if now is not None else utc_now()
    conn.execute(
        "UPDATE scan_assignments SET status = 'revoked', completed_at = ?"
        " WHERE id = ?",
        (iso_utc(now_dt), row["id"]),
    )
    conn.commit()
    logger.info(
        "Назначение отозвано: id=%d, subnet=%s, actor=%s",
        row["id"], row["subnet"], actor,
    )
    return get_scan_assignment(conn, row["id"])


def fetch_scan_tasks(conn, agent_id, claim_ttl_seconds=3600, now=None):
    """Возвращает активные сегменты агента и заявляет их за собой.

    Назначения с истёкшей заявкой (агент не отчитался за
    ``claim_ttl_seconds``) возвращаются в очередь. Возвращает список
    задач: ``{assignment_id, subnet, assigned_at, claimed_at, note}``.
    """
    agent = _find_agent_by_id(conn, agent_id)
    if agent is None:
        raise DispatchNotFound(f"Агент {agent_id} не найден")
    now_dt = parse_time(now) if now is not None else utc_now()
    now_iso_value = iso_utc(now_dt)
    try:
        ttl = max(1, int(claim_ttl_seconds))
    except (TypeError, ValueError):
        ttl = 3600
    cutoff = iso_utc(now_dt - timedelta(seconds=ttl))
    # Просроченные заявки возвращаем в очередь: агент мог упасть между
    # получением задачи и отправкой отчёта.
    conn.execute(
        "UPDATE scan_assignments SET claimed_at = NULL"
        " WHERE status = 'assigned' AND claimed_at IS NOT NULL"
        " AND claimed_at < ?",
        (cutoff,),
    )
    rows = conn.execute(
        _ASSIGNMENT_SELECT
        + " WHERE a.status = 'assigned' AND a.agent_pk = ?"
        " AND (a.claimed_at IS NULL OR a.claimed_at < ?)"
        " ORDER BY a.assigned_at, a.id",
        (agent["id"], cutoff),
    ).fetchall()
    ids = [row["id"] for row in rows]
    if ids:
        conn.execute(
            "UPDATE scan_assignments SET claimed_at = ?"
            " WHERE id IN (" + ",".join("?" * len(ids)) + ")",
            [now_iso_value] + ids,
        )
    conn.commit()
    return [
        {
            "assignment_id": row["id"],
            "subnet": row["subnet"],
            "assigned_at": row["assigned_at"],
            "claimed_at": now_iso_value,
            "note": row["note"],
        }
        for row in rows
    ]


def record_agent_scan_result(conn, agent, payload, db_path,
                             remote_ip="", history_limit=100, now=None):
    """Сохраняет результат скана сегмента, назначенного агенту.

    Защита от дублей: назначение должно существовать, принадлежать
    этому агенту и иметь статус ``assigned`` (завершённое назначение
    повторный отчёт не принимает). Снимок сохраняется через
    ``db.save_snapshot_to_db`` (mode='agent_scan'); источник
    дополнительно помечается в ``scan_runs.source_agent_id``.
    Отчёт об ошибке (``status='failed'``) помечает назначение failed.
    """
    if not isinstance(payload, dict):
        raise DispatchError("Ожидался JSON-объект")
    try:
        assignment_id = int(payload.get("assignment_id"))
    except (TypeError, ValueError):
        raise DispatchError(
            "assignment_id должен быть целым числом")
    row = conn.execute(
        "SELECT * FROM scan_assignments WHERE id = ?", (assignment_id,)
    ).fetchone()
    if row is None:
        raise DispatchNotFound(f"Назначение {assignment_id} не найдено")
    if row["agent_pk"] != agent["id"]:
        raise DispatchConflict(
            f"Назначение {assignment_id} принадлежит другому агенту"
        )
    if row["status"] != "assigned":
        raise DispatchConflict(
            f"Назначение {assignment_id} уже имеет статус {row['status']}"
        )

    now_dt = parse_time(now) if now is not None else utc_now()
    now_iso_value = iso_utc(now_dt)

    # Отчёт об ошибке скана: назначение помечается failed.
    if str(payload.get("status") or "").strip().lower() == "failed":
        conn.execute(
            "UPDATE scan_assignments SET status = 'failed',"
            " completed_at = ?, note = ? WHERE id = ?",
            (now_iso_value,
             str(payload.get("error") or "")[:500], row["id"]),
        )
        conn.commit()
        logger.warning(
            "Агент сообщил об ошибке скана сегмента: назначение id=%d,"
            " agent_id=%s, ошибка=%s",
            assignment_id, agent["agent_id"],
            str(payload.get("error") or "")[:200],
        )
        return {
            "accepted": True,
            "assignment_id": assignment_id,
            "subnet": row["subnet"],
            "status": "failed",
            "received_at": now_iso_value,
        }

    devices = payload.get("devices")
    if not isinstance(devices, list):
        raise DispatchError("Поле devices должно быть массивом")
    clean_devices = []
    for dev in devices:
        if not isinstance(dev, dict):
            raise DispatchError("Каждый элемент devices должен быть объектом")
        if not _valid_ipv4(dev.get("ip")):
            raise DispatchError(
                f"Некорректный IP устройства: {dev.get('ip')!r}")
        clean_devices.append(dev)

    if payload.get("subnet"):
        reported = _canonical_cidr(payload["subnet"])
        if reported != row["subnet"]:
            raise DispatchError(
                f"Подсеть результата {reported} не совпадает с подсетью"
                f" назначения {row['subnet']}"
            )

    collected_at = str(payload.get("collected_at") or now_iso_value)
    online = sum(
        1 for dev in clean_devices
        if dev.get("status") in (STATUS_OCCUPIED, STATUS_CONFLICT)
    )
    snapshot = {
        "timestamp": collected_at,
        "subnet": row["subnet"],
        "devices": clean_devices,
        "total_hosts": len(clean_devices),
        "online_count": online,
        "offline_count": len(clean_devices) - online,
        "ports_scanned": bool(payload.get("ports_scanned")),
    }
    run_id = db.save_snapshot_to_db(
        snapshot, db_path=db_path, mode="agent_scan"
    )
    conn.execute(
        "UPDATE scan_runs SET source_agent_id = ? WHERE id = ?",
        (agent["agent_id"], run_id),
    )
    conn.execute(
        "UPDATE scan_assignments SET status = 'completed',"
        " completed_at = ? WHERE id = ?",
        (now_iso_value, assignment_id),
    )
    conn.commit()
    logger.info(
        "Результат скана агента сохранён: назначение id=%d, agent_id=%s,"
        " subnet=%s, run_id=%d, устройств=%d (IP=%s)",
        assignment_id, agent["agent_id"], row["subnet"], run_id,
        len(clean_devices), remote_ip or "?",
    )
    return {
        "accepted": True,
        "assignment_id": assignment_id,
        "subnet": row["subnet"],
        "status": "completed",
        "run_id": run_id,
        "devices": len(clean_devices),
        "online_count": online,
        "received_at": now_iso_value,
    }
