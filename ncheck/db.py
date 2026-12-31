#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — работа с базой данных SQLite.

Этот модуль отвечает за:
• схему базы данных;
• подключение;
• апсерт устройств;
• сохранение результатов сканирования;
• миграцию из known_devices.json;
• перевод сохранённых меток времени в UTC;
• версионирование схемы и безопасные миграции.
"""

import json
import logging
import sqlite3
import time
from datetime import timedelta
from pathlib import Path

from ncheck import settings
from ncheck.config import STATUS_CONFLICT, STATUS_OFFLINE, STATUS_OCCUPIED
from ncheck.timeutil import iso_utc, now_iso, parse_time, utc_now

logger = logging.getLogger(__name__)

# Порог «медленной» операции БД: дольше — пишем WARNING.
SLOW_SQL_SECONDS = 0.5


def _trace_sql(statement):
    """DEBUG-треассинг SQL-запросов (подключается только при уровне DEBUG)."""
    logger.debug("SQL: %s", statement[:200])


BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL UNIQUE,
    primary_mac TEXT,
    current_ip TEXT,
    hostname TEXT DEFAULT '',
    friendly_name TEXT DEFAULT '',
    manufacturer TEXT DEFAULT '',
    device_type TEXT DEFAULT '',
    model TEXT DEFAULT '',
    os TEXT DEFAULT '',
    confidence REAL,
    first_seen TEXT,
    last_seen TEXT,
    status TEXT DEFAULT '',
    notes TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_devices_current_ip
    ON devices(current_ip);

CREATE INDEX IF NOT EXISTS idx_devices_primary_mac
    ON devices(primary_mac);


CREATE TABLE IF NOT EXISTS mac_addresses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    mac TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(device_id, mac)
);

CREATE INDEX IF NOT EXISTS idx_mac_addresses_mac
    ON mac_addresses(mac);


CREATE TABLE IF NOT EXISTS assets (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    inventory_number TEXT DEFAULT '',
    location TEXT DEFAULT '',
    room TEXT DEFAULT '',
    department TEXT DEFAULT '',
    responsible_person TEXT DEFAULT '',
    device_category TEXT DEFAULT '',
    usage_status TEXT DEFAULT '',
    purchase_date TEXT DEFAULT '',
    writeoff_date TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    updated_at TEXT
);


CREATE TABLE IF NOT EXISTS labels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT DEFAULT '',
    UNIQUE(device_id, key)
);


CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT DEFAULT (datetime('now')),
    event_type TEXT NOT NULL,
    device_id INTEGER,
    ip TEXT,
    details TEXT
);


CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT,
    finished_at TEXT,
    subnet TEXT,
    mode TEXT,
    total_hosts INTEGER,
    online_count INTEGER,
    offline_count INTEGER,
    conflict_count INTEGER,
    duration_sec REAL
);


CREATE TABLE IF NOT EXISTS scan_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    ip TEXT,
    status TEXT,
    raw_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_scan_devices_run
    ON scan_devices(run_id);

CREATE INDEX IF NOT EXISTS idx_scan_devices_ip
    ON scan_devices(ip);
"""


# Миграции схемы: пары (версия, SQL) в порядке возрастания версии. Версия 1 —
# базовая схема; дальнейшие изменения добавляются новыми элементами. Операторы
# идемпотентны (IF NOT EXISTS), поэтому база, созданная до появления
# user_version, обновляется без потери данных.
NOTIFICATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS notification_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    UNIQUE(event_id, channel)
);

CREATE INDEX IF NOT EXISTS idx_notification_log_event
    ON notification_log(event_id);
"""

# Направление 2, п. 2.1: материализованная история изменений полей
# устройств. Каждый скан сравнивается с предыдущим, и отклонения по полям
# (IP, имя хоста, MAC, статус, ОС, порты) пишутся строками — ответ на
# «когда устройство сменило IP/имя/MAC» без ручного сравнения снимков
# (см. detect_device_changes и save_snapshot_to_db).
DEVICE_CHANGES_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
    ip TEXT,
    field TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    changed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_device_changes_device
    ON device_changes(device_id);

CREATE INDEX IF NOT EXISTS idx_device_changes_run
    ON device_changes(run_id);
"""

# Направление 2, п. 2.3: TLS-сертификаты в карточке устройства. Каждое
# наблюдение сертификата на HTTPS-порту устройства сохраняется строкой
# (issuer, срок действия, SAN); ключ — (device_id, port), поэтому смена IP
# устройства обновляет строку, а не плодит новую. Если срок действия
# попадает в порог certificates.warn_days, пишется событие CERT_EXPIRING
# с дедупликацией (см. save_snapshot_to_db и cert_days_left).
TLS_CERTIFICATES_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip TEXT DEFAULT '',
    port INTEGER NOT NULL,
    subject TEXT DEFAULT '',
    issuer TEXT DEFAULT '',
    san TEXT DEFAULT '[]',
    not_after TEXT DEFAULT '',
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(device_id, port)
);

CREATE INDEX IF NOT EXISTS idx_device_certificates_device
    ON device_certificates(device_id);

CREATE INDEX IF NOT EXISTS idx_device_certificates_not_after
    ON device_certificates(not_after);
"""

# Ступень 1 развития дашборда (порты): текущие открытые порты устройств.
# Отдельная таблица (а не колонка devices): миграции схемы идемпотентны
# (CREATE TABLE IF NOT EXISTS), поэтому повторное применение миграций на
# базе с живой схемой (user_version=0 при существующих таблицах) не ломает
# ncheck db upgrade.
DEVICE_PORTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_ports (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    open_ports TEXT DEFAULT '[]'
);
"""

# SSH host keys (направление 2, п. 2.4): наблюдения host-key на SSH
# портах устройств. Ключ строки — (device_id, port); смена
# отпечатка фиксируется событием SSH_KEY_CHANGED в
# save_snapshot_to_db.
SSH_KEYS_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_ssh_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip TEXT DEFAULT '',
    port INTEGER NOT NULL,
    key_type TEXT DEFAULT '',
    fingerprint TEXT DEFAULT '',
    key_bits INTEGER,
    server_banner TEXT DEFAULT '',
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(device_id, port)
);

CREATE INDEX IF NOT EXISTS idx_device_ssh_keys_device
    ON device_ssh_keys(device_id);

CREATE INDEX IF NOT EXISTS idx_device_ssh_keys_fingerprint
    ON device_ssh_keys(fingerprint);
"""

# Пункт 5.4 плана развития: жизненный цикл активов. Дата закупки
# (purchase_date) и дата списания (writeoff_date) уже были в базовой
# схеме; миграция добавляет цену закупки, окончание гарантии и
# причину списания. Дату списания не дублируем новой колонкой:
# writeoff_date — единственный источник для отчёта «списано за
# период». Колонки добавляются ALTER'ом (по образцу серверных
# миграций): каждая версия применяется один раз, для новой базы —
# вся цепочка по порядку.
ASSET_LIFECYCLE_SCHEMA = """
ALTER TABLE assets ADD COLUMN purchase_price REAL;
ALTER TABLE assets ADD COLUMN warranty_until TEXT DEFAULT '';
ALTER TABLE assets ADD COLUMN decommission_reason TEXT DEFAULT '';
"""

# Направление 3, п. 3.4 «Retention/rollup»: месячные агрегаты истории
# сканов (online%, число устройств, события). Таблица заполняется
# роллапом (ncheck/retention.py) и позволяет сжимать тяжёлые строки
# scan_devices без потери исторических трендов: перед удалением
# старых строк агрегаты за соответствующие месяцы пересчитаны
# и сохранены.
MONTHLY_STATS_SCHEMA = """
CREATE TABLE IF NOT EXISTS monthly_stats (
    month TEXT PRIMARY KEY,
    scans_total INTEGER NOT NULL DEFAULT 0,
    observations_total INTEGER NOT NULL DEFAULT 0,
    observations_online INTEGER NOT NULL DEFAULT 0,
    online_pct REAL,
    devices_seen INTEGER NOT NULL DEFAULT 0,
    events_total INTEGER NOT NULL DEFAULT 0,
    computed_at TEXT NOT NULL
);
"""

# Пункт 5.3 плана развития: топология и локация. Порты управляемых
# коммутаторов (ifTable) и привязки устройств к портам (сопоставление
# FDB-таблицы моста с реестром MAC) живут в отдельных таблицах —
# аддитивно, поверх схемы v8 (месячные агрегаты, п. 3.4). Локация
# активов (здание, стойка)
# добавляется в assets колонками ALTER по тому же образцу, что и
# жизненный цикл: room и location уже были в базовой схеме.
TOPOLOGY_SCHEMA = """
CREATE TABLE IF NOT EXISTS topology_switches (
    switch_ip TEXT PRIMARY KEY,
    sys_name TEXT DEFAULT '',
    sys_descr TEXT DEFAULT '',
    community TEXT DEFAULT '',
    ports_count INTEGER NOT NULL DEFAULT 0,
    last_polled_at TEXT
);

CREATE TABLE IF NOT EXISTS switch_ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    switch_ip TEXT NOT NULL,
    if_index INTEGER NOT NULL,
    if_descr TEXT DEFAULT '',
    if_name TEXT DEFAULT '',
    if_alias TEXT DEFAULT '',
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(switch_ip, if_index)
);

CREATE INDEX IF NOT EXISTS idx_switch_ports_switch
    ON switch_ports(switch_ip);

CREATE TABLE IF NOT EXISTS device_uplinks (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    switch_ip TEXT NOT NULL,
    if_index INTEGER,
    port_name TEXT DEFAULT '',
    mac TEXT DEFAULT '',
    first_seen TEXT,
    last_seen TEXT,
    updated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_device_uplinks_switch
    ON device_uplinks(switch_ip);

ALTER TABLE assets ADD COLUMN building TEXT DEFAULT '';
ALTER TABLE assets ADD COLUMN rack TEXT DEFAULT '';
"""

# Пункт 1.1 «Тренд занятости подсетей»: месячные агрегаты с разбивкой по
# подсетям (busy% из истории сканирований). Заполняется роллапом
# (ncheck/retention.py); переживает сжатие scan_devices, как monthly_stats.
SUBNET_TREND_SCHEMA = """
CREATE TABLE IF NOT EXISTS subnet_monthly_stats (
    month TEXT NOT NULL,
    subnet TEXT NOT NULL,
    scans_total INTEGER NOT NULL DEFAULT 0,
    observations_total INTEGER NOT NULL DEFAULT 0,
    observations_online INTEGER NOT NULL DEFAULT 0,
    busy_pct REAL,
    computed_at TEXT NOT NULL,
    PRIMARY KEY (month, subnet)
);
"""

MIGRATIONS = (
    (1, BASE_SCHEMA),
    (2, NOTIFICATION_SCHEMA),
    (3, DEVICE_CHANGES_SCHEMA),
    (4, TLS_CERTIFICATES_SCHEMA),
    (5, DEVICE_PORTS_SCHEMA),
    (6, SSH_KEYS_SCHEMA),
    (7, ASSET_LIFECYCLE_SCHEMA),
    (8, MONTHLY_STATS_SCHEMA),
    (9, TOPOLOGY_SCHEMA),
    (10, SUBNET_TREND_SCHEMA),
)

# Актуальная версия схемы. Хранится в PRAGMA user_version и равна версии
# последней миграции.
SCHEMA_VERSION = MIGRATIONS[-1][0]


# Защита от рекурсии: migrate_known_devices_to_db вызывает init_db, который
# (видя пустые таблицы) пытается заново запустить миграцию данных. Без щита
# получается бесконечная рекурсия migrate_data_to_db ->
# migrate_known_devices_to_db -> init_db -> migrate_data_to_db.
# Вложенный вызов просто пропускается: внешняя миграция уже выполняется.
_data_migration_active = False


def migrate_data_to_db(db_path=None):
    """Мигрирует данные из JSON-файлов (known_devices.json, scan_history.json)
    в SQLite, если таблицы пусты, а JSON-файлы существуют.

    Это единоразовая миграция (Этап 1, R3): при первом запуске после
    обновления данные переносятся в единый источник истины — БД.
    Повторный запуск ничего не переносит (таблицы уже не пусты).

    Возвращает словарь {источник: число перенесённых записей}.
    """
    global _data_migration_active
    if _data_migration_active:
        return {}
    _data_migration_active = True
    try:
        return _migrate_data_to_db(db_path)
    finally:
        _data_migration_active = False


def _migrate_data_to_db(db_path):
    from ncheck.state import load_known_devices, load_full_history

    path = get_db_path(db_path)
    if not path.exists():
        return {}

    logger.debug("миграция данных JSON -> SQLite: %s", path)
    conn = get_connection(path)
    try:
        # Проверяем, есть ли уже устройства в БД (таблица devices)
        row = conn.execute("SELECT COUNT(*) AS n FROM devices").fetchone()
        if row and row["n"] > 0:
            logger.debug("устройства уже есть в БД, миграция данных не нужна")
            return {}  # уже мигрировано

        counts = {"known_devices": 0, "scan_history": 0}

        # 1) known_devices.json -> devices + mac_addresses + assets
        known = load_known_devices(path.with_name("known_devices.json"))
        if known:
            try:
                from ncheck.db import migrate_known_devices_to_db
                counts["known_devices"] = migrate_known_devices_to_db(known, db_path=db_path)
            except Exception as e:
                logger.warning("Не удалось мигрировать known_devices.json: %s", e)

        # 2) scan_history.json -> scan_runs (если таблица пуста)
        history = load_full_history(path.with_name("scan_history.json"))
        if history:
            try:
                row = conn.execute("SELECT COUNT(*) AS n FROM scan_runs").fetchone()
                if row and row["n"] == 0:
                    # Переносим только снимки, где нет дубликатов по timestamp+subnet
                    inserted = 0
                    for snap in history:
                        if not isinstance(snap, dict):
                            continue
                        ts = snap.get("timestamp") or ""
                        subnet = snap.get("subnet") or ""
                        if not ts or not subnet:
                            continue
                        # В scan_runs нет UNIQUE(subnet, started_at), поэтому
                        # дубликаты отсеиваются явной проверкой: ON CONFLICT
                        # на такой таблице падает с OperationalError.
                        dup = conn.execute(
                            "SELECT 1 FROM scan_runs"
                            " WHERE subnet = ? AND started_at = ? LIMIT 1",
                            (subnet, ts),
                        ).fetchone()
                        if dup is not None:
                            logger.debug(
                                "дубликат снимка пропущен: subnet=%s, ts=%s",
                                subnet, ts)
                            continue
                        conn.execute(
                            """
                            INSERT INTO scan_runs (
                                started_at, finished_at, subnet, mode,
                                total_hosts, online_count, offline_count,
                                conflict_count, duration_sec
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ts, ts, subnet, "migrate",
                                snap.get("total_hosts", 0),
                                snap.get("online_count", 0),
                                snap.get("offline_count", 0),
                                snap.get("conflict_count", 0),
                                snap.get("duration_sec"),
                            ),
                        )
                        inserted += 1
                    conn.commit()
                    counts["scan_history"] = inserted
            except Exception as e:
                logger.warning("Не удалось мигрировать scan_history.json: %s", e)

        return counts

    finally:
        logger.debug("закрытие соединения с БД: %s", path)
        conn.close()


class SchemaVersionError(RuntimeError):
    """База данных создана более новой версией программы."""


def has_tables(conn):
    """Есть ли в базе пользовательские таблицы."""
    row = conn.execute(
        "SELECT COUNT(*) FROM sqlite_master"
        " WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchone()
    return bool(row and row[0])


def current_schema_version(conn):
    """Возвращает версию схемы из PRAGMA user_version (0 — без версии)."""
    row = conn.execute("PRAGMA user_version").fetchone()
    if not row or row[0] is None:
        return 0
    return int(row[0])


def pending_migrations(conn):
    """Возвращает список (версия, SQL) миграций, которых ещё нет в базе."""
    current = current_schema_version(conn)
    return [(version, sql) for version, sql in MIGRATIONS if version > current]


def backup_database(conn, db_path=None, label=None):
    """Создаёт резервную копию базы через SQLite backup API.

    Копия кладётся рядом с файлом базы: <имя>.<label>.bak.
    Возвращает путь к копии или None, если базы ещё нет.
    """
    path = get_db_path(db_path)
    if not path.exists():
        logger.debug("файл БД отсутствует, копия не создаётся: %s", path)
        return None
    suffix = f".{label}" if label else ""
    target = path.with_name(f"{path.name}{suffix}.bak")
    logger.debug("создание резервной копии базы: %s -> %s", path, target)
    dest = sqlite3.connect(str(target))
    try:
        conn.backup(dest)
    finally:
        logger.debug("закрытие соединения резервной копии: %s", target)
        dest.close()
    logger.info("Резервная копия базы: %s", target)
    return target


def migrate_schema(conn, db_path=None, backup=True):
    """Применяет недостающие миграции схемы.

    Каждая миграция выполняется в своей транзакции вместе с обновлением
    PRAGMA user_version, поэтому прерванное обновление не оставляет базу
    в промежуточном состоянии. Перед первой миграцией существующей базы
    создаётся резервная копия.

    Возвращает список применённых версий.
    """
    current = current_schema_version(conn)

    if current > SCHEMA_VERSION:
        logger.error("схема БД новее программы: %d > %d", current, SCHEMA_VERSION)
        raise SchemaVersionError(
            f"Схема базы данных новее программы: {current} > {SCHEMA_VERSION}. "
            "Обновите NetworkCheck."
        )

    pending = pending_migrations(conn)

    if not pending:
        logger.debug("миграции не требуются: схема БД v%d", current)
        return []

    if backup and has_tables(conn):
        backup_database(conn, db_path, label=f"v{current}")

    logger.debug("применяются миграции схемы: версии %s",
                 [version for version, _ in pending])
    applied = []

    for version, sql in pending:
        script = (
            "BEGIN IMMEDIATE;\n"
            f"{sql}\n"
            f"PRAGMA user_version = {int(version)};\n"
            "COMMIT;"
        )
        try:
            conn.executescript(script)
        except Exception as exc:
            # Идемпотентный повтор ALTER ADD COLUMN: SQLite не
            # поддерживает IF NOT EXISTS для колонок, поэтому при
            # повторном применении (user_version снят, колонки уже
            # есть) ALTER падает с "duplicate column name". Конечное
            # состояние схемы при этом уже достигнуто — отмечаем
            # версию применённой и продолжаем (инвариант идемпотентности
            # миграций из шапки модуля).
            duplicate_column = (
                isinstance(exc, sqlite3.OperationalError)
                and "duplicate column name" in str(exc)
            )
            if conn.in_transaction:
                conn.rollback()
            if not duplicate_column:
                raise
            conn.execute(f"PRAGMA user_version = {int(version)}")
            conn.commit()
            applied.append(version)
            logger.warning(
                "Миграция схемы v%d: колонки уже существуют — "
                "пропущено (идемпотентный повтор)", version,
            )
            continue
        applied.append(version)
        logger.info("Применена миграция схемы: v%d", version)

    return applied


def get_db_path(db_path=None):
    """Возвращает путь к файлу базы данных."""
    return Path(db_path or settings.get("storage.database"))


def get_connection(db_path=None):
    """Возвращает подключение к SQLite.

    Автоматически включает foreign keys.
    """
    path = get_db_path(db_path)

    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)

    logger.debug("открытие соединения с БД: %s", path)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if logger.isEnabledFor(logging.DEBUG):
        # SQL-треассинг держим на DEBUG и включаем только когда он нужен,
        # чтобы рабочий режим не платил за колбэк на каждый запрос.
        conn.set_trace_callback(_trace_sql)

    return conn


def init_db(db_path=None):
    """Создаёт схему базы данных или обновляет её до актуальной версии.

    Также выполняет однонаправленную миграцию данных из JSON-файлов
    (known_devices.json, scan_history.json) в SQLite, если таблицы пусты
    (это R3, Этап 1). Повторный запуск ничего не переносит.

    Возвращает список применённых версий схемы (пустой, если база уже
    актуальна).
    """
    path = get_db_path(db_path)
    logger.debug("инициализация БД: %s", path)
    conn = get_connection(path)

    try:
        applied = migrate_schema(conn, path)

        # Миграция данных (не схема): только если БД уже создана, но данных нет
        if applied or has_tables(conn):
            try:
                data_counts = migrate_data_to_db(db_path=db_path)
                if data_counts.get("known_devices"):
                    logger.info("Миграция данных: known_devices.json -> %d записей",
                                data_counts["known_devices"])
                if data_counts.get("scan_history"):
                    logger.info("Миграция данных: scan_history.json -> %d записей",
                                data_counts["scan_history"])
            except Exception as e:
                logger.warning("Не удалось выполнить миграцию данных: %s", e)

        conn.commit()
        logger.debug("инициализация БД завершена: применены миграции %s",
                     applied)
        return applied
    finally:
        logger.debug("закрытие соединения с БД: %s", path)
        conn.close()


def ensure_db(db_path=None):
    """Псевдоним для инициализации БД."""
    init_db(db_path)


def table_counts(conn, tables):
    """Возвращает количество строк в таблицах."""
    result = {}

    for table in tables:
        try:
            row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            result[table] = row[0]
        except Exception as e:
            # Ошибка подсчёта не роняет общий отчёт: логируем и помечаем.
            logger.error("ошибка чтения таблицы %s: %s", table, e)
            result[table] = f"ошибка: {e}"

    return result


def _normalize_macs(macs):
    """Нормализует список MAC-адресов, сохраняя исходный порядок."""
    if not macs:
        return []

    seen = set()
    normalized = []

    for mac in macs:
        if not mac:
            continue

        mac = str(mac).strip().upper().replace("-", ":")

        if mac not in seen:
            seen.add(mac)
            normalized.append(mac)

    return normalized


def record_event(conn, event_type, device_id=None, ip=None, details="",
                 created_at=None, dedup_hours=None):
    """Пишет событие в events с окном дедупликации (этап 3.3, R24).

    Если событие того же типа для того же IP (или device_id, когда IP не
    задан) уже записано в пределах ``dedup_hours`` (по умолчанию
    ``notifications.dedup_window_hours``, 24 часа), новое событие не
    пишется — повторные сканы не плодят одинаковые состояния в events.

    Возвращает id записанного события или None, если сработала дедупликация.
    """
    if dedup_hours is None:
        dedup_hours = settings.get("notifications.dedup_window_hours")
    ts = created_at or now_iso()
    if dedup_hours is not None and float(dedup_hours) > 0:
        try:
            cutoff = iso_utc(
                parse_time(ts) - timedelta(hours=float(dedup_hours))
            )
        except (TypeError, ValueError, OverflowError):
            cutoff = None
        if cutoff is not None:
            if ip is not None:
                duplicate = conn.execute(
                    "SELECT id FROM events WHERE event_type = ? AND ip = ?"
                    " AND created_at >= ? LIMIT 1",
                    (event_type, ip, cutoff),
                ).fetchone()
            else:
                duplicate = conn.execute(
                    "SELECT id FROM events WHERE event_type = ?"
                    " AND device_id = ? AND created_at >= ? LIMIT 1",
                    (event_type, device_id, cutoff),
                ).fetchone()
            if duplicate is not None:
                logger.debug("событие %s дедуплицировано: ip=%s, device_id=%s",
                             event_type, ip, device_id)
                return None
    cur = conn.execute(
        """
        INSERT INTO events (created_at, event_type, device_id, ip, details)
        VALUES (?, ?, ?, ?, ?)
        """,
        (ts, event_type, device_id, ip, details),
    )
    return cur.lastrowid


def upsert_device(
    conn,
    ip,
    macs=None,
    profile=None,
    status="online",
    timestamp=None,
    first_seen=None,
):
    """Создаёт или обновляет устройство в базе.

    Логика идентификации:
    1. Если есть MAC, устройство ищем по первому MAC.
    2. Если MAC нет или не нашли, ищем по текущему IP.
    3. Если не нашли, создаём новое устройство.

    Возвращает device_id.
    """
    profile = profile or {}
    ts = timestamp or now_iso()
    macs = _normalize_macs(macs)

    primary_mac = macs[0] if macs else None

    row = None

    # Сначала ищем устройство по MAC, если он есть
    if primary_mac:
        row = conn.execute(
            """
            SELECT d.*
            FROM devices d
            JOIN mac_addresses m ON m.device_id = d.id
            WHERE m.mac = ?
            ORDER BY d.last_seen DESC
            LIMIT 1
            """,
            (primary_mac,),
        ).fetchone()

    # Если по MAC не нашли, ищем по IP
    if row is None:
        row = conn.execute(
            """
            SELECT *
            FROM devices
            WHERE current_ip = ?
            ORDER BY last_seen DESC
            LIMIT 1
            """,
            (ip,),
        ).fetchone()

    hostname = profile.get("hostname") or ""
    friendly_name = profile.get("friendly_name") or ""
    manufacturer = profile.get("manufacturer") or ""
    device_type = profile.get("device_type") or ""
    model = profile.get("model") or ""
    os_name = profile.get("os") or ""
    confidence = profile.get("confidence")

    if row:
        device_id = row["id"]
        uid = row["uid"]

        # uid должен соответствовать primary_mac. Раньше при смене основного
        # MAC (например, IP перешёл другому устройству) primary_mac менялся,
        # а uid оставался mac:старого адреса.
        if primary_mac:
            uid = f"mac:{primary_mac}"

        conn.execute(
            """
            UPDATE devices
            SET
                uid = ?,
                primary_mac = COALESCE(?, primary_mac),
                current_ip = ?,
                hostname = COALESCE(NULLIF(?, ''), hostname),
                friendly_name = COALESCE(NULLIF(?, ''), friendly_name),
                manufacturer = COALESCE(NULLIF(?, ''), manufacturer),
                device_type = COALESCE(NULLIF(?, ''), device_type),
                model = COALESCE(NULLIF(?, ''), model),
                os = COALESCE(NULLIF(?, ''), os),
                confidence = COALESCE(?, confidence),
                last_seen = ?,
                status = ?
            WHERE id = ?
            """,
            (
                uid,
                primary_mac,
                ip,
                hostname,
                friendly_name,
                manufacturer,
                device_type,
                model,
                os_name,
                confidence,
                ts,
                status or "",
                device_id,
            ),
        )
        logger.debug("устройство обновлено: device_id=%d, ip=%s, uid=%s",
                     device_id, ip, uid)

    else:
        uid = f"mac:{primary_mac}" if primary_mac else f"ip:{ip}"
        first = first_seen or ts

        cur = conn.execute(
            """
            INSERT INTO devices (
                uid,
                primary_mac,
                current_ip,
                hostname,
                friendly_name,
                manufacturer,
                device_type,
                model,
                os,
                confidence,
                first_seen,
                last_seen,
                status,
                notes
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                primary_mac,
                ip,
                hostname,
                friendly_name,
                manufacturer,
                device_type,
                model,
                os_name,
                confidence,
                first,
                ts,
                status or "",
                "",
            ),
        )

        device_id = cur.lastrowid
        logger.debug("создано новое устройство: device_id=%d, ip=%s, uid=%s",
                     device_id, ip, uid)

    # Обновляем MAC-адреса устройства
    for mac in macs:
        conn.execute(
            """
            INSERT INTO mac_addresses (
                device_id,
                mac,
                first_seen,
                last_seen
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(device_id, mac)
            DO UPDATE SET
                last_seen = excluded.last_seen
            """,
            (device_id, mac, ts, ts),
        )

    return device_id


def _maybe_record_subnet_busy(conn, subnet, ts, dedup_hours):
    """Событие SUBNET_BUSY при заполнении подсети выше порога (напр. 1).

    Порог — ``free_ips.notify_threshold`` (доля 0..1, по умолчанию 0.85);
    значение ``<= 0`` отключает проверку. Занятость считается модулем
    ``freeips`` по этому же соединению: данные скана уже закоммичены,
    реестр устройств актуален. Событие дедуплицируется по подсети в окне
    ``notifications.dedup_window_hours`` — повторные сканы не плодят
    одинаковые состояния. Проверка никогда не бросает исключений: сбой
    расчёта не должен ронять сохранение скана.
    """
    if not subnet:
        return
    try:
        threshold = float(settings.get("free_ips.notify_threshold") or 0)
    except (TypeError, ValueError):
        return
    if threshold <= 0:
        return
    try:
        # Ленивый импорт: freeips зависит от db, цикл разрываем на уровне
        # модуля — вызов происходит уже после сохранения скана.
        from ncheck import freeips
        reserved = freeips.ReservedRanges.parse(
            settings.get("free_ips.reserved") or []
        )
        report = freeips.build_subnet_report(subnet, conn, reserved)
    except Exception:
        logger.debug("проверка занятости пропущена: subnet=%s",
                     subnet, exc_info=True)
        return
    if report.get("status") != "ok":
        return  # IPv6 и прочие случаи, где отчёт честно не строится
    busy_pct = float(report.get("busy_pct") or 0.0)
    if busy_pct <= threshold * 100.0:
        return
    subnet_str = report.get("subnet") or str(subnet)
    details = json.dumps(
        {
            "subnet": subnet_str,
            "busy_pct": busy_pct,
            "threshold_pct": round(threshold * 100.0, 1),
            "free": report.get("free"),
            "total": report.get("total"),
        },
        ensure_ascii=False,
    )
    event_id = record_event(
        conn, "SUBNET_BUSY", ip=subnet_str, details=details,
        created_at=ts, dedup_hours=dedup_hours,
    )
    if event_id is not None:
        conn.commit()
        logger.info(
            "событие заполнения подсети: %s — %.1f%% (порог %.1f%%)",
            subnet_str, busy_pct, threshold * 100.0,
        )


# ---------- История изменений полей устройств (направление 2, п. 2.1) -----
#
# compare-отчёты (reports.compute_changes) считают изменения «на лету» и
# живут только в отчёте. Здесь те же сравнения материализуются в таблицу
# device_changes в момент сохранения скана: карточка устройства и
# /api/device-changes отвечают «когда устройство сменило IP/имя/MAC»
# без ручного сравнения снимков.

# Поля, которые сравниваются между снимками одного устройства:
# (имя_поля, getter из словаря устройства снимка).
_DEVICE_TRACKED_FIELDS = (
    ("hostname", lambda d: str(d.get("hostname") or "")),
    ("friendly_name", lambda d: str(d.get("friendly_name") or "")),
    ("macs", lambda d: ", ".join(_normalize_macs(d.get("macs", [])))),
    ("status", lambda d: str(d.get("status") or "")),
    ("os", lambda d: str(d.get("os") or "")),
    ("ports", lambda d: _fmt_ports(d.get("open_ports"))),
)


def _fmt_ports(open_ports):
    """Открытые порты → отсортированная строка «80, 443» (или "")."""
    ports = set()
    for item in open_ports or []:
        if isinstance(item, dict) and item.get("port") is not None:
            ports.add(str(item["port"]))
    return ", ".join(sorted(ports, key=lambda p: (len(p), p)))


def detect_device_changes(prev, curr):
    """Сравнивает два снимка и возвращает список изменений полей устройств.

    Каждый элемент — словарь ``{ip, field, old, new}``, где ``ip`` — адрес
    устройства в текущем снимке. Устройства сопоставляются между снимками
    сначала по IP; если IP сменился — по общему MAC-адресу (тогда
    дополнительно фиксируется изменение поля ``ip``).

    Пустые значения не шумят: пара («», «») измениением не считается.
    Первый снимок (prev=None) изменений не даёт — появления покрывают
    события DEVICE_NEW.

    Функция чистая: только читает аргументы, в БД не пишет.
    """
    if not prev or not curr:
        return []

    prev_devices = [d for d in prev.get("devices", []) if isinstance(d, dict)]
    curr_devices = [d for d in curr.get("devices", []) if isinstance(d, dict)]

    prev_by_ip = {d.get("ip", ""): d for d in prev_devices}
    prev_by_mac = {}
    for d in prev_devices:
        for mac in _normalize_macs(d.get("macs", [])):
            prev_by_mac.setdefault(mac, d)

    changes = []
    for c in curr_devices:
        c_ip = c.get("ip", "")
        p = prev_by_ip.get(c_ip)
        if p is None:
            # Смена IP: ищем прошлое устройство по любому общему MAC.
            for mac in _normalize_macs(c.get("macs", [])):
                if mac in prev_by_mac:
                    p = prev_by_mac[mac]
                    break
        if p is None:
            continue  # новенькое: его покрывает событие DEVICE_NEW

        p_ip = p.get("ip", "")
        if p_ip != c_ip:
            changes.append({"ip": c_ip, "field": "ip",
                            "old": p_ip, "new": c_ip})
        for field, getter in _DEVICE_TRACKED_FIELDS:
            old_v, new_v = getter(p), getter(c)
            if old_v != new_v and (old_v or new_v):
                changes.append({"ip": c_ip, "field": field,
                                "old": old_v, "new": new_v})

    changes.sort(key=lambda ch: (ch["ip"], ch["field"]))
    return changes


def record_device_changes(conn, run_id, changes, changed_at=None,
                           device_ids=None):
    """Пишет обнаруженные изменения полей в таблицу device_changes.

    ``changes`` — результат detect_device_changes; ``device_ids`` —
    словарь {ip: device_id} текущего скана (для привязки строк к
    устройствам реестра). Возвращает число записанных строк.
    """
    device_ids = device_ids or {}
    ts = changed_at or now_iso()
    written = 0
    for ch in changes:
        conn.execute(
            """
            INSERT INTO device_changes (
                device_id, run_id, ip, field, old_value, new_value,
                changed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_ids.get(ch.get("ip", "")),
                run_id,
                ch.get("ip", ""),
                ch["field"],
                ch.get("old", ""),
                ch.get("new", ""),
                ts,
            ),
        )
        written += 1
    if written:
        logger.debug("device_changes: записано строк %d (run_id=%s)",
                     written, run_id)
    return written


def query_device_changes(conn, device_id=None, field=None, limit=50,
                         offset=0):
    """Чтение истории изменений полей устройств: (items, total).

    Фильтры: ``device_id`` (точное совпадение) и ``field`` (имя поля).
    Сортировка — от свежих к старым (id DESC). items дополнительно
    содержат hostname/friendly_name устройства из реестра (NULL, если
    запись удалена).
    """
    where, params = [], []
    if device_id is not None:
        where.append("dc.device_id = ?")
        params.append(int(device_id))
    if field:
        where.append("dc.field = ?")
        params.append(str(field))
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""

    total = conn.execute(
        "SELECT COUNT(*) AS n FROM device_changes dc" + where_sql,
        params,
    ).fetchone()["n"]
    rows = conn.execute(
        """
        SELECT dc.id, dc.device_id, dc.run_id, dc.ip, dc.field,
               dc.old_value, dc.new_value, dc.changed_at,
               d.hostname AS device_hostname,
               d.friendly_name AS device_friendly_name
        FROM device_changes dc
        LEFT JOIN devices d ON d.id = dc.device_id
        """ + where_sql + """
        ORDER BY dc.id DESC
        LIMIT ? OFFSET ?
        """,
        params + [int(limit), int(offset)],
    ).fetchall()
    return [dict(r) for r in rows], int(total)


# Направление 2, п. 2.2: метрики доступности. Устройство считается «в сети»
# в конкретном скане, если его статус occupied или conflict (то же правило,
# что у жизненных событий DEVICE_ONLINE/DEVICE_OFFLINE в save_snapshot_to_db).
# % online = сканы «в сети» / все сканы устройства внутри окна.
AVAILABILITY_DEFAULT_DAYS = 30
AVAILABILITY_MAX_DAYS = 365

# Потолок точек графика: при частых сканах строк в окне может быть много —
# карточке достаточно последних точек, а итоговые проценты считаются по
# всем строкам окна (отдельный агрегатный запрос).
AVAILABILITY_POINTS_LIMIT = 500

ONLINE_STATUSES = (STATUS_OCCUPIED, STATUS_CONFLICT)


def _availability_cutoff(days, now=None):
    """Граница окна (now - days) и приведённое число дней.

    Невалидные days заменяются значением по умолчанию; граница — ISO-строка
    в том же формате, что и scan_runs.started_at (граница включена).
    """
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = AVAILABILITY_DEFAULT_DAYS
    days = max(1, min(days, AVAILABILITY_MAX_DAYS))
    base = parse_time(now) if now else parse_time(now_iso())
    return iso_utc(base - timedelta(days=days)), days


def device_availability(conn, device_id, days=AVAILABILITY_DEFAULT_DAYS,
                        now=None):
    """Доступность устройства за окно из истории scan_devices (п. 2.2).

    Возвращает словарь:
    • ``window_days`` — длина окна;
    • ``scans_total``/``scans_online`` — все сканы и сканы «в сети»;
    • ``online_pct`` — процент online (None, если сканов не было);
    • ``last_online`` — время последнего скана «в сети» (None, если не было);
    • ``points`` — точки для графика (по возрастанию времени):
      {run_id, at, ip, status, online}; не более AVAILABILITY_POINTS_LIMIT
      последних точек;
    • ``points_truncated`` — True, если точек в окне больше, чем в points.
    """
    cutoff, days = _availability_cutoff(days, now)
    device_id = int(device_id)
    placeholders = ",".join("?" for _ in ONLINE_STATUSES)
    summary = conn.execute(
        f"""
        SELECT COUNT(*) AS scans,
               SUM(CASE WHEN sd.status IN ({placeholders})
                        THEN 1 ELSE 0 END) AS online,
               MAX(CASE WHEN sd.status IN ({placeholders})
                        THEN sr.started_at END) AS last_online
        FROM scan_devices sd
        JOIN scan_runs sr ON sr.id = sd.run_id
        WHERE sd.device_id = ? AND sr.started_at >= ?
        """,
        (*ONLINE_STATUSES, *ONLINE_STATUSES, device_id, cutoff),
    ).fetchone()
    scans = int(summary["scans"] or 0)
    online = int(summary["online"] or 0)
    rows = conn.execute(
        """
        SELECT sd.run_id, sr.started_at, sd.ip, sd.status
        FROM scan_devices sd
        JOIN scan_runs sr ON sr.id = sd.run_id
        WHERE sd.device_id = ? AND sr.started_at >= ?
        ORDER BY sd.id DESC
        LIMIT ?
        """,
        (device_id, cutoff, AVAILABILITY_POINTS_LIMIT),
    ).fetchall()
    points = [
        {
            "run_id": row["run_id"],
            "at": row["started_at"],
            "ip": row["ip"],
            "status": row["status"],
            "online": row["status"] in ONLINE_STATUSES,
        }
        for row in reversed(rows)
    ]
    return {
        "window_days": days,
        "scans_total": scans,
        "scans_online": online,
        "online_pct": (round(100.0 * online / scans, 1) if scans else None),
        "last_online": summary["last_online"],
        "points": points,
        "points_truncated": scans > len(points),
    }


def cert_days_left(not_after, now=None):
    """Сколько календарных дней осталось до истечения сертификата.

    ``not_after`` — метка времени в формате grab_tls_info
    (``%Y-%m-%d %H:%M:%S``, UTC) или ISO-строка. Пустое или неразобранное
    значение даёт ``None``; отрицательный результат означает, что
    сертификат уже истёк. Отсчёт — по календарным дням в UTC.
    """
    raw = str(not_after or "").strip()
    if not raw:
        return None
    try:
        expires = parse_time(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    base = parse_time(now) if now is not None else utc_now()
    return (expires.date() - base.date()).days


def upsert_device_certificate(conn, device_id, ip, port, info,
                              timestamp=None):
    """Сохраняет/обновляет наблюдение TLS-сертификата (п. 2.3).

    ``info`` — словарь grab_tls_info (subject/issuer/san/not_after).
    Ключ строки — (device_id, port): при смене IP устройства строка
    обновляется, ``first_seen`` сохраняется, ``last_seen`` — обновляется.
    Возвращает id строки.
    """
    ts = timestamp or now_iso()
    info = info or {}
    san = info.get("san") or []
    if isinstance(san, str):
        san = [san] if san else []
    cur = conn.execute(
        """
        INSERT INTO device_certificates (
            device_id, ip, port, subject, issuer, san, not_after,
            first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, port) DO UPDATE SET
            ip = excluded.ip,
            subject = excluded.subject,
            issuer = excluded.issuer,
            san = excluded.san,
            not_after = excluded.not_after,
            last_seen = excluded.last_seen
        """,
        (
            int(device_id),
            str(ip or ""),
            int(port),
            str(info.get("subject") or "")[:200],
            str(info.get("issuer") or "")[:200],
            json.dumps(list(san), ensure_ascii=False),
            str(info.get("not_after") or "")[:40],
            ts,
            ts,
        ),
    )
    return cur.lastrowid


def query_device_certificates(conn, device_id=None, limit=100):
    """Сертификаты для карточки устройства (п. 2.3).

    С ``device_id`` — сертификаты устройства (сортировка по порту);
    без него — все строки таблицы (для отчётов/отладки). В каждой записи
    ``san`` разобран в список, ``days_left`` вычислен на момент чтения.
    """
    if device_id is not None:
        rows = conn.execute(
            "SELECT * FROM device_certificates WHERE device_id = ?"
            " ORDER BY port LIMIT ?",
            (int(device_id), int(limit)),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM device_certificates ORDER BY ip, port LIMIT ?",
            (int(limit),),
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try:
            san = json.loads(item.get("san") or "[]")
        except (TypeError, ValueError):
            san = []
        item["san"] = san if isinstance(san, list) else []
        item["days_left"] = cert_days_left(item.get("not_after"))
        result.append(item)
    return result


def get_device_ssh_key(conn, device_id, port):
    """Прежнее наблюдение host-key устройства на порту или None (п. 2.4)."""
    row = conn.execute(
        "SELECT fingerprint, key_type FROM device_ssh_keys"
        " WHERE device_id = ? AND port = ?",
        (int(device_id), int(port)),
    ).fetchone()
    return dict(row) if row is not None else None


def upsert_device_ssh_key(conn, device_id, ip, port, info,
                          timestamp=None):
    """Сохраняет/обновляет наблюдение SSH host-key (направление 2, п. 2.4).

    ``info`` — словарь grab_ssh_host_key (fingerprint/key_type/key_bits/
    server_banner). Ключ строки — (device_id, port): при смене IP
    устройства строка обновляется, ``first_seen`` сохраняется,
    ``last_seen`` — обновляется. Возвращает id строки.
    """
    ts = timestamp or now_iso()
    info = info or {}
    key_bits = info.get("key_bits")
    cur = conn.execute(
        """
        INSERT INTO device_ssh_keys (
            device_id, ip, port, key_type, fingerprint, key_bits,
            server_banner, first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, port) DO UPDATE SET
            ip = excluded.ip,
            key_type = excluded.key_type,
            fingerprint = excluded.fingerprint,
            key_bits = excluded.key_bits,
            server_banner = excluded.server_banner,
            last_seen = excluded.last_seen
        """,
        (
            int(device_id),
            str(ip or ""),
            int(port),
            str(info.get("key_type") or "")[:40],
            str(info.get("fingerprint") or "")[:100],
            int(key_bits) if key_bits else None,
            str(info.get("server_banner") or "")[:120],
            ts,
            ts,
        ),
    )
    return cur.lastrowid


def query_device_ssh_keys(conn, device_id=None, limit=100):
    """Host-key для карточки устройства (направление 2, п. 2.4).

    С ``device_id`` — ключи устройства (сортировка по порту); без него —
    все строки таблицы (для отчётов/отладки).
    """
    if device_id is not None:
        rows = conn.execute(
            "SELECT * FROM device_ssh_keys WHERE device_id = ?"
            " ORDER BY port LIMIT ?",
            (int(device_id), int(limit)),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM device_ssh_keys ORDER BY last_seen DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
    return [dict(row) for row in rows]




def save_snapshot_to_db(snapshot, db_path=None, mode="scan"):
    """Сохраняет снимок сети в базу данных.

    Создаёт:
    • запись в scan_runs;
    • устройства в devices;
    • привязку устройств к скану в scan_devices;
    • события в events: конфликты IP (с окном дедупликации), новые
      устройства, уход в offline и возврат в сеть (этап 3.3, R24),
      истечение TLS-сертификатов (CERT_EXPIRING, направление 2, п. 2.3),
      смена SSH host-key (SSH_KEY_CHANGED, направление 2, п. 2.4).
    """
    started = time.monotonic()
    init_db(db_path)

    conn = get_connection(db_path)

    try:
        ts = snapshot.get("timestamp") or now_iso()
        devices = snapshot.get("devices", [])
        dedup_hours = settings.get("notifications.dedup_window_hours")

        # Порог предупреждения об истечении TLS-сертификатов (п. 2.3).
        try:
            warn_days = int(settings.get("certificates.warn_days"))
        except (TypeError, ValueError):
            logger.warning(
                "certificates.warn_days имеет некорректное значение %r —"
                " используется 30",
                settings.get("certificates.warn_days"),
            )
            warn_days = 30
        try:
            scan_now = parse_time(ts)
        except (TypeError, ValueError, OverflowError):
            scan_now = None

        # Предыдущий снимок нужен для событий жизненного цикла устройств
        # (DEVICE_NEW / DEVICE_OFFLINE / DEVICE_ONLINE, этап 3.3, R24).
        # Читается до вставки нового скана — это последний прошлый запуск.
        previous = load_previous_snapshot_from_db(db_path)
        prev_devices = {}
        if previous:
            prev_devices = {
                d.get("ip", ""): d
                for d in previous.get("devices", [])
                if isinstance(d, dict)
            }

        # Скан действительно собирал порты? (scanner.build_snapshot ставит
        # ports_scanned). Если нет — колонка devices.open_ports не трогается:
        # фоновый скан без портов не затирает данные ручного --enable-ports.
        ports_scanned = bool(snapshot.get("ports_scanned"))

        total_hosts = snapshot.get("total_hosts", 0)
        online_count = snapshot.get("online_count", 0)
        offline_count = snapshot.get("offline_count", 0)
        conflict_count = sum(1 for d in devices if d.get("conflict"))

        cur = conn.execute(
            """
            INSERT INTO scan_runs (
                started_at,
                finished_at,
                subnet,
                mode,
                total_hosts,
                online_count,
                offline_count,
                conflict_count,
                duration_sec
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                ts,
                snapshot.get("subnet", ""),
                mode,
                total_hosts,
                online_count,
                offline_count,
                conflict_count,
                None,
            ),
        )

        run_id = cur.lastrowid

        # ip -> device_id текущего скана: для привязки строк device_changes.
        device_ids = {}

        for dev in devices:
            ip = dev.get("ip", "")
            macs = dev.get("macs", [])
            status = dev.get("status", "")

            device_timestamp = dev.get("last_seen") or ts

            device_id = upsert_device(
                conn,
                ip=ip,
                macs=macs,
                profile=dev,
                status=status,
                timestamp=device_timestamp,
            )

            device_ids[ip] = device_id

            if ports_scanned:
                conn.execute(
                    """
                    INSERT INTO device_ports (device_id, open_ports)
                    VALUES (?, ?)
                    ON CONFLICT(device_id) DO UPDATE SET
                        open_ports = excluded.open_ports
                    """,
                    (device_id,
                     json.dumps(dev.get("open_ports") or [],
                                ensure_ascii=False)),
                )

            raw_json = json.dumps(dev, ensure_ascii=False)

            conn.execute(
                """
                INSERT INTO scan_devices (
                    run_id,
                    device_id,
                    ip,
                    status,
                    raw_json
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, device_id, ip, status, raw_json),
            )

            # События жизненного цикла и конфликты (этап 3.3, R24).
            is_online = status in (STATUS_OCCUPIED, STATUS_CONFLICT)
            if previous is not None:
                prev_dev = prev_devices.get(ip)
                prev_online = bool(
                    prev_dev
                    and prev_dev.get("status")
                    in (STATUS_OCCUPIED, STATUS_CONFLICT)
                )
                if prev_dev is None and is_online:
                    record_event(
                        conn, "DEVICE_NEW",
                        device_id=device_id, ip=ip,
                        details=json.dumps(
                            {"hostname": dev.get("hostname", ""),
                             "macs": macs},
                            ensure_ascii=False,
                        ),
                        created_at=ts,
                        dedup_hours=dedup_hours,
                    )
                elif prev_online and not is_online:
                    record_event(
                        conn, "DEVICE_OFFLINE",
                        device_id=device_id, ip=ip,
                        details=json.dumps(
                            {"last_seen": prev_dev.get("last_seen", "")},
                            ensure_ascii=False,
                        ),
                        created_at=ts,
                        dedup_hours=dedup_hours,
                    )
                elif prev_dev is not None and not prev_online and is_online:
                    record_event(
                        conn, "DEVICE_ONLINE",
                        device_id=device_id, ip=ip,
                        details="",
                        created_at=ts,
                        dedup_hours=dedup_hours,
                    )

            if dev.get("conflict"):
                details = json.dumps(
                    {"macs": macs},
                    ensure_ascii=False,
                )

                # created_at не передаётся: конфликт фиксируется моментом
                # записи в БД (прежний контракт, см. TimeTests).
                record_event(
                    conn, "IP_CONFLICT",
                    device_id=device_id, ip=ip, details=details,
                    dedup_hours=dedup_hours,
                )

            # TLS-сертификаты (направление 2, п. 2.3): сохраняем
            # наблюдения issuer/срока действия/SAN по открытым HTTPS-портам
            # и фиксируем событие CERT_EXPIRING для сертификатов, которые
            # истекают в пределах порога. Записи offline из реестра
            # пропускаем: их баннеры устарели.
            if is_online:
                tls_banners = (dev.get("banners") or {}).get("tls") or {}
                for port_key, cert_info in tls_banners.items():
                    if not isinstance(cert_info, dict):
                        continue
                    try:
                        port = int(port_key)
                    except (TypeError, ValueError):
                        continue
                    upsert_device_certificate(
                        conn, device_id, ip, port, cert_info,
                        timestamp=device_timestamp,
                    )
                    days_left = cert_days_left(
                        cert_info.get("not_after"), now=scan_now,
                    )
                    if days_left is not None and days_left <= warn_days:
                        record_event(
                            conn, "CERT_EXPIRING",
                            device_id=device_id, ip=ip,
                            details=json.dumps(
                                {
                                    "port": port,
                                    "issuer": cert_info.get("issuer", ""),
                                    "not_after": cert_info.get(
                                        "not_after", ""
                                    ),
                                    "days_left": days_left,
                                },
                                ensure_ascii=False,
                            ),
                            created_at=ts,
                            dedup_hours=dedup_hours,
                        )

                # SSH host keys (направление 2, п. 2.4): сохраняем
                # наблюдения host-key на SSH-портах устройства; смена
                # отпечатка — событие SSH_KEY_CHANGED (возможна замена
                # хоста или перехват).
                ssh_banners = (dev.get("banners") or {}).get("ssh") or {}
                for port_key, ssh_info in ssh_banners.items():
                    if not isinstance(ssh_info, dict):
                        continue
                    try:
                        port = int(port_key)
                    except (TypeError, ValueError):
                        continue
                    fingerprint = str(ssh_info.get("fingerprint") or "")
                    if not fingerprint:
                        continue
                    prev = get_device_ssh_key(conn, device_id, port)
                    upsert_device_ssh_key(
                        conn, device_id, ip, port, ssh_info,
                        timestamp=device_timestamp,
                    )
                    if (prev is not None
                            and prev.get("fingerprint") != fingerprint):
                        record_event(
                            conn, "SSH_KEY_CHANGED",
                            device_id=device_id, ip=ip,
                            details=json.dumps(
                                {
                                    "port": port,
                                    "old_fingerprint": prev.get(
                                        "fingerprint", ""),
                                    "new_fingerprint": fingerprint,
                                    "key_type": ssh_info.get(
                                        "key_type", ""),
                                },
                                ensure_ascii=False,
                            ),
                            created_at=ts,
                            dedup_hours=dedup_hours,
                        )

        # Материализация изменений полей (направление 2, п. 2.1): сравнение
        # с предыдущим снимком пишется в device_changes, чтобы карточка
        # устройства и /api/device-changes не пересчитывали это на лету.
        if previous is not None:
            field_changes = detect_device_changes(previous, snapshot)
            if field_changes:
                record_device_changes(
                    conn, run_id, field_changes,
                    changed_at=ts, device_ids=device_ids,
                )

        conn.commit()

        # Заполнение подсети (направление 1, v2.2.0): при превышении
        # free_ips.notify_threshold — событие SUBNET_BUSY в очереди
        # уведомлений. Проверка не роняет скан (см. хелпер).
        _maybe_record_subnet_busy(conn, snapshot.get("subnet", ""),
                                  ts, dedup_hours)

        logger.info("снимок скана сохранён: run_id=%d, subnet=%s, устройств=%d",
                    run_id, snapshot.get("subnet", ""), len(devices))
        return run_id

    except sqlite3.Error:
        # Контекст операции важнее «голого» стектрейса в сообщении.
        logger.exception("сбой сохранения снимка в БД")
        raise
    finally:
        elapsed = time.monotonic() - started
        if elapsed > SLOW_SQL_SECONDS:
            logger.warning("сохранение снимка в БД заняло %.2f с (порог %.1f с)",
                           elapsed, SLOW_SQL_SECONDS)
        logger.debug("закрытие соединения с БД после сохранения снимка: %s",
                     db_path)
        conn.close()


def _run_to_snapshot(conn, run_row):
    """Собирает снимок из строки scan_runs и его scan_devices.raw_json."""
    devices = []
    for row in conn.execute(
            "SELECT raw_json FROM scan_devices WHERE run_id = ? ORDER BY id",
            (run_row["id"],)):
        try:
            devices.append(json.loads(row["raw_json"]))
        except (TypeError, ValueError) as exc:
            logger.debug("битый raw_json пропущен (run_id=%s): %s",
                         run_row["id"], exc)
            continue
    return {
        "timestamp": run_row["started_at"],
        "subnet": run_row["subnet"],
        "mode": run_row["mode"],
        "total_hosts": run_row["total_hosts"],
        "online_count": run_row["online_count"],
        "offline_count": run_row["offline_count"],
        "conflict_count": run_row["conflict_count"],
        "duration_sec": run_row["duration_sec"],
        "devices": devices,
    }


def load_previous_snapshot_from_db(db_path=None):
    """Последний снимок из БД или None (нет файла БД / сканов не было).

    Снимок восстанавливается из scan_runs + scan_devices.raw_json и имеет
    тот же формат, что и снимки старого scan_history.json. Чтение не создаёт
    файл базы.
    """
    path = get_db_path(db_path)
    if not path.exists():
        logger.debug("файл БД отсутствует, снимок не загружен: %s", path)
        return None
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            logger.debug("в БД нет ни одного скана: %s", path)
            return None
        return _run_to_snapshot(conn, row)
    except sqlite3.Error as e:
        logger.warning("Не удалось прочитать последний снимок из БД: %s", e)
        return None
    finally:
        logger.debug("закрытие соединения с БД: %s", path)
        conn.close()


def load_history_from_db(db_path=None, limit=100):
    """Последние `limit` снимков из БД в хронологическом порядке.

    Аналог старого scan_history.json (снимок — dict с ключами timestamp,
    subnet, devices, ...). Пустой список, если БД нет, сканов не было
    или limit <= 0. Чтение не создаёт файл базы.
    """
    if limit <= 0:
        logger.debug("история не запрашивается: limit=%d", limit)
        return []
    path = get_db_path(db_path)
    if not path.exists():
        logger.debug("файл БД отсутствует, история пуста: %s", path)
        return []
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_run_to_snapshot(conn, row) for row in reversed(rows)]
    except sqlite3.Error as e:
        logger.warning("Не удалось прочитать историю из БД: %s", e)
        return []
    finally:
        logger.debug("закрытие соединения с БД: %s", path)
        conn.close()


def load_known_devices_from_db(db_path=None):
    """Реестр известных устройств из SQLite — единый источник истины (R3).

    Формат совпадает со старым known_devices.json: {ip: entry}, где entry —
    dict с macs, hostname, friendly_name, manufacturer, device_type, model,
    os, confidence, open_ports, banners, snmp, smb, first_seen, last_seen.

    Источники: devices (identity-поля и current_ip), mac_addresses (MAC),
    scan_devices.raw_json (последний профиль: open_ports/banners/snmp/smb).
    Устройства с пустым current_ip пропускаются. Пустой dict — если БД нет
    или в ней ещё нет таблиц. Чтение не создаёт файл базы.
    """
    path = get_db_path(db_path)
    if not path.exists():
        logger.debug("файл БД отсутствует, реестр пуст: %s", path)
        return {}
    conn = get_connection(db_path)
    try:
        if not has_tables(conn):
            logger.debug("в БД нет таблиц, реестр пуст: %s", path)
            return {}
        profiles = {}
        for row in conn.execute(
                "SELECT sd.device_id, sd.raw_json FROM scan_devices sd"
                " JOIN (SELECT device_id, MAX(id) AS max_id"
                "       FROM scan_devices WHERE device_id IS NOT NULL"
                "       GROUP BY device_id) latest ON sd.id = latest.max_id"):
            try:
                profiles[row["device_id"]] = json.loads(row["raw_json"])
            except (TypeError, ValueError):
                continue
        macs_by_device = {}
        for row in conn.execute(
                "SELECT device_id, mac FROM mac_addresses ORDER BY id"):
            macs_by_device.setdefault(row["device_id"], []).append(row["mac"])
        known = {}
        for row in conn.execute(
                "SELECT id, current_ip, hostname, friendly_name, manufacturer,"
                " device_type, model, os, confidence, first_seen, last_seen"
                " FROM devices ORDER BY id"):
            ip = row["current_ip"]
            if not ip:
                continue
            profile = profiles.get(row["id"]) or {}
            known[ip] = {
                "macs":          macs_by_device.get(row["id"], []),
                "hostname":      row["hostname"] or "",
                "friendly_name": row["friendly_name"] or "",
                "manufacturer":  row["manufacturer"] or "",
                "device_type":   row["device_type"] or "",
                "model":         row["model"] or "",
                "os":            row["os"] or "",
                "confidence":    row["confidence"],
                "open_ports":    profile.get("open_ports", []),
                "banners":       profile.get("banners", {}),
                "snmp":          profile.get("snmp", {}),
                "smb":           profile.get("smb"),
                "first_seen":    row["first_seen"] or profile.get("first_seen"),
                "last_seen":     row["last_seen"] or profile.get("last_seen", ""),
            }
        return known
    except sqlite3.Error as e:
        logger.warning("Не удалось прочитать реестр из БД: %s", e)
        return {}
    finally:
        logger.debug("закрытие соединения с БД: %s", path)
        conn.close()


def migrate_known_devices_to_db(known_devices, db_path=None):
    """Мигрирует known_devices.json в SQLite.

    known_devices — словарь вида:
        {
            "172.30.96.10": {
                "macs": [...],
                "hostname": "...",
                ...
            },
            ...
        }
    """
    logger.debug("миграция реестра устройств в SQLite: %d записей",
                 len(known_devices))
    init_db(db_path)

    conn = get_connection(db_path)

    try:
        count = 0

        for ip, entry in known_devices.items():
            if not isinstance(entry, dict):
                logger.debug("запись реестра %s пропущена: не словарь", ip)
                continue

            last_seen = entry.get("last_seen") or now_iso()
            first_seen = entry.get("first_seen")

            device_id = upsert_device(
                conn,
                ip=ip,
                macs=entry.get("macs", []),
                profile=entry,
                status=STATUS_OFFLINE,
                timestamp=last_seen,
                first_seen=first_seen,
            )

            # Создаём пустую карточку актива, если её ещё нет
            conn.execute(
                """
                INSERT INTO assets (
                    device_id,
                    updated_at
                )
                VALUES (?, ?)
                ON CONFLICT(device_id)
                DO UPDATE SET
                    updated_at = excluded.updated_at
                """,
                (device_id, now_iso()),
            )

            count += 1

        conn.commit()

        logger.info("реестр устройств мигрирован: %d записей", count)
        return count

    finally:
        logger.debug("закрытие соединения с БД: %s", db_path)
        conn.close()


# Колонки с метками времени: (таблица, колонка, как трактовать значение без пояса).
# Старые версии писали локальное время без пояса в устройства, MAC-адреса,
# активы и запуски сканов; events.created_at заполнялся SQLite datetime('now'),
# то есть UTC без пояса.
TIMESTAMP_COLUMNS = (
    ("devices", "first_seen", "local"),
    ("devices", "last_seen", "local"),
    ("mac_addresses", "first_seen", "local"),
    ("mac_addresses", "last_seen", "local"),
    ("assets", "updated_at", "local"),
    ("scan_runs", "started_at", "local"),
    ("scan_runs", "finished_at", "local"),
    ("events", "created_at", "utc"),
)


def migrate_timestamps_to_utc(db_path=None):
    """Переводит сохранённые метки времени в UTC с офсетом +00:00.

    Значения без пояса в devices, mac_addresses, assets и scan_runs считаются
    локальным временем (так их писала прежняя версия), в events — UTC
    (SQLite datetime('now')). Значения с Z или смещением нормализуются к UTC.
    NULL, пустые и нечитаемые значения пропускаются без изменения.
    Неизменившиеся значения не перезаписываются, поэтому повторный запуск
    ничего не меняет. Отсутствующий файл БД не создаётся.

    Возвращает словарь {таблица: число изменённых значений} и "total".
    """
    counts = {table: 0 for table, _, _ in TIMESTAMP_COLUMNS}
    counts["total"] = 0
    path = get_db_path(db_path)
    if not path.exists():
        return counts

    skipped = 0
    started = time.monotonic()
    conn = get_connection(path)
    try:
        for table, column, naive in TIMESTAMP_COLUMNS:
            try:
                rows = conn.execute(
                    f"SELECT rowid AS _rid, {column} AS value FROM {table}"
                ).fetchall()
            except sqlite3.OperationalError as exc:
                # Старая/неполная БД без этой таблицы или колонки.
                logger.debug("таблица %s не читается, пропущена: %s",
                             table, exc)
                continue
            for row in rows:
                value = row["value"]
                if value is None or (isinstance(value, str) and not value.strip()):
                    continue
                try:
                    converted = iso_utc(parse_time(value, naive=naive))
                except (TypeError, ValueError):
                    skipped += 1
                    continue
                if converted != value:
                    conn.execute(
                        f"UPDATE {table} SET {column} = ? WHERE rowid = ?",
                        (converted, row["_rid"]),
                    )
                    counts[table] += 1
                    counts["total"] += 1
        conn.commit()
    finally:
        logger.debug("закрытие соединения с БД: %s", path)
        conn.close()

    elapsed = time.monotonic() - started
    if elapsed > SLOW_SQL_SECONDS:
        logger.warning("миграция времени заняла %.2f с (порог %.1f с)",
                       elapsed, SLOW_SQL_SECONDS)
    if skipped:
        logger.warning(
            "Миграция времени: пропущено нечитаемых значений: %d", skipped
        )
    logger.info(
        "Миграция времени завершена: обновлено значений: %d", counts["total"]
    )
    return counts


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    import tempfile
    import os

    with tempfile.TemporaryDirectory() as tmp:
        test_db = os.path.join(tmp, "test.db")

        init_db(test_db)

        conn = get_connection(test_db)

        device_id = upsert_device(
            conn,
            ip="192.168.1.10",
            macs=["aa:bb:cc:dd:ee:ff"],
            profile={
                "hostname": "test-pc",
                "manufacturer": "Dell",
                "device_type": "windows_pc",
            },
            status=STATUS_OCCUPIED,
        )

        conn.commit()
        conn.close()

        conn = get_connection(test_db)
        row = conn.execute(
            "SELECT * FROM devices WHERE id = ?",
            (device_id,),
        ).fetchone()

        assert row is not None
        assert row["hostname"] == "test-pc"
        assert row["primary_mac"] == "AA:BB:CC:DD:EE:FF"
        assert row["last_seen"].endswith("+00:00")
        assert row["first_seen"].endswith("+00:00")
        mac_row = conn.execute(
            "SELECT * FROM mac_addresses WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        assert mac_row["first_seen"].endswith("+00:00")
        assert mac_row["last_seen"].endswith("+00:00")

        assert current_schema_version(conn) == SCHEMA_VERSION
        print(f"[✓] db.py: схема v{SCHEMA_VERSION} — OK")
        print("[✓] db.py: init/upsert — OK")
        print(f"[✓] test device id = {device_id}")

        conn.close()

    print("\nВсе проверки db.py пройдены.")
