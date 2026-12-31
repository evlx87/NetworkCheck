#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Резервное копирование базы данных NetworkCheck (направление 3, п. 3.3).

Копия создаётся через SQLite backup API (атомарно, согласованно с
работающими соединениями) в каталог резервных копий с именем
``ncheck-<UTC-timestamp>.db``. Перед копированием и после него
выполняется ``PRAGMA integrity_check`` (если включён настройкой
``backup.integrity_check``): при проблеме исходной базы копия не
создаётся, а неудачная копия удаляется. После успешной копии
выполняется ротация: хранится не более ``backup.keep`` последних
копий, старые удаляются.

Ошибки не пробрасываются наружу: :func:`make_backup` логирует причину
и возвращает ``None`` — фоновый цикл планировщика не должен падать.

Конфигурация (секция ``[backup]``):

* ``enabled`` — запускать ли периодическое копирование в сервере;
* ``interval_hours`` — периодичность, часы;
* ``keep`` — сколько последних копий хранить;
* ``dir`` — каталог копий (пусто — ``<каталог БД>/backups``);
* ``integrity_check`` — проверять целостность до и после копии.

Ручной запуск и просмотр копий: ``ncheck db backup`` (см.
``ncheck/admin_cli.py``); для cron подходит разовый вызов той же
команды.
"""

import logging
import re
import sqlite3
from pathlib import Path

from ncheck import db, settings
from ncheck.timeutil import utc_now

logger = logging.getLogger(__name__)

# Имя копии: ncheck-<ГГГГММДД-ЧЧММСС>.db (фиксированная ширина —
# сортировка по имени совпадает с сортировкой по времени).
# Суффикс «-1, -2…» — защита от коллизий при нескольких копиях
# в одну и ту же секунду. Сортировка — по timestamp и счётчику
# из имени (простая лексикографическая сортировка суффикс бы путала).
_BACKUP_NAME_RE = re.compile(r"^ncheck-(\d{8}-\d{6})(?:-(\d+))?\.db$")
_BACKUP_GLOB = "ncheck-*.db"


def _backup_dir(db_path=None, backup_dir=None):
    """Каталог копий: явный аргумент -> backup.dir -> <каталог БД>/backups."""
    if backup_dir:
        return Path(backup_dir)

    configured = str(settings.get("backup.dir") or "").strip()
    if configured:
        return Path(configured)

    return db.get_db_path(db_path).resolve().parent / "backups"


def list_backups(db_path=None, backup_dir=None):
    """Возвращает список копий (Path), отсортированный по времени в имени.

    Пустой список, если каталог копий не существует или копий нет.
    """
    directory = _backup_dir(db_path, backup_dir)
    if not directory.is_dir():
        return []

    def sort_key(path):
        match = _BACKUP_NAME_RE.match(path.name)
        if not match:
            return None
        timestamp, counter = match.groups()
        return (timestamp, int(counter) if counter else 0)

    copies = [path for path in directory.glob(_BACKUP_GLOB)
              if path.is_file() and sort_key(path) is not None]
    return sorted(copies, key=sort_key)


def _integrity_ok(conn):
    """True, если PRAGMA integrity_check вернул 'ok'."""
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
    except sqlite3.Error as exc:
        logger.error("PRAGMA integrity_check не выполнен: %s", exc)
        return False

    return bool(row) and str(row[0]).strip().lower() == "ok"


def rotate_backups(directory, keep):
    """Удаляет все копии каталога, кроме ``keep`` самых свежих.

    Сортировка — по timestamp в имени файла. ``keep <= 0`` — ротация
    пропускается с предупреждением (не удаляем всё подряд).
    Возвращает список удалённых путей.
    """
    keep = int(keep)
    if keep <= 0:
        logger.warning(
            "backup.keep=%d некорректен — ротация копий пропущена", keep)
        return []

    backups = list_backups(backup_dir=directory)
    if len(backups) <= keep:
        return []

    removed = []
    for path in backups[:-keep]:
        try:
            path.unlink()
        except OSError as exc:
            logger.error("Не удалось удалить старую копию %s: %s", path, exc)
            continue
        removed.append(path)
        logger.info("Ротация: удалена старая копия %s", path)

    return removed


def _unique_target(directory, timestamp):
    """Целевой путь копии; при коллизии имён добавляет суффикс -1, -2…"""
    base = f"ncheck-{timestamp}.db"
    target = directory / base
    counter = 1
    while target.exists():
        target = directory / f"ncheck-{timestamp}-{counter}.db"
        counter += 1
    return target


def make_backup(db_path=None, backup_dir=None, keep=None,
                integrity_check=None):
    """Создаёт резервную копию базы данных.

    Параметры (``None`` — брать из конфигурации ``[backup]``):

    * ``db_path`` — файл базы (по умолчанию ``storage.database``);
    * ``backup_dir`` — каталог копий;
    * ``keep`` — сколько последних копий хранить (ротация);
    * ``integrity_check`` — проверять целостность до и после копии.

    Возвращает :class:`Path` созданной копии или ``None``, если копия
    не создана (нет файла БД, проблема целостности, ошибка). Исключения
    не пробрасываются — только лог.
    """
    try:
        return _make_backup(db_path, backup_dir, keep, integrity_check)
    except Exception as exc:  # noqa: BLE001 — цикл планировщика не роняем
        logger.exception("Ошибка резервного копирования базы: %s", exc)
        return None


def _make_backup(db_path, backup_dir, keep, integrity_check):
    path = db.get_db_path(db_path)
    if not path.exists():
        logger.warning(
            "Файл БД отсутствует, копия не создаётся: %s", path)
        return None

    if integrity_check is None:
        integrity_check = bool(settings.get("backup.integrity_check"))
    if keep is None:
        keep = int(settings.get("backup.keep"))

    directory = _backup_dir(db_path, backup_dir)

    source = sqlite3.connect(str(path))
    try:
        if integrity_check and not _integrity_ok(source):
            logger.warning(
                "Целостность БД нарушена (PRAGMA integrity_check до копии) "
                "— резервная копия не создаётся: %s", path)
            return None

        directory.mkdir(parents=True, exist_ok=True)
        timestamp = utc_now().strftime("%Y%m%d-%H%M%S")
        target = _unique_target(directory, timestamp)

        logger.info("Создание резервной копии базы: %s -> %s", path, target)
        dest = sqlite3.connect(str(target))
        try:
            source.backup(dest)
        finally:
            dest.close()

        if integrity_check:
            verified = sqlite3.connect(str(target))
            try:
                ok = _integrity_ok(verified)
            finally:
                verified.close()
            if not ok:
                logger.error(
                    "Целостность копии нарушена (PRAGMA integrity_check "
                    "после копии) — копия удалена: %s", target)
                try:
                    target.unlink()
                except OSError as unlink_exc:
                    logger.error("Не удалось удалить копию %s: %s",
                                 target, unlink_exc)
                return None

        logger.info("Резервная копия базы создана: %s", target)
        rotate_backups(directory, keep)
        return target
    finally:
        source.close()
