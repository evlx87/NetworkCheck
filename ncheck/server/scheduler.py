#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Периодический фоновый сетевой скан центрального сервера.

Планировщик поддерживает аренду (риск R12): при нескольких процессах
над одной базой перед каждым сканом захватывается аренда в SQLite —
если её держит другой живой процесс, тик пропускается. Благодаря
этому скан можно вынести в отдельный сервис или cron (``ncheck-server
scheduler``) без дублирования со сканом внутри серверного процесса.
"""

import logging
import threading

from ncheck import backup as backup_mod
from ncheck import retention as retention_mod
from ncheck.server import lease


logger = logging.getLogger(__name__)

# Минимальный срок жизни аренды: короткий скан не теряет аренду между
# тиками при малых интервалах.
_LEASE_MIN_TTL_SECONDS = 60.0


class NetworkScanScheduler(threading.Thread):
    """Запускает scan_func с заданным интервалом, не перекрывая запуски.

    При ``db_path`` скан выполняется под арендой планировщика
    (``ncheck/server/lease.py``): дубли скана из других процессов над
    той же базой исключены (R12). Без ``db_path`` поведение прежнее.
    """

    def __init__(self, interval_seconds, scan_func, run_immediately=True,
                 name="networkcheck-scanner", db_path=None,
                 lease_name=lease.LEASE_NAME_DEFAULT, lease_owner=None,
                 lease_ttl_seconds=None):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds должен быть больше нуля")
        super().__init__(name=name, daemon=True)
        self.interval_seconds = float(interval_seconds)
        self.scan_func = scan_func
        self.run_immediately = run_immediately
        self.db_path = db_path
        self.lease_name = lease_name
        self.lease_owner = lease_owner or lease.default_owner()
        if lease_ttl_seconds is None:
            # Аренда должна переживать медленный скан и следующий тик:
            # иначе пока владелец ещё работает, другой запустит дубль.
            self.lease_ttl_seconds = max(
                3.0 * self.interval_seconds, _LEASE_MIN_TTL_SECONDS)
        else:
            self.lease_ttl_seconds = float(lease_ttl_seconds)
        self._stop_event = threading.Event()
        self._scan_lock = threading.Lock()

    def _acquire_lease(self):
        """Захватывает/продлевает аренду. True, если db_path не задан."""
        if self.db_path is None:
            return True
        return lease.acquire(
            self.db_path, self.lease_owner, name=self.lease_name,
            ttl_seconds=self.lease_ttl_seconds,
        )

    def run_once(self):
        """Один скан. Возвращает True при успехе и False при ошибке/занятости."""
        if not self._scan_lock.acquire(blocking=False):
            logger.warning("Предыдущий сетевой скан ещё выполняется — пропуск")
            return False
        try:
            if not self._acquire_lease():
                logger.warning(
                    "Аренду планировщика держит другой процесс — скан "
                    "пропущен (R12: дубли сканов исключены)")
                return False
            logger.info("Сетевой скан начат (планировщик %s)", self.name)
            try:
                self.scan_func()
                logger.info("Сетевой скан завершён успешно (планировщик %s)",
                            self.name)
                # Длинный скан мог пережить аренду — после завершения
                # продлеваем её, чтобы другие не начали дубль.
                self._acquire_lease()
                return True
            except Exception:
                logger.exception("Фоновый сетевой скан завершился ошибкой")
                return False
        finally:
            self._scan_lock.release()

    def run(self):
        logger.info("Планировщик сетевого скана запущен: интервал %s с",
                    self.interval_seconds)
        if self.run_immediately and not self._stop_event.is_set():
            self.run_once()
        while not self._stop_event.wait(self.interval_seconds):
            logger.debug("Планировщик %s: тик по расписанию", self.name)
            self.run_once()

    def stop(self, timeout=5.0):
        logger.info("Планировщик сетевого скана останавливается: %s",
                    self.name)
        self._stop_event.set()
        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=timeout)
        if self.db_path is not None:
            # Best effort: снять аренду, чтобы другой экземпляр мог
            # принять скан без ожидания истечения срока.
            lease.release(self.db_path, self.lease_owner,
                          name=self.lease_name)


class BackupScheduler(threading.Thread):
    """Периодическое резервное копирование базы данных (секция [backup]).

    Копия создаётся модулем ``ncheck/backup.py`` (SQLite backup API,
    проверка ``PRAGMA integrity_check`` до и после копии, ротация
    ``keep`` последних копий). При ``db_path`` перед копированием
    захватывается аренда ``db-backup``: при нескольких процессах
    сервера над одной базой копия создаётся только одним из них.
    Ошибки копируются в лог и не роняют поток.
    """

    LEASE_NAME_BACKUP = "db-backup"

    # Аренда не должна истекать между тиками при малых интервалах.
    _LEASE_MIN_TTL_SECONDS = 60.0

    def __init__(self, interval_seconds, backup_func=None,
                 run_immediately=False, name="networkcheck-backup",
                 db_path=None, lease_owner=None, lease_ttl_seconds=None):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds должен быть больше нуля")
        super().__init__(name=name, daemon=True)
        self.interval_seconds = float(interval_seconds)
        self.db_path = db_path
        if backup_func is None:
            self.backup_func = lambda: backup_mod.make_backup(db_path=db_path)
        else:
            self.backup_func = backup_func
        self.run_immediately = run_immediately
        self.lease_owner = lease_owner or lease.default_owner()
        if lease_ttl_seconds is None:
            self.lease_ttl_seconds = max(
                3.0 * self.interval_seconds, self._LEASE_MIN_TTL_SECONDS)
        else:
            self.lease_ttl_seconds = float(lease_ttl_seconds)
        self._stop_event = threading.Event()
        self._backup_lock = threading.Lock()

    def _acquire_lease(self):
        """Захватывает/продлевает аренду. True, если db_path не задан."""
        if self.db_path is None:
            return True
        return lease.acquire(
            self.db_path, self.lease_owner, name=self.LEASE_NAME_BACKUP,
            ttl_seconds=self.lease_ttl_seconds,
        )

    def run_once(self):
        """Одна копия базы. True при успехе, False при ошибке/занятости."""
        if not self._backup_lock.acquire(blocking=False):
            logger.warning(
                "Предыдущее резервное копирование ещё выполняется — пропуск")
            return False
        try:
            if not self._acquire_lease():
                logger.warning(
                    "Аренду резервного копирования держит другой процесс — "
                    "копия пропускается (дубли исключены)")
                return False
            logger.info("Резервное копирование базы начато (планировщик %s)",
                        self.name)
            try:
                result = self.backup_func()
            except Exception:
                logger.exception(
                    "Фоновое резервное копирование базы завершилось ошибкой")
                return False
            if result is None:
                logger.warning(
                    "Резервная копия не создана (см. сообщения выше)")
            else:
                logger.info("Резервная копия базы создана: %s", result)
            return True
        finally:
            self._backup_lock.release()

    def run(self):
        logger.info(
            "Планировщик резервного копирования запущен: интервал %s с",
            self.interval_seconds)
        if self.run_immediately and not self._stop_event.is_set():
            self.run_once()
        while not self._stop_event.wait(self.interval_seconds):
            logger.debug("Планировщик %s: тик резервного копирования",
                         self.name)
            self.run_once()

    def stop(self, timeout=5.0):
        logger.info(
            "Планировщик резервного копирования останавливается: %s",
            self.name)
        self._stop_event.set()
        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=timeout)


class RetentionScheduler(threading.Thread):
    """Периодическая задача ретенции (секция [retention], п. 3.4).

    В рамках задачи пересчитываются и дополняются месячные агрегаты
    (``monthly_stats``) и сжимаются старые строки ``scan_devices`` по
    политике (``ncheck/retention.py``): перед удалением агрегаты за
    удаляемые периоды гарантированно пересчитаны и сохранены, поэтому
    исторические тренды остаются корректными. При ``db_path`` перед
    выполнением захватывается аренда ``db-retention``: при нескольких
    процессах сервера над одной базой ретенцию выполняет только один
    из них (дубли исключены). Ошибки копируются в лог и не роняют поток.
    """

    LEASE_NAME_RETENTION = "db-retention"

    # Аренда не должна истекать между тиками при малых интервалах.
    _LEASE_MIN_TTL_SECONDS = 60.0

    def __init__(self, interval_seconds, retention_func=None,
                 run_immediately=False, name="networkcheck-retention",
                 db_path=None, lease_owner=None, lease_ttl_seconds=None):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds должен быть больше нуля")
        super().__init__(name=name, daemon=True)
        self.interval_seconds = float(interval_seconds)
        self.db_path = db_path
        if retention_func is None:
            self.retention_func = lambda: retention_mod.apply_retention(
                db_path=db_path)
        else:
            self.retention_func = retention_func
        self.run_immediately = run_immediately
        self.lease_owner = lease_owner or lease.default_owner()
        if lease_ttl_seconds is None:
            self.lease_ttl_seconds = max(
                3.0 * self.interval_seconds, self._LEASE_MIN_TTL_SECONDS)
        else:
            self.lease_ttl_seconds = float(lease_ttl_seconds)
        self._stop_event = threading.Event()
        self._retention_lock = threading.Lock()

    def _acquire_lease(self):
        """Захватывает/продлевает аренду. True, если db_path не задан."""
        if self.db_path is None:
            return True
        return lease.acquire(
            self.db_path, self.lease_owner, name=self.LEASE_NAME_RETENTION,
            ttl_seconds=self.lease_ttl_seconds,
        )

    def run_once(self):
        """Один цикл ретенции. True при успехе, False при ошибке/занятости."""
        if not self._retention_lock.acquire(blocking=False):
            logger.warning(
                "Предыдущая ретенция ещё выполняется — пропуск")
            return False
        try:
            if not self._acquire_lease():
                logger.warning(
                    "Аренду ретенции держит другой процесс — тик "
                    "пропускается (дубли исключены)")
                return False
            logger.info("Ретенция начата (планировщик %s)", self.name)
            try:
                summary = self.retention_func()
            except Exception:
                logger.exception(
                    "Фоновая задача ретенции завершилась ошибкой")
                return False
            if isinstance(summary, dict):
                logger.info(
                    "Ретенция завершена: месяцев пересчитано %d, "
                    "строк scan_devices удалено %d",
                    summary.get("rollup_months", 0),
                    summary.get("deleted", 0),
                )
            else:
                logger.info("Ретенция завершена: %s", summary)
            return True
        finally:
            self._retention_lock.release()

    def run(self):
        logger.info(
            "Планировщик ретенции запущен: интервал %s с",
            self.interval_seconds)
        if self.run_immediately and not self._stop_event.is_set():
            self.run_once()
        while not self._stop_event.wait(self.interval_seconds):
            logger.debug("Планировщик %s: тик ретенции", self.name)
            self.run_once()

    def stop(self, timeout=5.0):
        logger.info("Планировщик ретенции останавливается: %s", self.name)
        self._stop_event.set()
        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=timeout)
        if self.db_path is not None:
            # Best effort: снять аренду, чтобы другой экземпляр мог
            # принять ретенцию без ожидания истечения срока.
            lease.release(self.db_path, self.lease_owner,
                          name=self.LEASE_NAME_RETENTION)


class BuildSyncScheduler(threading.Thread):
    """Фоновая синхронизация сборок агентов из репозитория
    (секция [agent-updates], план v2.4.x, п. 4.5).

    Запускает ``sync_func`` с заданным интервалом, не перекрывая
    запуски. При ``db_path`` перед выполнением захватывается аренда
    ``db-build-sync``: при нескольких процессах сервера над одной базой
    синхронизирует только один из них (дубли исключены). Ошибки
    копируются в лог и не роняют поток.
    """

    LEASE_NAME_BUILD_SYNC = "db-build-sync"

    # Аренда не должна истекать между тиками при малых интервалах.
    _LEASE_MIN_TTL_SECONDS = 60.0

    def __init__(self, interval_seconds, sync_func,
                 run_immediately=False, name="networkcheck-build-sync",
                 db_path=None, lease_owner=None, lease_ttl_seconds=None):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds должен быть больше нуля")
        if sync_func is None:
            raise ValueError(
                "sync_func обязателен: синхронизация собирает "
                "подключение, репозиторий и токен на месте вызова"
            )
        super().__init__(name=name, daemon=True)
        self.interval_seconds = float(interval_seconds)
        self.db_path = db_path
        self.sync_func = sync_func
        self.run_immediately = run_immediately
        self.lease_owner = lease_owner or lease.default_owner()
        if lease_ttl_seconds is None:
            self.lease_ttl_seconds = max(
                3.0 * self.interval_seconds, self._LEASE_MIN_TTL_SECONDS)
        else:
            self.lease_ttl_seconds = float(lease_ttl_seconds)
        self._stop_event = threading.Event()
        self._sync_lock = threading.Lock()

    def _acquire_lease(self):
        """Захватывает/продлевает аренду. True, если db_path не задан."""
        if self.db_path is None:
            return True
        return lease.acquire(
            self.db_path, self.lease_owner, name=self.LEASE_NAME_BUILD_SYNC,
            ttl_seconds=self.lease_ttl_seconds,
        )

    def run_once(self):
        """Одна синхронизация. True при успехе, False при ошибке/занятости."""
        if not self._sync_lock.acquire(blocking=False):
            logger.warning(
                "Предыдущая синхронизация сборок ещё выполняется — пропуск")
            return False
        try:
            if not self._acquire_lease():
                logger.warning(
                    "Аренду синхронизации сборок держит другой процесс — "
                    "синхронизация пропускается (дубли исключены)")
                return False
            logger.info("Синхронизация сборок из репозитория начата "
                        "(планировщик %s)", self.name)
            try:
                result = self.sync_func()
            except Exception:
                logger.exception(
                    "Фоновая синхронизация сборок из репозитория "
                    "завершилась ошибкой")
                return False
            if isinstance(result, dict):
                logger.info(
                    "Синхронизация сборок: найдено=%s, зарегистрировано=%s, "
                    "пропущено=%s, ошибки=%s",
                    result.get("found"), result.get("registered"),
                    result.get("skipped"), result.get("errors"),
                )
            return True
        finally:
            self._sync_lock.release()

    def run(self):
        logger.info(
            "Планировщик синхронизации сборок запущен: интервал %s с",
            self.interval_seconds)
        if self.run_immediately and not self._stop_event.is_set():
            self.run_once()
        while not self._stop_event.wait(self.interval_seconds):
            logger.debug("Планировщик %s: тик синхронизации сборок",
                         self.name)
            self.run_once()

    def stop(self, timeout=5.0):
        logger.info(
            "Планировщик синхронизации сборок останавливается: %s",
            self.name)
        self._stop_event.set()
        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=timeout)
        if self.db_path is not None:
            # Best effort: снять аренду, чтобы другой экземпляр мог
            # принять синхронизацию без ожидания истечения срока.
            lease.release(self.db_path, self.lease_owner,
                          name=self.LEASE_NAME_BUILD_SYNC)
