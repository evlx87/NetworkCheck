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
