#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Периодический фоновый сетевой скан центрального сервера."""

import logging
import threading


logger = logging.getLogger(__name__)


class NetworkScanScheduler(threading.Thread):
    """Запускает scan_func с заданным интервалом, не перекрывая запуски."""

    def __init__(self, interval_seconds, scan_func, run_immediately=True,
                 name="networkcheck-scanner"):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds должен быть больше нуля")
        super().__init__(name=name, daemon=True)
        self.interval_seconds = float(interval_seconds)
        self.scan_func = scan_func
        self.run_immediately = run_immediately
        self._stop_event = threading.Event()
        self._scan_lock = threading.Lock()

    def run_once(self):
        """Один скан. Возвращает True при успехе и False при ошибке/занятости."""
        if not self._scan_lock.acquire(blocking=False):
            logger.warning("Предыдущий сетевой скан ещё выполняется — пропуск")
            return False
        logger.info("Сетевой скан начат (планировщик %s)", self.name)
        try:
            self.scan_func()
            logger.info("Сетевой скан завершён успешно (планировщик %s)",
                        self.name)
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
