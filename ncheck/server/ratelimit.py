#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Скользящее окно rate limiting (этап 4.2, риск R26).

Лимитер внутрипроцессный: waitress обслуживает приложение в одном
процессе, а при нескольких воркерах каждый считает лимит сам (консервативно).
Потокобезопасность — через ``threading.Lock``; ключи (IP) чистятся лениво
при обращении, поэтому память не растёт бесконечно.
"""

import logging
import threading
import time
from collections import defaultdict, deque


logger = logging.getLogger(__name__)


class SlidingWindowLimiter:
    """Не более ``max_attempts`` событий на ключ за ``window_seconds``.

    Метод ``allow`` фиксирует событие только при разрешении: отклонённые
    попытки не расширяют окно (иначе флуд сам продлевал бы блокировку).
    """

    def __init__(self, max_attempts, window_seconds):
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = max(0.001, float(window_seconds))
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, now=None):
        """Проверяет и (при разрешении) фиксирует событие.

        Возвращает ``(allowed, retry_after_seconds)``: при отказе
        ``retry_after`` — через сколько секунд окно освободится (не меньше 1).
        """
        now = time.monotonic() if now is None else float(now)
        window = self.window_seconds
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= self.max_attempts:
                retry_after = window - (now - hits[0])
                logger.warning(
                    "Сработал лимит частоты: ключ %s — %s попыток за %s с, "
                    "повтор через ~%s с",
                    key, self.max_attempts, int(window),
                    max(1, int(retry_after) + 1),
                )
                return False, max(1, int(retry_after) + 1)
            hits.append(now)
            return True, 0

    def reset(self):
        """Полностью очищает счётчики (для тестов)."""
        with self._lock:
            self._hits.clear()
        logger.debug("Лимитер частоты сброшен: счётчики очищены")
