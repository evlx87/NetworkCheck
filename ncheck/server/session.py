#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Серверные сессии дашборда (направление 4, пункт 4.8).

Решение пользователя (UPDATE_PLAN.md, коммит 65d4268): «API-ключ
вводится при логине и хранится серверно (сессия), а не в localStorage
браузера».

Модель доступа:
- вход — ``POST /api/login {api_key}``: сервер проверяет ключ
  существующей RBAC-механикой (``auth.authenticate_api_key``) и при
  успехе создаёт **внутрипроцессную** запись сессии; браузеру
  отдаётся только идентификатор сессии в httpOnly-cookie
  ``ncheck_session`` (SameSite=Lax, Secure при TLS) — сырой API-ключ
  в браузере не хранится;
- каждый защищённый запрос принимает либо заголовок
  ``Authorization: Bearer <ключ>`` (обратная совместимость: API-
  клиенты и скрипты работают как раньше), либо cookie-сессию;
- сессия хранит только ``key_id`` строки ключа: при каждом запросе
  ключ дополнительно проверяется в БД (``auth.key_row_active``),
  поэтому отзыв или истечение ключа немедленно убивает сессию;
- TTL — ``server.session_ttl_hours`` (по умолчанию 12 ч), продляется
  по активности (скользящее окно);
- защита от подбора ключа — ``LoginFailureGuard``: не более
  ``LOGIN_MAX_FAILURES`` неудачных входов на IP за
  ``LOGIN_WINDOW_MINUTES`` минут (429 с Retry-After).

Почему in-memory-сессии, а не подписанная cookie: сервер работает в
одном процессе waitress (так же устроен внутрипроцессный rate
limiter), in-memory-хранилище даёт мгновенный серверный logout и
отзыв без отдельного секрет-ключа подписи; цена — все сессии теряются
при перезапуске сервера (нужен повторный вход). Ограничение
задокументировано в ``docs/security.md``.
"""

import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from ncheck.timeutil import iso_utc, parse_time, utc_now


logger = logging.getLogger(__name__)

# Имя cookie-сессии (httpOnly; SameSite=Lax; Secure при TLS).
SESSION_COOKIE_NAME = "ncheck_session"

# TTL сессии по умолчанию, часы (конфиг: server.session_ttl_hours).
DEFAULT_TTL_HOURS = 12

# Brute-force защита /api/login: неудачных попыток на IP за окно.
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_MINUTES = 15


def _parse_or_none(value):
    try:
        return parse_time(value)
    except (TypeError, ValueError, OverflowError):
        return None


class SessionStore:
    """Внутрипроцессное хранилище сессий дашборда (пункт 4.8).

    Потокобезопасность — через ``threading.Lock`` (как у rate
    limiter'а): waitress обслуживает приложение в одном процессе.
    Истёкшие записи удаляются лениво при обращении, поэтому память не
    растёт бесконечно.
    """

    def __init__(self, ttl_hours=DEFAULT_TTL_HOURS):
        self.ttl_hours = max(1, int(ttl_hours))
        self.ttl_seconds = self.ttl_hours * 3600
        self._sessions = {}
        self._lock = threading.Lock()

    def create(self, key_row, ip="", now=None):
        """Создаёт сессию для строки API-ключа; возвращает её копию.

        Сырой ключ в сессию не попадает: хранятся только id и снапшот
        метки/роли ключа (для журнала и индикатора дашборда).
        """
        now_dt = parse_time(now) if now is not None else utc_now()
        session_id = secrets.token_urlsafe(32)
        record = {
            "id": session_id,
            "key_id": int(key_row["id"]),
            "role": str(key_row["role"] or ""),
            "label": str(key_row["label"] or ""),
            "ip": str(ip or "")[:64],
            "created_at": iso_utc(now_dt),
            "expires_at": iso_utc(
                now_dt + timedelta(seconds=self.ttl_seconds)
            ),
            "last_seen": iso_utc(now_dt),
        }
        with self._lock:
            self._prune_locked(now_dt)
            self._sessions[session_id] = record
        logger.info(
            "Создана серверная сессия: key_id=%s, роль=%s, метка=%s, "
            "действует до %s",
            record["key_id"], record["role"], record["label"] or "—",
            record["expires_at"],
        )
        return dict(record)

    def get(self, session_id, now=None):
        """Активная сессия по идентификатору или None (истёкшая — None)."""
        if not session_id:
            return None
        now_dt = parse_time(now) if now is not None else utc_now()
        with self._lock:
            self._prune_locked(now_dt)
            record = self._sessions.get(str(session_id))
            return dict(record) if record is not None else None

    def touch(self, session, now=None):
        """Продлевает TTL сессии по активности (скользящее окно)."""
        if not session or not session.get("id"):
            return
        now_dt = parse_time(now) if now is not None else utc_now()
        with self._lock:
            record = self._sessions.get(str(session["id"]))
            if record is None:
                return
            record["expires_at"] = iso_utc(
                now_dt + timedelta(seconds=self.ttl_seconds)
            )
            record["last_seen"] = iso_utc(now_dt)

    def destroy(self, session_id):
        """Уничтожает сессию (logout). True, если сессия существовала."""
        with self._lock:
            existed = self._sessions.pop(str(session_id or ""), None)
        if existed is not None:
            logger.info(
                "Серверная сессия уничтожена: key_id=%s, метка=%s",
                existed["key_id"], existed["label"] or "—",
            )
            return True
        return False

    def _prune_locked(self, now_dt):
        expired = [
            session_id
            for session_id, record in self._sessions.items()
            if _parse_or_none(record.get("expires_at")) is not None
            and _parse_or_none(record["expires_at"]) <= now_dt
        ]
        for session_id in expired:
            del self._sessions[session_id]


class LoginFailureGuard:
    """Счётчик неудачных входов по IP — защита /api/login от подбора.

    Учёт только неудач (успешный вход сбрасывает счётчик IP); окно
    скользящее. При исчерпании лимита вызывающий код отвечает 429 с
    ``Retry-After``; каждый отказ additionally логируется и пишется в
    журнал аудита (``login_failed``).
    """

    def __init__(self, max_failures=LOGIN_MAX_FAILURES,
                 window_minutes=LOGIN_WINDOW_MINUTES):
        self.max_failures = max(1, int(max_failures))
        self.window_seconds = max(1, int(window_minutes)) * 60
        self._failures = defaultdict(deque)
        self._lock = threading.Lock()

    def _recent(self, ip, now):
        hits = self._failures[ip]
        while hits and now - hits[0] >= self.window_seconds:
            hits.popleft()
        return hits

    def blocked(self, ip, now=None):
        """Секунд до разблокировки; 0 — вход разрешён."""
        now = time.monotonic() if now is None else float(now)
        with self._lock:
            hits = self._recent(ip, now)
            if len(hits) >= self.max_failures:
                remaining = self.window_seconds - (now - hits[0])
                return max(1, int(remaining) + 1)
            return 0

    def register_failure(self, ip, now=None):
        now = time.monotonic() if now is None else float(now)
        with self._lock:
            self._recent(ip, now).append(now)

    def reset(self, ip):
        """Сбрасывает счётчик IP (успешный вход)."""
        with self._lock:
            self._failures.pop(ip, None)
