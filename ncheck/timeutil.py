#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — единые функции работы со временем.

Все метки времени, которые сохраняет библиотека, записываются в UTC
в формате ISO 8601 с явным смещением ``+00:00``. Модуль ничего не
печатает; необразцы временных меток помечаются предупреждением в логе.
"""

import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

__all__ = ["utc_now", "now_iso", "iso_utc", "parse_time"]


def utc_now():
    """Текущее время UTC (aware, без микросекунд)."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def now_iso():
    """Текущее время UTC в ISO 8601 со смещением +00:00."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def iso_utc(value):
    """Приводит aware datetime к ISO-строке в UTC с суффиксом +00:00."""
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_time(value, naive="utc"):
    """Разбирает ISO-строку или datetime в aware datetime UTC.

    naive="utc"   — значение без пояса считается UTC (SQLite datetime('now'),
                    сервер, новые записи);
    naive="local" — значение без пояса считается локальным временем
                    (старые known_devices.json и записи БД до перехода на UTC).
    Строки с суффиксом Z и явным смещением приводятся к UTC.
    """
    if naive not in ("utc", "local"):
        raise ValueError(f"Неизвестный режим naive: {naive!r}")
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            logger.warning("Не удалось разобрать метку времени %r", value)
            raise
    if dt.tzinfo is None:
        if naive == "local":
            dt = dt.astimezone(timezone.utc)
        else:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
