#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дополнительное покрытие ``ncheck/server/ratelimit.py``."""

from ncheck.server.ratelimit import SlidingWindowLimiter


def test_reset_clears_all_counters():
    """reset() полностью очищает счётчики по всем ключам."""
    limiter = SlidingWindowLimiter(1, 60)
    assert limiter.allow("ip-a", now=0)[0] is True
    assert limiter.allow("ip-a", now=1)[0] is False
    limiter.reset()
    # после сброса окно свободно и для заблокированного, и для нового ключа
    assert limiter.allow("ip-a", now=2)[0] is True
    assert limiter.allow("ip-b", now=2)[0] is True


def test_constructor_clamps_values():
    """Нулевые/отрицательные параметры нормализуются до рабочих."""
    limiter = SlidingWindowLimiter(0, 0)
    assert limiter.max_attempts == 1
    assert limiter.window_seconds >= 0.001
    assert limiter.allow("k", now=0)[0] is True
    # вторая попытка внутри микроскопического окна — отказ
    assert limiter.allow("k", now=0.0005)[0] is False


def test_keys_are_independent():
    """Лимит считается отдельно для каждого ключа (IP)."""
    limiter = SlidingWindowLimiter(1, 60)
    assert limiter.allow("a", now=0)[0] is True
    assert limiter.allow("a", now=1)[0] is False
    assert limiter.allow("b", now=1)[0] is True
