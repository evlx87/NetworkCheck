#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты фонового планировщика скана (``ncheck/server/scheduler.py``).

Поток создаётся с длинным интервалом и сразу останавливается, поэтому
тесты не зависят от реальных расписаний и не медлят.
"""

import time

import pytest

from ncheck.server.scheduler import NetworkScanScheduler


def _wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_zero_or_negative_interval_rejected():
    with pytest.raises(ValueError):
        NetworkScanScheduler(0, lambda: None)
    with pytest.raises(ValueError):
        NetworkScanScheduler(-1, lambda: None)


def test_run_once_success_and_failure():
    calls = []

    sched = NetworkScanScheduler(60, lambda: calls.append(1),
                                 run_immediately=False)
    assert sched.run_once() is True
    assert len(calls) == 1

    def broken():
        raise RuntimeError("скан упал")

    bad = NetworkScanScheduler(60, broken, run_immediately=False)
    # Ошибка глотается и логируется: поток не должен падать.
    assert bad.run_once() is False


def test_run_once_skipped_when_busy():
    sched = NetworkScanScheduler(60, lambda: None, run_immediately=False)

    acquired = sched._scan_lock.acquire(blocking=False)
    try:
        assert acquired
        # Захват захвачен извне — второй скан пропускается.
        assert sched.run_once() is False
    finally:
        sched._scan_lock.release()


def test_thread_is_daemon_with_custom_name():
    sched = NetworkScanScheduler(60, lambda: None, run_immediately=False,
                                 name="test-scanner")

    assert sched.daemon is True
    assert sched.name == "test-scanner"


def test_run_loop_scans_periodically():
    calls = []
    sched = NetworkScanScheduler(0.01, lambda: calls.append(1),
                                 run_immediately=True)
    sched.start()
    try:
        # Немедленный запуск плюс как минимум один тег по расписанию.
        assert _wait_until(lambda: len(calls) >= 2)
    finally:
        sched.stop(timeout=2.0)

    sched.join(timeout=2.0)
    assert not sched.is_alive()


def test_stop_before_first_tick_prevents_scan():
    calls = []
    # Длинный интервал: первый тег не успевает наступить до stop().
    sched = NetworkScanScheduler(300, lambda: calls.append(1),
                                 run_immediately=False)
    sched.start()
    sched.stop(timeout=2.0)
    sched.join(timeout=2.0)

    assert not sched.is_alive()
    assert calls == []


def test_stop_from_inside_scan_does_not_deadlock():
    calls = []

    def scan():
        calls.append(1)
        scheduler.stop()  # из собственного потока — без join

    scheduler = NetworkScanScheduler(300, scan, run_immediately=True)
    scheduler.start()
    scheduler.join(timeout=3.0)

    assert not scheduler.is_alive()
    assert calls == [1]
