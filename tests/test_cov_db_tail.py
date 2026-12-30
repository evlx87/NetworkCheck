#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Точечный тест строки 1419 ``ncheck/db.py``.

Покрывает предупреждение «сохранение снимка в БД заняло … с» в
finally-блоке :func:`save_snapshot_to_db`: часы подменены детерминированно
(первый вызов ``time.monotonic`` фиксирует ``started``, последующие —
«прошло 2 с»), поэтому порог ``SLOW_SQL_SECONDS`` гарантированно превышён
без реальных задержек. БД — временная (``tmp_db_path``); сеть и
подпроцессы не используются.
"""

import logging

from ncheck import db
from ncheck.config import STATUS_OCCUPIED


def test_slow_save_logs_warning(monkeypatch, caplog, tmp_db_path):
    """elapsed > SLOW_SQL_SECONDS → WARNING в finally (строка 1419)."""
    calls = {"n": 0}

    def fake_monotonic():
        calls["n"] += 1
        # Первый вызов — фиксация started; все последующие — «+2 секунды».
        return 0.0 if calls["n"] == 1 else 2.0

    monkeypatch.setattr(db.time, "monotonic", fake_monotonic)
    caplog.set_level(logging.WARNING, logger="ncheck.db")

    snapshot = {
        "timestamp": "2026-12-30T00:00:00+00:00",
        "subnet": "",
        "devices": [{
            "ip": "10.9.0.5",
            "macs": ["AA:BB:CC:DD:EE:01"],
            "status": STATUS_OCCUPIED,
            "hostname": "pc-tail",
        }],
        "total_hosts": 1,
        "online_count": 1,
        "offline_count": 0,
    }
    run_id = db.save_snapshot_to_db(snapshot, db_path=tmp_db_path)

    assert run_id is not None
    messages = [record.getMessage() for record in caplog.records]
    assert any("сохранение снимка в БД заняло" in message
               for message in messages)
