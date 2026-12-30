#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Целевое покрытие веток ``ncheck/server/app.py`` (задача покрытия).

Тестируются недостижимые штатными сценариями ветки: INFO-лог
«Медленный запрос» при нулевом пороге ``_SLOW_REQUEST_SECONDS``,
400 на нецелые ``a``/``b`` в экспорте сравнения сканов (476–477),
400 на нечисловой ``limit`` в /api/device-changes (548–549),
400 без JSON-тела в workflow событий (607) и 400 при ValueError из
``store.set_event_state`` (621–622). Офлайн и детерминированно:
Flask ``test_client`` из фикстур conftest, временная SQLite, без сети.
"""

import logging

import ncheck.server.app as app_module
from ncheck.server import store


def test_slow_request_logged_at_info(viewer_client, caplog, monkeypatch):
    """Порог 0 — любой успешный запрос логируется как «Медленный» (183)."""
    monkeypatch.setattr(app_module, "_SLOW_REQUEST_SECONDS", 0)
    with caplog.at_level(logging.INFO, logger="ncheck.server.app"):
        response = viewer_client.get("/api/devices")
    assert response.status_code == 200
    slow = [
        record for record in caplog.records
        if record.name == "ncheck.server.app"
        and "Медленный запрос" in record.getMessage()
    ]
    assert slow, "INFO-запись «Медленный запрос» не найдена в caplog"
    assert all(record.levelno == logging.INFO for record in slow)


def test_compare_export_rejects_non_integer_ids(api_client):
    """a=abc в экспорте сравнения → 400 с понятным сообщением (476–477)."""
    for query in ("a=abc&b=1", "a=1&b=abc"):
        response = api_client.get(f"/api/scans/compare/export?{query}")
        assert response.status_code == 400
        body = response.get_json()
        assert body["ok"] is False
        assert body["error"] == "Параметры a и b должны быть целыми id сканов"


def test_device_changes_rejects_non_numeric_limit(viewer_client):
    """limit=abc в /api/device-changes → 400 с текстом ValueError (548–549)."""
    response = viewer_client.get("/api/device-changes?limit=abc")
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "limit и offset должны быть целыми числами"


def test_set_event_state_requires_json_body(api_client):
    """POST без JSON-тела → 400 «Ожидается JSON-тело запроса» (607)."""
    response = api_client.post(
        "/api/events/1/state", data="", content_type="text/plain"
    )
    assert response.status_code == 400
    body = response.get_json()
    assert "Ожидается JSON-тело запроса" in body["error"]


def test_set_event_state_value_error_becomes_400(api_client, monkeypatch):
    """ValueError из store.set_event_state → 400 с текстом ошибки (621–622)."""

    def raiser(*args, **kwargs):
        raise ValueError("boom")

    monkeypatch.setattr(store, "set_event_state", raiser)
    response = api_client.post("/api/events/7/state", json={"state": "ack"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "boom"
