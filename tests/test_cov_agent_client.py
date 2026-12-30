#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты покрытия ``ncheck/agent/client.py``: маскировка секретов и
обработка HTTP 429 при отправке отчёта.

Сеть изолирована: ``requests.post`` не используется — в ``post``
передаётся фейковая функция, возвращающая фиктивный ответ (стиль
скопирован из ``tests/test_agent_client_ext.py``). Тесты детерминированы,
уровень логирования задаётся только через ``caplog.set_level``.
"""

import logging

import pytest

from ncheck.agent import client


# ---------- Фейковый HTTP-ответ (как в test_agent_client_ext.py) ----------
class _Resp:
    def __init__(self, status=200, payload=None, text="", bad_json=False):
        self.status_code = status
        self._payload = payload
        self.text = text
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("ответ не JSON")
        return self._payload


def _state(**overrides):
    base = {
        "server_url": "https://srv.local",
        "agent_id": "AG-1",
        "agent_token": "TOKEN",
    }
    base.update(overrides)
    return base


# ---------- _mask_secret ----------
def test_mask_secret_empty_string_returns_placeholder():
    assert client._mask_secret("") == "<пусто>"


def test_mask_secret_none_returns_placeholder():
    # None приводится к "" и должен давать тот же плейсхолдер.
    assert client._mask_secret(None) == "<пусто>"


# ---------- send_inventory_once: HTTP 429 ----------
def test_send_inventory_once_429_warns_then_raises(caplog):
    """Ветка 429: warning о частоте, затем ветка != 200 → AgentClientError."""
    caplog.set_level(logging.WARNING, logger="ncheck.agent.client")

    resp = _Resp(status=429, text="", bad_json=True)
    seen_urls = []

    def fake_post(url, **kwargs):
        seen_urls.append(url)
        return resp

    with pytest.raises(client.AgentClientError) as excinfo:
        client.send_inventory_once(
            _state(), report={"schema_version": 1}, timeout=5, post=fake_post,
        )

    assert seen_urls == ["https://srv.local/api/v1/agents/report"]
    # После warning код уходит в ветку != 200 и кидает исключение.
    assert "HTTP 429" in str(excinfo.value)
    assert "ограничивает частоту" in caplog.text
