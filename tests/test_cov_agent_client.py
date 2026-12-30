#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты покрытия ``ncheck/agent/client.py``: маскировка секретов,
обработка HTTP 429 при отправке отчёта и в цикле агента.

Сеть изолирована: ``requests.post`` не используется — в ``post``
передаётся фейковая функция, возвращающая фиктивный ответ (стиль
скопирован из ``tests/test_agent_client_ext.py``). Тесты детерминированы,
уровень логирования задаётся только через ``caplog.set_level``.
"""

import json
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
def test_send_inventory_once_429_raises_rate_limited(caplog):
    """429: warning о частоте и специализированное AgentRateLimited."""
    caplog.set_level(logging.WARNING, logger="ncheck.agent.client")

    resp = _Resp(status=429, text="", bad_json=True)
    seen_urls = []

    def fake_post(url, **kwargs):
        seen_urls.append(url)
        return resp

    with pytest.raises(client.AgentRateLimited) as excinfo:
        client.send_inventory_once(
            _state(), report={"schema_version": 1}, timeout=5, post=fake_post,
        )

    assert seen_urls == ["https://srv.local/api/v1/agents/report"]
    assert "HTTP 429" in str(excinfo.value)
    assert "ограничивает частоту" in caplog.text


# ---------- run_agent: HTTP 429 — временная пауза, не фатал ----------
class _FakeStopEvent:
    """``wait`` возвращает False первые ``allow`` раз, затем True."""

    def __init__(self, allow):
        self.remaining = allow

    def wait(self, timeout):
        if self.remaining > 0:
            self.remaining -= 1
            return False
        return True


def _write_state(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(_state()), encoding="utf-8")
    return str(path)


def test_run_agent_once_rate_limited_returns_false(tmp_path, capsys):
    """--once при 429: понятное сообщение и ok=False (код возврата 1)."""

    def poster(url, **kwargs):
        return _Resp(status=429, text="", bad_json=True)

    ok = client.run_agent(
        _write_state(tmp_path), once=True, post=poster,
        report_builder=lambda: {},
    )

    assert ok is False
    err = capsys.readouterr().err
    assert "HTTP 429" in err
    assert "ограничивает частоту" in err


def test_run_agent_loop_retries_after_rate_limit(tmp_path, capsys):
    """Цикл: первая попытка 429 → предупреждение, вторая — успех."""
    calls = []

    def poster(url, **kwargs):
        calls.append(True)
        if len(calls) == 1:
            return _Resp(status=429, text="", bad_json=True)
        return _Resp(200, {"device_id": "D-2"})

    ok = client.run_agent(
        _write_state(tmp_path), interval=300, post=poster,
        report_builder=lambda: {"n": 1}, stop_event=_FakeStopEvent(allow=1),
    )

    assert ok is True
    assert len(calls) == 2  # первая попытка — 429, вторая прошла
    assert "HTTP 429" in capsys.readouterr().err
