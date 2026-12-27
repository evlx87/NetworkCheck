#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты HTTP-клиента агента (``ncheck/agent/client.py``).

Сеть изолирована: ``requests.post`` подменяется инъекцией ``post`` или
моком; состояние агента пишется в ``tmp_path``. Тесты детерминированы и
кроссплатформенны (пути берются из ``tmp_path``, права файлов не
проверяются жёстко).
"""

import io
import json
import threading

import pytest
import requests

from ncheck.agent import client


# ---------- Фейковый HTTP-ответ ----------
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


def _state_file(tmp_path):
    return str(tmp_path / "agent.json")


def _valid_state(**overrides):
    base = {
        "server_url": "https://srv.local",
        "agent_id": "AG-1",
        "agent_token": "TOKEN",
    }
    base.update(overrides)
    return base


# ---------- normalize_server_url ----------
@pytest.mark.parametrize("url", [
    "",
    "   ",
    "ftp://host",
    "srv.local",
    "http://",
])
def test_normalize_server_url_rejects_bad_urls(url):
    with pytest.raises(client.AgentClientError):
        client.normalize_server_url(url)


def test_normalize_server_url_strips_and_keeps_scheme():
    assert client.normalize_server_url(" https://srv.local:8443/ ") == \
        "https://srv.local:8443"
    assert client.normalize_server_url("http://host/") == "http://host"


# ---------- _response_error ----------
def test_response_error_from_text_when_not_json():
    resp = _Resp(status=500, text="  внутренняя ошибка сервера  ",
                bad_json=True)

    assert client._response_error(resp) == "внутренняя ошибка сервера"


def test_response_error_prefers_error_then_message_then_body():
    assert client._response_error(_Resp(payload={"error": "e1"})) == "e1"
    assert client._response_error(
        _Resp(payload={"message": "m1"})) == "m1"
    assert client._response_error(_Resp(payload={"other": 1})) == \
        str({"other": 1})
    # Не-slovar JSON тоже преобразуется в строку.
    assert client._response_error(_Resp(payload=["ошибка"])) == str(["ошибка"])


def test_response_error_truncates_long_text():
    resp = _Resp(text="Д" * 500, bad_json=True)

    assert len(client._response_error(resp)) == 300


# ---------- load_state ----------
def test_load_state_missing_file_hints_enroll(tmp_path):
    with pytest.raises(client.AgentClientError, match="Сначала выполните enroll"):
        client.load_state(str(tmp_path / "нет-такого.json"))


def test_load_state_broken_json(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text("{битый json", encoding="utf-8")

    with pytest.raises(client.AgentClientError, match="Не удалось прочитать"):
        client.load_state(str(path))


def test_load_state_directory_is_read_error(tmp_path):
    with pytest.raises(client.AgentClientError, match="Не удалось прочитать"):
        client.load_state(str(tmp_path))


def test_load_state_non_dict_is_corrupted(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")

    with pytest.raises(client.AgentClientError, match="повреждён"):
        client.load_state(str(path))


@pytest.mark.parametrize("missing", ["server_url", "agent_id", "agent_token"])
def test_load_state_requires_all_fields(tmp_path, missing):
    state = _valid_state()
    del state[missing]
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(client.AgentClientError, match=missing):
        client.load_state(str(path))


def test_load_state_normalizes_server_url(tmp_path):
    state = _valid_state(server_url="https://srv.local/")
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(state), encoding="utf-8")

    loaded = client.load_state(str(path))

    assert loaded["server_url"] == "https://srv.local"


# ---------- save_state ----------
def test_save_state_creates_parents_and_roundtrips(tmp_path):
    path = tmp_path / "deep" / "dir" / "agent.json"
    state = _valid_state(enrolled_at="2026-01-01T00:00:00+00:00")

    client.save_state(str(path), state)

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved == state
    # Временный файл после записи не остаётся.
    assert list(path.parent.glob("*.tmp.*")) == []


def test_save_state_survives_chmod_failure(tmp_path, monkeypatch):
    def broken_chmod(path, mode):
        raise OSError("права недоступны")

    monkeypatch.setattr(client.os, "chmod", broken_chmod)
    path = tmp_path / "agent.json"

    client.save_state(str(path), _valid_state())

    assert json.loads(path.read_text(encoding="utf-8"))["agent_id"] == "AG-1"


def test_save_state_replace_failure_cleans_tmp(tmp_path, monkeypatch):
    def broken_replace(src, dst):
        raise OSError("замена не удалась")

    monkeypatch.setattr(client.os, "replace", broken_replace)
    path = tmp_path / "agent.json"

    with pytest.raises(OSError, match="замена не удалась"):
        client.save_state(str(path), _valid_state())

    # Временный файл убран даже после сбоя замены.
    assert list(tmp_path.glob("*.tmp.*")) == []


def test_save_state_cleanup_error_is_swallowed(tmp_path, monkeypatch):
    from pathlib import Path as _Path

    def broken_replace(src, dst):
        raise OSError("замена не удалась")

    def broken_unlink(self, missing_ok=False):
        raise OSError("очистка не удалась")

    monkeypatch.setattr(client.os, "replace", broken_replace)
    monkeypatch.setattr(_Path, "unlink", broken_unlink)

    # Ошибка очистки глотается; исходное исключение замены сохраняется.
    with pytest.raises(OSError, match="замена не удалась"):
        client.save_state(str(tmp_path / "agent.json"), _valid_state())


# ---------- enroll ----------
def test_enroll_existing_file_without_force(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text("{})", encoding="utf-8")

    with pytest.raises(client.AgentClientError, match="--force"):
        client.enroll("https://srv.local", "T", str(path))


def test_enroll_requires_nonempty_token(monkeypatch, tmp_path):
    posted = []
    monkeypatch.setattr(
        client.requests, "post", lambda *a, **kw: posted.append(a))

    for bad in ("", "   ", None, 42):
        with pytest.raises(client.AgentClientError,
                       match="Не передан токен регистрации"):
            client.enroll("https://srv.local", bad, _state_file(tmp_path))
    assert posted == []


def test_enroll_success_writes_state(monkeypatch, tmp_path):
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return _Resp(201, {
            "agent_id": "AG-9",
            "agent_token": "TOK-9",
            "enrolled_at": "2026-06-01T10:00:00+00:00",
        })

    monkeypatch.setattr(client.requests, "post", fake_post)
    monkeypatch.setattr(client.socket, "gethostname", lambda: "HOST-X")
    path = tmp_path / "agent.json"

    state = client.enroll("https://srv.local/", "  REG-TOKEN  ", str(path),
                          name=None, timeout=7, verify=False)

    assert seen["url"] == "https://srv.local/api/v1/agents/enroll"
    assert seen["json"] == {"token": "REG-TOKEN", "name": "HOST-X"}
    assert seen["timeout"] == 7
    assert seen["verify"] is False
    assert seen["headers"]["User-Agent"].startswith("NetworkCheck-Agent/")
    # Токен регистрации сохранён очищенным, server_url нормализован.
    assert state["agent_token"] == "TOK-9"
    assert state["server_url"] == "https://srv.local"
    assert state["enrolled_at"] == "2026-06-01T10:00:00+00:00"
    assert state["verify"] is False
    assert json.loads(path.read_text(encoding="utf-8")) == state


def test_enroll_success_default_timestamp(monkeypatch, tmp_path):
    monkeypatch.setattr(
        client.requests, "post",
        lambda url, **kw: _Resp(201, {"agent_id": "A", "agent_token": "T"}))

    state = client.enroll("https://srv.local", "T", _state_file(tmp_path))

    # enrolled_at заполняется текущим UTC-временем без микросекунд.
    assert state["enrolled_at"].endswith("+00:00")
    assert "+" not in state["enrolled_at"][:-6]


def test_enroll_connection_error(monkeypatch, tmp_path):
    def broken_post(*args, **kwargs):
        raise requests.ConnectionError("сеть упала")

    monkeypatch.setattr(client.requests, "post", broken_post)

    with pytest.raises(client.AgentClientError,
                       match="Не удалось подключиться к серверу"):
        client.enroll("https://srv.local", "T", _state_file(tmp_path))


def test_enroll_http_error_with_json_detail(monkeypatch, tmp_path):
    monkeypatch.setattr(
        client.requests, "post",
        lambda url, **kw: _Resp(400, {"error": "токен истёк"}))

    with pytest.raises(client.AgentClientError) as excinfo:
        client.enroll("https://srv.local", "T", _state_file(tmp_path))

    assert "HTTP 400" in str(excinfo.value)
    assert "токен истёк" in str(excinfo.value)


def test_enroll_http_error_with_plain_text(monkeypatch, tmp_path):
    monkeypatch.setattr(
        client.requests, "post",
        lambda url, **kw: _Resp(502, text="шлюз вернул ошибку",
                                bad_json=True))

    with pytest.raises(client.AgentClientError, match="шлюз вернул ошибку"):
        client.enroll("https://srv.local", "T", _state_file(tmp_path))


def test_enroll_bad_json_body(monkeypatch, tmp_path):
    monkeypatch.setattr(
        client.requests, "post",
        lambda url, **kw: _Resp(201, bad_json=True))

    with pytest.raises(client.AgentClientError,
                       match="некорректный JSON регистрации"):
        client.enroll("https://srv.local", "T", _state_file(tmp_path))


@pytest.mark.parametrize("payload", [
    {},                                   # нет полей
    {"agent_id": "A"},                    # нет токена
    {"agent_token": "T"},                 # нет id
    ["массив"],                           # не dict
])
def test_enroll_incomplete_payload(monkeypatch, tmp_path, payload):
    monkeypatch.setattr(
        client.requests, "post", lambda url, **kw: _Resp(201, payload))

    with pytest.raises(client.AgentClientError,
                       match="agent_id/agent_token"):
        client.enroll("https://srv.local", "T", _state_file(tmp_path))


def test_enroll_force_overwrites_existing(tmp_path, monkeypatch):
    path = tmp_path / "agent.json"
    path.write_text("старое содержимое", encoding="utf-8")
    monkeypatch.setattr(
        client.requests, "post",
        lambda url, **kw: _Resp(201, {"agent_id": "A2", "agent_token": "T2"}))

    state = client.enroll("https://srv.local", "T", str(path), force=True)

    assert state["agent_id"] == "A2"
    assert json.loads(path.read_text(encoding="utf-8"))["agent_id"] == "A2"


# ---------- send_inventory_once ----------
def test_send_inventory_once_posts_report_and_headers(tmp_path):
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return _Resp(200, {"device_id": "D-9", "scan_id": 42})

    state = _valid_state(verify=False)
    result = client.send_inventory_once(
        state, report={"inventory": {"hostname": "h"}},
        timeout=9, post=fake_post)

    assert result == {"device_id": "D-9", "scan_id": 42}
    assert seen["url"] == "https://srv.local/api/v1/agents/report"
    assert seen["json"] == {"inventory": {"hostname": "h"}}
    assert seen["headers"]["Authorization"] == "Bearer TOKEN"
    assert seen["timeout"] == 9
    assert seen["verify"] is False


def test_send_inventory_once_uses_report_builder(tmp_path):
    built = []

    def builder():
        built.append(True)
        return {"from": "builder"}

    def fake_post(url, **kwargs):
        assert kwargs["json"] == {"from": "builder"}
        return _Resp(200, {"ok": True})

    client.send_inventory_once(
        _valid_state(), post=fake_post, report_builder=builder)

    assert built == [True]


def test_send_inventory_once_connection_error():
    def broken_post(*args, **kwargs):
        raise requests.Timeout("сервер молчит")

    with pytest.raises(client.AgentClientError,
                       match="Не удалось отправить отчёт"):
        client.send_inventory_once(
            _valid_state(), report={}, post=broken_post)


def test_send_inventory_once_http_error_details():
    def poster(url, **kwargs):
        return _Resp(500, {"error": "база недоступна"})

    with pytest.raises(client.AgentClientError) as excinfo:
        client.send_inventory_once(_valid_state(), report={}, post=poster)

    assert "HTTP 500" in str(excinfo.value)
    assert "база недоступна" in str(excinfo.value)


def test_send_inventory_once_ok_without_json():
    def poster(url, **kwargs):
        return _Resp(200, bad_json=True)

    assert client.send_inventory_once(
        _valid_state(), report={}, post=poster) == {"ok": True}


def test_send_inventory_once_default_poster_is_requests(monkeypatch):
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        return _Resp(200, {"device_id": "D"})

    monkeypatch.setattr(client.requests, "post", fake_post)

    result = client.send_inventory_once(
        _valid_state(), report={"x": 1}, report_builder=lambda: {})

    assert result == {"device_id": "D"}
    assert seen["url"].endswith("/api/v1/agents/report")


# ---------- run_agent ----------
def _prepare_state(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(_valid_state()), encoding="utf-8")
    return str(path)


def test_run_agent_rejects_nonpositive_interval(tmp_path):
    path = _prepare_state(tmp_path)

    with pytest.raises(ValueError, match="interval"):
        client.run_agent(path, interval=0)
    with pytest.raises(ValueError, match="interval"):
        client.run_agent(path, interval=-5)


def test_run_agent_once_success_prints_summary(tmp_path, capsys):
    def poster(url, **kwargs):
        return _Resp(200, {"device_id": "D-7"})

    stream = io.StringIO()
    ok = client.run_agent(
        _prepare_state(tmp_path), once=True, post=poster,
        report_builder=lambda: {"inventory": {}}, stream=stream)

    assert ok is True
    printed = stream.getvalue()
    assert "Отчёт отправлен" in printed
    assert "agent_id=AG-1" in printed
    assert "device_id=D-7" in printed


def test_run_agent_once_generic_error_returns_false(tmp_path, capsys):
    def broken_post(*args, **kwargs):
        raise requests.ConnectionError("сервер недоступен")

    ok = client.run_agent(
        _prepare_state(tmp_path), once=True, post=broken_post,
        report_builder=lambda: {})

    assert ok is False
    assert "Ошибка агента" in capsys.readouterr().err


def test_run_agent_once_token_rejected_shows_instructions(tmp_path, capsys):
    def poster(url, **kwargs):
        return _Resp(401, {"error": "токен отозван"})

    ok = client.run_agent(
        _prepare_state(tmp_path), once=True, post=poster,
        report_builder=lambda: {})

    assert ok is False
    err = capsys.readouterr().err
    assert "HTTP 401" in err
    assert "токен отозван" in err
    assert "ncheck-agent enroll --server-url https://srv.local" in err
    assert "--force" in err


def test_run_agent_loop_stops_via_stop_event(tmp_path):
    sent = []

    def poster(url, **kwargs):
        sent.append(kwargs["json"])
        return _Resp(200, {"device_id": "D"})

    stop = threading.Event()
    stop.set()  # сразу просим остановку

    ok = client.run_agent(
        _prepare_state(tmp_path), interval=300, post=poster,
        report_builder=lambda: {"n": 1}, stop_event=stop)

    assert ok is True
    assert len(sent) == 1  # один отчёт, затем немедленная остановка


def test_run_agent_loop_sleeps_between_reports(tmp_path, monkeypatch):
    slept = []

    def fake_sleep(seconds):
        slept.append(seconds)
        raise KeyboardInterrupt  # BaseException: не глотается циклом

    monkeypatch.setattr(client.time, "sleep", fake_sleep)

    with pytest.raises(KeyboardInterrupt):
        client.run_agent(
            _prepare_state(tmp_path), interval=42,
            post=lambda url, **kw: _Resp(200, {"device_id": "D"}),
            report_builder=lambda: {})

    assert slept == [42]
