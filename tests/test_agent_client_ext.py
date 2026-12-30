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
def _post_pending_captured(capture, status=200):
    """Подмена POST: захватывает запрос, возвращает «pending»."""
    def fake_post(url, **kwargs):
        capture.update(url=url, kwargs=kwargs)
        return _Resp(status, {"status": "pending",
                              "request_id": kwargs["json"]["request_id"]})
    return fake_post


def _get_seq(*responses):
    """Последовательность ответов опроса; последний повторяется."""
    state = {"n": 0}

    def fake_get(url, **kwargs):
        resp = responses[min(state["n"], len(responses) - 1)]
        state["n"] += 1
        return resp
    return fake_get


def test_enroll_existing_file_without_force(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text("{})", encoding="utf-8")

    with pytest.raises(client.AgentClientError, match="--force"):
        client.enroll("https://srv.local", str(path))


def test_enroll_rejects_non_positive_wait_and_interval(tmp_path):
    with pytest.raises(ValueError, match="wait должен быть больше нуля"):
        client.enroll("https://srv.local", _state_file(tmp_path), wait=0)
    with pytest.raises(ValueError, match="interval должен быть больше нуля"):
        client.enroll("https://srv.local", _state_file(tmp_path), interval=0)


def test_enroll_success_writes_state(monkeypatch, tmp_path):
    posted = {}
    approved = _Resp(200, {
        "status": "approved", "agent_id": "AG-9", "agent_token": "TOK-9",
        "decided_at": "2026-06-01T10:00:00+00:00",
    })
    monkeypatch.setattr(client.socket, "gethostname", lambda: "HOST-X")
    path = tmp_path / "agent.json"
    stream = io.StringIO()

    state = client.enroll(
        "https://srv.local/", str(path), timeout=7, verify=False,
        post=_post_pending_captured(posted),
        get=_get_seq(_Resp(200, {"status": "pending"}), approved),
        sleep=lambda seconds: None, stream=stream,
    )

    assert posted["url"] == "https://srv.local/api/v1/agents/enroll"
    body = posted["kwargs"]["json"]
    assert set(body) == {"request_id", "hostname", "os_info"}
    assert len(body["request_id"]) == 36
    assert body["hostname"] == "HOST-X"
    assert posted["kwargs"]["timeout"] == 7
    assert posted["kwargs"]["verify"] is False
    assert posted["kwargs"]["headers"]["User-Agent"].startswith(
        "NetworkCheck-Agent/")
    assert state["agent_token"] == "TOK-9"
    assert state["server_url"] == "https://srv.local"
    assert state["enrolled_at"] == "2026-06-01T10:00:00+00:00"
    assert state["verify"] is False
    assert json.loads(path.read_text(encoding="utf-8")) == state
    output = stream.getvalue()
    assert "Заявка на регистрацию отправлена" in output
    assert "Агент зарегистрирован: AG-9" in output


def test_enroll_default_os_info_and_timestamp(monkeypatch, tmp_path):
    monkeypatch.setattr(client.platform, "system", lambda: "Windows")
    monkeypatch.setattr(client.platform, "release", lambda: "11")
    posted = {}
    approved = _Resp(200, {"status": "approved",
                           "agent_id": "A", "agent_token": "T"})

    state = client.enroll(
        "https://srv.local", _state_file(tmp_path),
        post=_post_pending_captured(posted),
        get=_get_seq(approved), sleep=lambda seconds: None,
    )

    assert posted["kwargs"]["json"]["os_info"] == "Windows 11"
    # enrolled_at заполняется текущим UTC-временем без микросекунд.
    assert state["enrolled_at"].endswith("+00:00")
    assert "+" not in state["enrolled_at"][:-6]


def test_enroll_explicit_os_info_kept(tmp_path):
    posted = {}

    client.enroll(
        "https://srv.local", _state_file(tmp_path), os_info="Ubuntu 24.04",
        post=_post_pending_captured(posted),
        get=_get_seq(_Resp(200, {"status": "approved",
                                 "agent_id": "A", "agent_token": "T"})),
        sleep=lambda s: None,
    )

    assert posted["kwargs"]["json"]["os_info"] == "Ubuntu 24.04"


def test_enroll_connection_error_on_post(tmp_path):
    def broken_post(*args, **kwargs):
        raise requests.ConnectionError("сеть упала")

    with pytest.raises(client.AgentClientError,
                       match="Не удалось подключиться к серверу"):
        client.enroll("https://srv.local", _state_file(tmp_path),
                      post=broken_post)


def test_enroll_rate_limited_on_post(tmp_path):
    limited = _Resp(429, {"error": "лимит"})

    with pytest.raises(client.AgentRateLimited, match="429"):
        client.enroll("https://srv.local", _state_file(tmp_path),
                      post=lambda url, **kw: limited)


@pytest.mark.parametrize("resp,expected", [
    (_Resp(400, {"error": "заявка отклонена"}), "HTTP 400"),
    (_Resp(409, {"error": "уже обработана"}), "уже обработана"),
])
def test_enroll_post_http_error_details(tmp_path, resp, expected):
    with pytest.raises(client.AgentClientError) as excinfo:
        client.enroll("https://srv.local", _state_file(tmp_path),
                      post=lambda url, **kw: resp)

    assert expected in str(excinfo.value)


def test_enroll_post_plain_text_error(tmp_path):
    gateway = _Resp(502, text="шлюз вернул ошибку", bad_json=True)

    with pytest.raises(client.AgentClientError, match="шлюз вернул ошибку"):
        client.enroll("https://srv.local", _state_file(tmp_path),
                      post=lambda url, **kw: gateway)


def test_enroll_poll_404_unknown_request(tmp_path):
    missing = _Resp(404, {"error": "не найдена"})

    with pytest.raises(client.AgentClientError, match="не узнаёт заявку"):
        client.enroll(
            "https://srv.local", _state_file(tmp_path),
            post=_post_pending_captured({}), get=_get_seq(missing),
            sleep=lambda seconds: None,
        )


def test_enroll_poll_rejected(tmp_path):
    rejected = _Resp(200, {"status": "rejected"})

    with pytest.raises(client.AgentClientError,
                       match="отклонена администратором"):
        client.enroll(
            "https://srv.local", _state_file(tmp_path),
            post=_post_pending_captured({}), get=_get_seq(rejected),
            sleep=lambda seconds: None,
        )


def test_enroll_poll_expired(tmp_path):
    expired = _Resp(200, {"status": "expired"})

    with pytest.raises(client.AgentClientError, match="истекла"):
        client.enroll(
            "https://srv.local", _state_file(tmp_path),
            post=_post_pending_captured({}), get=_get_seq(expired),
            sleep=lambda seconds: None,
        )


def test_enroll_poll_approved_without_token(tmp_path):
    empty = _Resp(200, {"status": "approved"})

    with pytest.raises(client.AgentClientError, match="agent_id/agent_token"):
        client.enroll(
            "https://srv.local", _state_file(tmp_path),
            post=_post_pending_captured({}), get=_get_seq(empty),
            sleep=lambda seconds: None,
        )


def test_enroll_poll_network_error_then_approved(tmp_path):
    calls = {"n": 0}
    approved = _Resp(200, {"status": "approved",
                           "agent_id": "AG-N", "agent_token": "TOK-N"})

    def flaky_get(url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise requests.ConnectionError("reset")
        return approved

    state = client.enroll(
        "https://srv.local", _state_file(tmp_path),
        post=_post_pending_captured({}), get=flaky_get,
        sleep=lambda seconds: None,
    )

    assert state["agent_id"] == "AG-N"
    assert calls["n"] == 2


@pytest.mark.parametrize("resp", [
    _Resp(200, {"status": "weird"}),   # неизвестный статус заявки
    _Resp(200, bad_json=True),         # некорректный JSON при опросе
    _Resp(500),                        # неожиданный HTTP-код
])
def test_enroll_poll_transient_errors_end_with_timeout(tmp_path, resp):
    with pytest.raises(client.AgentClientError, match="не одобрил заявку за"):
        client.enroll(
            "https://srv.local", _state_file(tmp_path),
            post=_post_pending_captured({}), get=_get_seq(resp),
            wait=0.05, interval=0.01, sleep=lambda seconds: None,
        )


def test_enroll_wait_timeout_always_pending(tmp_path):
    pending = _Resp(200, {"status": "pending"})

    with pytest.raises(client.AgentClientError, match="не одобрил заявку за"):
        client.enroll(
            "https://srv.local", _state_file(tmp_path),
            post=_post_pending_captured({}), get=_get_seq(pending),
            wait=0.05, interval=0.01, sleep=lambda seconds: None,
        )


def test_enroll_force_overwrites_existing(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text("старое содержимое", encoding="utf-8")
    approved = _Resp(200, {"status": "approved",
                           "agent_id": "A2", "agent_token": "T2"})

    state = client.enroll(
        "https://srv.local", str(path), force=True,
        post=_post_pending_captured({}, status=201),
        get=_get_seq(approved), sleep=lambda seconds: None,
    )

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
