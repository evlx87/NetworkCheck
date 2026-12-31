#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mTLS для агентов (направление 4, п. 4.2): агентская сторона.

Сеть изолирована: post/get внедряются в функции клиента и апдейтера;
файлы состояния и «сертификаты» — во ``tmp_path``. Проверяются:
валидация пары ``--client-cert``/``--client-key``, передача ``cert``/
``verify`` во все запросы агента (enroll, конфигурация, отчёты, статус
обновлений, скачивание сборки) и сохранение пары в файл состояния.
"""

import hashlib
import io
import json
import os
import types
import zipfile
from pathlib import Path

import pytest

from ncheck.agent import cli, client, tls as agent_tls, updater


# ---------- фейковый HTTP-ответ и файлы сертификатов ----------
class _Resp:
    def __init__(self, status=200, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("ответ не JSON")
        return self._payload


class _FakeResponse:
    def __init__(self, chunks=(), status_code=200):
        self._chunks = list(chunks)
        self.status_code = status_code
        self.closed = False

    def iter_content(self, chunk_size=None):
        yield from self._chunks

    def close(self):
        self.closed = True


def _cert_files(tmp_path):
    """Фиктивные файлы клиентского сертификата и ключа (содержимое не
    важно: TLS-параметры проверяются на уровне kwargs requests)."""
    cert = tmp_path / "agent.crt"
    key = tmp_path / "agent.key"
    cert.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    key.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    return str(cert), str(key)


def _state_file(tmp_path):
    return str(tmp_path / "agent.json")


def _build_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("payload.txt", "networkcheck")
    return buf.getvalue()


# ---------- normalize_client_cert ----------
def test_normalize_requires_pair(tmp_path):
    cert, _ = _cert_files(tmp_path)
    with pytest.raises(ValueError, match="вместе"):
        agent_tls.normalize_client_cert(cert, None)
    with pytest.raises(ValueError, match="вместе"):
        agent_tls.normalize_client_cert(None, str(tmp_path / "k.key"))


def test_normalize_missing_file(tmp_path):
    cert, _ = _cert_files(tmp_path)
    with pytest.raises(ValueError, match="Файл не найден"):
        agent_tls.normalize_client_cert(cert, str(tmp_path / "no.key"))


def test_normalize_ok_and_empty(tmp_path):
    cert, key = _cert_files(tmp_path)
    assert agent_tls.normalize_client_cert(cert, key) == (cert, key)
    assert agent_tls.normalize_client_cert(None, None) is None


def test_normalize_expands_user(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    cert, key = _cert_files(tmp_path)
    pair = agent_tls.normalize_client_cert("~/agent.crt", "~/agent.key")
    assert pair == (cert, key)


# ---------- tls_request_options ----------
def test_tls_options_defaults():
    assert agent_tls.tls_request_options({}) == {"verify": True}


def test_tls_options_insecure_and_ca():
    assert agent_tls.tls_request_options({"verify": False}) == {
        "verify": False}
    assert agent_tls.tls_request_options({"verify": "ca.pem"}) == {
        "verify": "ca.pem"}


def test_tls_options_client_cert_pair():
    state = {"verify": "ca.pem", "client_cert": "a.crt",
             "client_key": "a.key"}
    assert agent_tls.tls_request_options(state) == {
        "verify": "ca.pem", "cert": ("a.crt", "a.key")}


def test_tls_options_cert_without_key():
    assert agent_tls.tls_request_options({"client_cert": "a.crt"}) == {
        "verify": True, "cert": "a.crt"}


# ---------- enroll: клиентский сертификат ----------
def test_enroll_mtls_sends_cert_and_saves_state(tmp_path):
    cert, key = _cert_files(tmp_path)
    posted = {}
    gets = []
    approved = _Resp(200, {"status": "approved", "agent_id": "AG-M",
                           "agent_token": "TOK-M",
                           "decided_at": "2026-06-01T10:00:00+00:00"})

    def fake_post(url, **kwargs):
        posted.update(kwargs=kwargs)
        return _Resp(200, {"status": "pending",
                           "request_id": kwargs["json"]["request_id"]})

    def fake_get(url, **kwargs):
        gets.append(kwargs)
        if len(gets) == 1:
            return _Resp(200, {"status": "pending"})
        return approved

    path = tmp_path / "agent.json"
    state = client.enroll(
        "https://srv.local", str(path), timeout=5, verify=False,
        client_cert=cert, client_key=key,
        post=fake_post, get=fake_get,
        sleep=lambda seconds: None, stream=io.StringIO(),
    )

    assert posted["kwargs"]["cert"] == (cert, key)
    assert all(kw["cert"] == (cert, key) for kw in gets)
    assert state["client_cert"] == cert
    assert state["client_key"] == key
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["client_cert"] == cert
    assert saved["client_key"] == key


def test_enroll_without_client_cert_keeps_state_clean(tmp_path):
    """Без mTLS-параметров файл состояния не получает новых ключей."""
    approved = _Resp(200, {"status": "approved", "agent_id": "AG-1",
                           "agent_token": "TOK-1"})
    posts = []

    def fake_post(url, **kwargs):
        posts.append(kwargs)
        return _Resp(200, {"status": "pending",
                           "request_id": kwargs["json"]["request_id"]})

    state = client.enroll(
        "https://srv.local", _state_file(tmp_path),
        post=fake_post,
        get=lambda url, **kwargs: approved,
        sleep=lambda seconds: None, stream=io.StringIO(),
    )

    assert "cert" not in posts[0]
    assert "client_cert" not in state


def test_enroll_rejects_half_pair_before_network(tmp_path):
    cert, _ = _cert_files(tmp_path)
    with pytest.raises(ValueError, match="вместе"):
        client.enroll("https://srv.local", _state_file(tmp_path),
                      client_cert=cert)


# ---------- цикл отчётов и конфигурация ----------
def test_send_inventory_once_uses_state_tls(tmp_path):
    seen = {}

    def fake_post(url, **kwargs):
        seen.update(kwargs)
        return _Resp(200, {"device_id": "D-1"})

    state = {"server_url": "https://srv.local", "agent_id": "AG-1",
             "agent_token": "T", "verify": False,
             "client_cert": "a.crt", "client_key": "a.key"}

    result = client.send_inventory_once(
        state, report={"schema_version": 1}, timeout=5, post=fake_post)

    assert result["device_id"] == "D-1"
    assert seen["verify"] is False
    assert seen["cert"] == ("a.crt", "a.key")


def test_fetch_agent_config_uses_state_tls():
    seen = {}

    def fake_get(url, **kwargs):
        seen.update(kwargs)
        return _Resp(200, {"config": {"report_interval_seconds": 60}})

    state = {"server_url": "https://srv.local", "agent_id": "AG-1",
             "agent_token": "T",
             "client_cert": "a.crt", "client_key": "a.key"}

    config = client.fetch_agent_config(state, timeout=5, get=fake_get)

    assert config == {"report_interval_seconds": 60}
    assert seen["verify"] is True
    assert seen["cert"] == ("a.crt", "a.key")


# ---------- обновления: статус и скачивание сборки ----------
def test_flush_update_result_uses_state_tls(tmp_path):
    sf = _state_file(tmp_path)
    base = updater.updates_base_for(sf)
    marker = updater.result_path(base)
    os.makedirs(os.path.dirname(marker), exist_ok=True)
    Path(marker).write_text(
        json.dumps({"status": "applied", "detail": ""}),
        encoding="utf-8")
    seen = {}

    def poster(url, **kwargs):
        seen.update(kwargs)
        return types.SimpleNamespace(status_code=200)

    state = {"server_url": "https://srv.local", "agent_id": "AG-1",
             "agent_token": "T", "verify": False,
             "client_cert": "a.crt", "client_key": "a.key"}

    payload = updater.flush_update_result(state, sf, poster=poster)

    assert payload == {"status": "applied", "detail": ""}
    assert seen["verify"] is False
    assert seen["cert"] == ("a.crt", "a.key")


def test_stage_update_forwards_tls_to_getter(tmp_path):
    raw = _build_zip()
    task = {
        "version": "9.9.9",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "url": "http://srv.local:8080/x",
    }
    seen = {}

    def getter(url, **kwargs):
        seen.update(kwargs)
        return _FakeResponse([raw])

    manifest = updater.stage_update(
        task, str(tmp_path / "upd"), getter=getter,
        tls={"verify": False, "cert": ("a.crt", "a.key")},
    )

    assert manifest["version"] == "9.9.9"
    assert seen["verify"] is False
    assert seen["cert"] == ("a.crt", "a.key")


def test_process_server_update_forwards_state_tls(tmp_path):
    raw = _build_zip()
    config = {
        "auto_update": True,
        "build": {
            "version": "99.0.0",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "download": "/api/v1/agents/builds/99.0.0",
        },
    }
    seen = {}

    def getter(url, **kwargs):
        seen.update(kwargs)
        return _FakeResponse([raw])

    state = {"server_url": "http://srv.local:8080", "agent_id": "AG-1",
             "agent_token": "T", "client_cert": "a.crt",
             "client_key": "a.key"}

    manifest = updater.process_server_update(
        config, state, _state_file(tmp_path),
        base_dir=str(tmp_path / "upd"), getter=getter,
        current_version="1.0.0",
    )

    assert manifest is not None
    assert seen["cert"] == ("a.crt", "a.key")
    assert seen["verify"] is True


# ---------- CLI агента ----------
def test_cli_enroll_client_cert_requires_key(tmp_path, capsys):
    cert, _ = _cert_files(tmp_path)

    code = cli.main(["enroll", "--server-url", "https://srv.local",
                     "--state-file", _state_file(tmp_path),
                     "--client-cert", cert])

    assert code == 1
    assert "вместе" in capsys.readouterr().err


def test_cli_enroll_passes_client_cert(monkeypatch, tmp_path):
    seen = {}

    def fake_enroll(server_url, state_file, **kwargs):
        seen.update(kwargs)
        return {"agent_id": "AG-1", "server_url": server_url}

    monkeypatch.setattr(cli, "enroll", fake_enroll)
    cert, key = _cert_files(tmp_path)

    code = cli.main(["enroll", "--server-url", "https://srv.local",
                     "--state-file", _state_file(tmp_path),
                     "--client-cert", cert, "--client-key", key])

    assert code == 0
    assert seen["client_cert"] == cert
    assert seen["client_key"] == key
