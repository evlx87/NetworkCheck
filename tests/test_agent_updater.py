#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты логики обновлений агента (направление 6.3).

Контур: ncheck/agent/updater.py (план обновления, staging с проверкой
SHA256 и защитой от zip-slip, команда helper'а PowerShell, маркеры
результата, отправка статуса, откат) и CLI ``ncheck-agent update``
(check/status/rollback). Сеть изолирована инъекциями getter/poster/
spawner/runner; файловая система — временные каталоги tmp_path.
"""

import hashlib
import io
import json
import os
import sys
import time
import types
import zipfile
from pathlib import Path

import pytest

from ncheck import __version__
from ncheck.agent import cli as agent_cli
from ncheck.agent import client as agent_client
from ncheck.agent import updater

STATE = {
    "server_url": "http://srv.local:8080",
    "agent_id": "AG-TEST",
    "agent_token": "agnt_TESTTOKEN",
}

CONFIG_NEWER = {
    "report_interval_seconds": 300,
    "auto_update": True,
    "build": {
        "version": "9.9.9",
        "sha256": "ab" * 32,
        "size_bytes": 0,
        "filename": "ncheck-agent-win64-9.9.9.zip",
        "download": "/api/v1/agents/builds/download",
    },
}


def _archive(files):
    """Реальный zip-архив с указанными файлами и его контрольные суммы."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload/", "")  # явная запись каталога
        for name, data in files.items():
            zf.writestr(name, data)
    raw = buf.getvalue()
    return {
        "raw": raw,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
    }


class _FakeResponse:
    def __init__(self, chunks=(), status_code=200):
        self._chunks = list(chunks)
        self.status_code = status_code
        self.closed = False

    def iter_content(self, chunk_size=None):
        yield from self._chunks

    def close(self):
        self.closed = True


def _state_file(tmp_path):
    path = str(tmp_path / "cfg" / "agent.json")
    agent_client.save_state(path, STATE)
    return path


def _task(version="9.9.9", sha=None, size=0, url="http://srv.local:8080/x"):
    return {
        "version": version,
        "sha256": sha if sha is not None else "cd" * 32,
        "size_bytes": size,
        "url": url,
    }


# ---------- каталог обновлений и состояние ----------
class TestStateAndDirs:
    def test_updates_base_for(self, tmp_path):
        base = updater.updates_base_for(str(tmp_path / "a" / "agent.json"))
        assert base == str(Path(tmp_path / "a" / "updates"))

    def test_load_save_state_roundtrip(self, tmp_path):
        base = str(tmp_path / "upd")
        assert updater.load_update_state(base) == {}
        updater.save_update_state(
            base, last_attempt={"version": "1.2.3", "at": 1.0})
        state = updater.load_update_state(base)
        assert state["last_attempt"] == {"version": "1.2.3", "at": 1.0}
        # Битый файл состояния — пустой словарь, без исключения.
        Path(base, updater._STATE_FILENAME).write_text("{bad json")
        assert updater.load_update_state(base) == {}

    def test_pending_and_backups_listing(self, tmp_path):
        base = tmp_path / "upd"
        assert updater.pending_versions(str(base)) == []
        assert updater.list_backups(str(base)) == []
        (base / "pending" / "2.2.2").mkdir(parents=True)
        (base / "pending" / "manifest.json").write_text("{}")
        (base / "previous" / "20260101-000000-2.2.1").mkdir(parents=True)
        (base / "previous" / "file.txt").write_text(
            "не каталог", encoding="utf-8")
        assert updater.pending_versions(str(base)) == ["2.2.2"]
        assert updater.list_backups(str(base)) == ["20260101-000000-2.2.1"]
        latest = updater.latest_backup(str(base))
        assert latest is not None and latest.endswith("20260101-000000-2.2.1")
        assert updater.latest_backup(str(tmp_path / "none")) is None


# ---------- план обновления ----------
class TestPlanUpdate:
    def test_gating_matrix(self):
        # Пустая/чужая конфигурация.
        assert updater.plan_update(None) is None
        assert updater.plan_update({}) is None
        assert updater.plan_update({"build": None}) is None
        # auto_update выключен.
        cfg = dict(CONFIG_NEWER, auto_update=False)
        assert updater.plan_update(cfg, current_version="2.2.1") is None
        # Версия не новее локальной.
        for version in ("2.2.1", "2.2.0", "1.9.9"):
            cfg = {"auto_update": True,
                   "build": dict(CONFIG_NEWER["build"], version=version)}
            assert updater.plan_update(cfg, current_version="2.2.1") is None
        # Нет SHA256 или нераспознаваемая версия.
        cfg = {"auto_update": True,
               "build": dict(CONFIG_NEWER["build"], sha256="")}
        assert updater.plan_update(cfg, current_version="2.2.1") is None
        cfg = {"auto_update": True,
               "build": dict(CONFIG_NEWER["build"], version="beta")}
        assert updater.plan_update(cfg, current_version="2.2.1") is None
        cfg = {"auto_update": True,
               "build": dict(CONFIG_NEWER["build"], version="2.2-beta")}
        assert updater.plan_update(cfg, current_version="abc") is None

    def test_happy_path_and_fields(self):
        task = updater.plan_update(CONFIG_NEWER, current_version="2.2.1")
        assert task is not None
        assert task["version"] == "9.9.9"
        assert task["sha256"] == "ab" * 32
        assert task["url"] == "/api/v1/agents/builds/download"
        assert task["size_bytes"] == 0

    def test_numeric_not_lexicographic(self):
        assert updater.parse_version("2.10.0") > updater.parse_version("2.9.9")
        assert updater.parse_version(" 1.2 ") == (1, 2)
        assert updater.parse_version("") is None
        assert updater.parse_version("1..2") is None
        assert updater.parse_version("v1") is None

    def test_pending_excludes_version(self):
        assert updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            pending_dirs=["9.9.9"]) is None

    def test_cooldown_blocks_retry(self):
        recent = {"version": "9.9.9", "at": time.time() - 60}
        assert updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            last_attempt=recent) is None
        old = {"version": "9.9.9", "at": time.time() - 7200}
        assert updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            last_attempt=old) is not None
        other = {"version": "9.9.8", "at": time.time()}
        assert updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            last_attempt=other) is not None


# ---------- push-триггер: force в plan_update (6.4 фаза 2) ----------
class TestPlanUpdateForce:
    def test_force_bypasses_version_and_auto_update(self):
        # Та же версия, что локальная, и auto_update выключен —
        # force всё равно готовит задачу обновления.
        cfg = dict(CONFIG_NEWER, auto_update=False)
        task = updater.plan_update(cfg, current_version="9.9.9",
                                   force=True)
        assert task is not None
        assert task["version"] == "9.9.9"

    def test_force_bypasses_cooldown(self):
        recent = {"version": "9.9.9", "at": time.time() - 5}
        task = updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            last_attempt=recent, force=True)
        assert task is not None

    def test_force_requires_build_block(self):
        assert updater.plan_update(None, force=True) is None
        assert updater.plan_update(
            {"auto_update": True}, current_version="2.2.1",
            force=True) is None

    def test_force_respects_pending(self):
        assert updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            pending_dirs=["9.9.9"], force=True) is None

    def test_force_requires_sha256(self):
        # Целостность важнее сравнения версий: без SHA256 force не срабатывает,
        # а нестандартная версия (force её не сравнивает) допустима.
        cfg = {"auto_update": True,
               "build": dict(CONFIG_NEWER["build"], sha256="")}
        assert updater.plan_update(cfg, force=True) is None
        cfg = {"auto_update": True,
               "build": dict(CONFIG_NEWER["build"], version="beta")}
        task = updater.plan_update(cfg, force=True)
        assert task is not None and task["version"] == "beta"

    def test_force_flag_from_server_config(self):
        # process_server_update передаёт force из конфига сервера;
        # plan_update сам читает только build/auto_update, поэтому
        # проверка связки — что force_update в конфиге не мешает.
        cfg = dict(CONFIG_NEWER, force_update=True)
        task = updater.plan_update(cfg, current_version="2.2.1")
        assert task is not None


# ---------- staging: скачивание, сумма, распаковка ----------
class TestStageUpdate:
    def test_happy_path(self, tmp_path):
        base = str(tmp_path / "upd")
        info = _archive({"ncheck-agent.exe": b"MZ-exe",
                         "_internal/lib.py": b"x = 1"})
        task = _task(sha=info["sha256"], size=info["size_bytes"])
        seen = {}

        def getter(url, **kwargs):
            seen.update(url=url, kwargs=kwargs)
            return _FakeResponse(chunks=[info["raw"][:10], info["raw"][10:]])

        manifest = updater.stage_update(task, base, getter=getter)
        assert manifest["version"] == "9.9.9"
        assert manifest["sha256"] == info["sha256"]
        assert manifest["files"] == 2
        assert seen["url"] == task["url"]
        assert seen["kwargs"]["stream"] is True
        pending = Path(base, "pending", "9.9.9")
        assert (pending / "ncheck-agent.exe").read_bytes() == b"MZ-exe"
        assert (pending / "_internal" / "lib.py").read_text() == "x = 1"
        manifest_file = Path(base, "pending", "9.9.9.manifest.json")
        assert json.loads(manifest_file.read_text(encoding="utf-8"))[
            "sha256"] == info["sha256"]
        # Архив и staging удалены после успешной распаковки.
        assert not Path(base, "staging", "9.9.9").exists()

    def test_sha_mismatch_cleans_up(self, tmp_path):
        base = str(tmp_path / "upd")
        info = _archive({"ncheck-agent.exe": b"MZ"})
        task = _task(sha="ff" * 32, size=info["size_bytes"])

        def getter(url, **kw):
            return _FakeResponse([info["raw"]])

        with pytest.raises(updater.UpdateStageError, match="не совпала"):
            updater.stage_update(task, base, getter=getter)
        assert not Path(base, "pending", "9.9.9").exists()
        assert not Path(base, "staging", "9.9.9").exists()
        assert not Path(base, "pending", "9.9.9.manifest.json").exists()

    def test_size_mismatch(self, tmp_path):
        base = str(tmp_path / "upd")
        info = _archive({"ncheck-agent.exe": b"MZ"})
        task = _task(sha=info["sha256"], size=info["size_bytes"] + 1)

        def getter(url, **kw):
            return _FakeResponse([info["raw"]])

        with pytest.raises(updater.UpdateStageError, match="Размер"):
            updater.stage_update(task, base, getter=getter)

    def test_http_error_status(self, tmp_path):
        base = str(tmp_path / "upd")

        def getter(url, **kw):
            return _FakeResponse([], status_code=404)

        with pytest.raises(updater.UpdateStageError, match="HTTP 404"):
            updater.stage_update(_task(), base, getter=getter)

    def test_network_failure_wrapped(self, tmp_path):
        def boom(url, **kwargs):
            raise OSError("соединение сброшено")

        with pytest.raises(updater.UpdateStageError,
                           match="Не удалось скачать"):
            updater.stage_update(_task(), str(tmp_path / "upd"),
                                 getter=boom)

    def test_missing_url_rejected_without_download(self, tmp_path):
        called = []

        def getter(url, **kw):
            called.append(url)

        with pytest.raises(updater.UpdateStageError, match="нет URL"):
            updater.stage_update(_task(url=""), str(tmp_path / "upd"),
                                 getter=getter)
        assert called == []

    @pytest.mark.parametrize(
        "member", ["../evil.txt", "/etc/evil.txt", "C:/evil.txt"])
    def test_zip_slip_members_rejected(self, tmp_path, member):
        base = str(tmp_path / "upd")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(member, b"evil")
        raw = buf.getvalue()
        info = {"raw": raw, "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw)}
        task = _task(sha=info["sha256"], size=info["size_bytes"])

        def getter(url, **kw):
            return _FakeResponse([raw])

        with pytest.raises(updater.UpdateStageError,
                           match="небезопасен|повреждён"):
            updater.stage_update(task, base, getter=getter)
        assert not Path(tmp_path, "evil.txt").exists()
        assert not Path(base, "pending", "9.9.9").exists()

    def test_broken_zip_is_rejected(self, tmp_path):
        base = str(tmp_path / "upd")
        raw = b"not-a-zip-at-all"
        info = {"sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw)}
        task = _task(sha=info["sha256"], size=info["size_bytes"])

        def getter(url, **kw):
            return _FakeResponse([raw])

        with pytest.raises(updater.UpdateStageError,
                           match="повреждён|небезопасен"):
            updater.stage_update(task, base, getter=getter)

    def test_default_getter_and_poster_use_requests(self, monkeypatch):
        captured = {}

        def fake_get(url, **kwargs):
            captured["get"] = (url, kwargs)
            return "GET-RESULT"

        def fake_post(url, **kwargs):
            captured["post"] = (url, kwargs)
            return "POST-RESULT"

        fake_requests = types.SimpleNamespace(get=fake_get, post=fake_post)
        monkeypatch.setitem(sys.modules, "requests", fake_requests)
        assert updater._default_getter("http://u", stream=True) == "GET-RESULT"
        assert captured["get"][1]["stream"] is True
        assert updater._default_poster("http://p", json={}) == "POST-RESULT"
        assert captured["post"][0] == "http://p"


# ---------- helper: скрипт и команда запуска ----------
class TestHelperCommand:
    def test_script_written_with_markers_and_crlf(self, tmp_path):
        base = str(tmp_path / "upd")
        path = updater.write_helper_script(base)
        assert path == updater.helper_script_path(base)
        raw = Path(path).read_bytes()
        assert b"\r\n" in raw
        text = raw.decode("utf-8")
        for marker in ("Stop-Service", "Start-Service", "Move-Item",
                       "Copy-Item", "ConvertTo-Json", "WaitForStatus",
                       "$ResultFile", "$InstallDir"):
            assert marker in text

    def test_command_arguments(self, tmp_path):
        base = str(tmp_path / "upd")
        cmd = updater.build_helper_command(
            base, "/fake/install", "/fake/pending/9.9.9", "2.2.1",
            wait_pid=4242,
        )
        assert cmd[0] == "powershell.exe"
        assert "-NoProfile" in cmd and "-ExecutionPolicy" in cmd
        script = cmd[cmd.index("-File") + 1]
        assert Path(script).is_file()
        assert cmd[cmd.index("-InstallDir") + 1] == "/fake/install"
        assert cmd[cmd.index("-StagedDir") + 1] == "/fake/pending/9.9.9"
        assert cmd[cmd.index("-OldVersion") + 1] == "2.2.1"
        assert cmd[cmd.index("-PreviousRoot") + 1] == str(
            Path(base, "previous"))
        assert cmd[cmd.index("-ResultFile") + 1] == str(
            Path(base, "results", "pending.json"))
        assert cmd[cmd.index("-ServiceName") + 1] == updater.SERVICE_NAME
        assert cmd[cmd.index("-WaitPid") + 1] == "4242"

    def test_spawn_helper_detached(self, tmp_path, monkeypatch):
        captured = {}

        class _Proc:
            pid = 777

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return _Proc()

        monkeypatch.setattr(updater.subprocess, "Popen", fake_popen)
        pid = updater.spawn_helper(["powershell.exe", "-File", "x.ps1"])
        assert pid == 777
        assert captured["cmd"][0] == "powershell.exe"
        kwargs = captured["kwargs"]
        assert kwargs["stdin"] == updater.subprocess.DEVNULL
        expected_flags = 0
        if os.name == "nt":
            expected_flags = (updater.subprocess.DETACHED_PROCESS
                              | updater.subprocess.CREATE_NEW_PROCESS_GROUP)
        assert kwargs["creationflags"] == expected_flags

    def test_platform_gates(self, monkeypatch, tmp_path):
        assert updater.auto_update_supported() == (sys.platform == "win32")
        assert updater.install_directory() == ""
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        exe = tmp_path / "bin" / "ncheck-agent.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"x")
        monkeypatch.setattr(sys, "executable", str(exe))
        assert updater.install_directory() == str(exe.parent)


# ---------- маркер результата и его отправка ----------
class TestResultMarker:
    def _write_marker(self, base, payload):
        path = updater.result_path(base)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_read_valid_and_clear(self, tmp_path):
        base = str(tmp_path / "upd")
        assert updater.read_pending_result(base) is None
        self._write_marker(base, {"status": "applied", "detail": "ок"})
        data = updater.read_pending_result(base)
        assert data["status"] == "applied"
        assert updater.clear_pending_result(base) is True
        assert updater.read_pending_result(base) is None
        assert updater.clear_pending_result(base) is False

    def test_invalid_marker_cleared(self, tmp_path):
        base = str(tmp_path / "upd")
        path = self._write_marker(base, {"status": "???)"})
        assert updater.read_pending_result(base) is None
        assert not Path(path).exists()

    def test_flush_posts_and_clears(self, tmp_path):
        sf = _state_file(tmp_path)
        base = updater.updates_base_for(sf)
        self._write_marker(base, {"status": "failed", "detail": "сбой"})
        seen = {}

        def poster(url, **kwargs):
            seen.update(url=url, kwargs=kwargs)
            return types.SimpleNamespace(status_code=200)

        payload = updater.flush_update_result(STATE, sf, poster=poster)
        assert payload == {"status": "failed", "detail": "сбой"}
        assert seen["url"].endswith("/api/v1/agents/update-status")
        assert seen["kwargs"]["json"]["status"] == "failed"
        assert seen["kwargs"]["headers"]["Authorization"].startswith(
            "Bearer ")
        assert updater.read_pending_result(base) is None

    def test_flush_network_error_keeps_marker(self, tmp_path):
        sf = _state_file(tmp_path)
        base = updater.updates_base_for(sf)
        self._write_marker(base, {"status": "applied", "detail": ""})

        def boom(url, **kwargs):
            raise OSError("нет сети")

        assert updater.flush_update_result(STATE, sf, poster=boom) is None
        assert updater.read_pending_result(base) is not None

    def test_flush_without_marker_no_post(self, tmp_path):
        sf = _state_file(tmp_path)

        def forbidden(url, **kwargs):  # pragma: no cover
            raise AssertionError("poster не должен вызываться")

        assert updater.flush_update_result(STATE, sf,
                                           poster=forbidden) is None

    def test_flush_non_200_clears_marker(self, tmp_path):
        sf = _state_file(tmp_path)
        base = updater.updates_base_for(sf)
        self._write_marker(base, {"status": "applied", "detail": ""})

        def poster(url, **kw):
            return types.SimpleNamespace(status_code=401)

        assert updater.flush_update_result(STATE, sf, poster=poster) is None
        assert updater.read_pending_result(base) is None


# ---------- оркестрация в цикле ----------
class TestProcessServerUpdate:
    def test_schedules_helper_when_supported(self, tmp_path, monkeypatch):
        sf = _state_file(tmp_path)
        base = str(tmp_path / "upd")
        info = _archive({"ncheck-agent.exe": b"MZ"})
        spawned = []

        def getter(url, **kwargs):
            return _FakeResponse([info["raw"]])

        monkeypatch.setattr(updater, "install_directory",
                            lambda: "/fake/install")
        monkeypatch.setattr(updater, "auto_update_supported", lambda: True)
        manifest = updater.process_server_update(
            dict(CONFIG_NEWER,
                 build=dict(CONFIG_NEWER["build"],
                            sha256=info["sha256"],
                            size_bytes=info["size_bytes"])),
            STATE, sf, base_dir=base, getter=getter,
            spawner=lambda cmd: spawned.append(cmd) or 4242,
        )
        assert manifest is not None
        assert manifest["version"] == "9.9.9"
        assert len(spawned) == 1
        cmd = spawned[0]
        assert cmd[0] == "powershell.exe"
        assert cmd[cmd.index("-InstallDir") + 1] == "/fake/install"
        assert cmd[cmd.index("-WaitPid") + 1] == str(os.getpid())
        assert cmd[cmd.index("-StagedDir") + 1].endswith("9.9.9")
        state = updater.load_update_state(base)
        assert state["last_attempt"]["version"] == "9.9.9"

    def test_manual_mode_when_not_service(self, tmp_path, monkeypatch):
        sf = _state_file(tmp_path)
        base = str(tmp_path / "upd")
        info = _archive({"ncheck-agent.exe": b"MZ"})
        spawned = []
        monkeypatch.setattr(updater, "auto_update_supported", lambda: False)
        manifest = updater.process_server_update(
            dict(CONFIG_NEWER,
                 build=dict(CONFIG_NEWER["build"],
                            sha256=info["sha256"],
                            size_bytes=info["size_bytes"])),
            STATE, sf, base_dir=base,
            getter=lambda url, **kw: _FakeResponse([info["raw"]]),
            spawner=lambda cmd: spawned.append(cmd),
        )
        assert manifest is not None
        assert spawned == []
        assert Path(base, "pending", "9.9.9").is_dir()

    def test_stage_failure_recorded_no_spawn(self, tmp_path, monkeypatch):
        sf = _state_file(tmp_path)
        base = str(tmp_path / "upd")
        spawned = []

        def boom(url, **kwargs):
            raise OSError("сервер недоступен")

        monkeypatch.setattr(updater, "install_directory",
                            lambda: "/fake/install")
        monkeypatch.setattr(updater, "auto_update_supported", lambda: True)
        result = updater.process_server_update(
            CONFIG_NEWER, STATE, sf, base_dir=base, getter=boom,
            spawner=lambda cmd: spawned.append(cmd),
        )
        assert result is None
        assert spawned == []
        state = updater.load_update_state(base)
        assert state["last_attempt"]["version"] == "9.9.9"

    def test_bad_state_never_raises(self, tmp_path):
        result = updater.process_server_update(
            CONFIG_NEWER, {}, str(tmp_path / "absent.json"),
            base_dir=str(tmp_path / "upd"),
            getter=lambda url, **kw: _FakeResponse([]),
        )
        assert result is None

    def test_no_build_in_config_noop(self, tmp_path):
        sf = _state_file(tmp_path)
        result = updater.process_server_update(
            {"report_interval_seconds": 60}, STATE, sf,
            base_dir=str(tmp_path / "upd"),
            getter=lambda url, **kw: _FakeResponse([]),
        )
        assert result is None
        assert not Path(tmp_path, "upd").exists()


# ---------- откат ----------
class TestRollback:
    def test_no_backup(self, tmp_path):
        ok, message = updater.rollback_update(
            STATE, _state_file(tmp_path), base_dir=str(tmp_path / "upd"))
        assert ok is False
        assert "не найдена" in message

    def test_requires_install_directory(self, tmp_path, monkeypatch):
        base = tmp_path / "upd"
        (base / "previous" / "20260101-000000-2.2.1").mkdir(parents=True)
        monkeypatch.setattr(updater, "install_directory", lambda: "")
        ran = []
        ok, message = updater.rollback_update(
            STATE, _state_file(tmp_path), base_dir=str(base),
            runner=lambda cmd: ran.append(cmd),
        )
        assert ok is False
        assert "не определён" in message
        assert ran == []

    def test_success_uses_latest_backup(self, tmp_path, monkeypatch):
        base = tmp_path / "upd"
        backup = base / "previous" / "20260101-000000-2.2.1"
        backup.mkdir(parents=True)
        (backup / "ncheck-agent.exe").write_bytes(b"old")
        monkeypatch.setattr(updater, "install_directory",
                            lambda: "/fake/install")
        seen = {}

        def runner(cmd):
            seen["cmd"] = cmd
            Path(updater.result_path(str(base))).parent.mkdir(
                parents=True, exist_ok=True)
            Path(updater.result_path(str(base))).write_text(
                json.dumps({"status": "applied", "detail": "откат ок"}),
                encoding="utf-8",
            )
            return types.SimpleNamespace(returncode=0)

        ok, message = updater.rollback_update(
            STATE, _state_file(tmp_path), base_dir=str(base), runner=runner)
        assert ok is True
        assert message == "откат ок"
        assert seen["cmd"][seen["cmd"].index("-StagedDir") + 1] == str(backup)

    def test_runner_failure_reported(self, tmp_path, monkeypatch):
        base = tmp_path / "upd"
        (base / "previous" / "b1").mkdir(parents=True)
        monkeypatch.setattr(updater, "install_directory",
                            lambda: "/fake/install")

        def runner(cmd):
            Path(updater.result_path(str(base))).parent.mkdir(
                parents=True, exist_ok=True)
            Path(updater.result_path(str(base))).write_text(
                json.dumps({"status": "failed", "detail": "служба висит"}),
                encoding="utf-8",
            )
            return types.SimpleNamespace(returncode=1)

        ok, message = updater.rollback_update(
            STATE, _state_file(tmp_path), base_dir=str(base), runner=runner)
        assert ok is False
        assert "кодом 1" in message
        assert "служба висит" in message


# ---------- CLI: ncheck-agent update ----------
class TestUpdateCli:
    def test_check_reports_newer_build(self, tmp_path, monkeypatch, capsys):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(
            agent_cli, "fetch_agent_config",
            lambda state, timeout=15: dict(CONFIG_NEWER),
        )
        monkeypatch.setattr(updater, "auto_update_supported", lambda: False)
        assert agent_cli.main(
            ["update", "check", "--state-file", sf]) == 0
        out = capsys.readouterr().out
        assert __version__ in out
        assert "Доступно обновление: 9.9.9" in out
        assert "автообновление выключено" not in out

    def test_check_server_unavailable(self, tmp_path, monkeypatch, capsys):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(
            agent_cli, "fetch_agent_config", lambda state, timeout=15: None)
        assert agent_cli.main(
            ["update", "check", "--state-file", sf]) == 1
        assert "Сервер недоступен" in capsys.readouterr().err

    def test_check_missing_state_file(self, tmp_path, capsys):
        missing = str(tmp_path / "absent" / "agent.json")
        assert agent_cli.main(
            ["update", "check", "--state-file", missing]) == 1
        assert "не найден" in capsys.readouterr().err

    def test_status_shows_marker_and_backups(self, tmp_path, capsys):
        sf = _state_file(tmp_path)
        base = updater.updates_base_for(sf)
        results = Path(base, "results")
        results.mkdir(parents=True)
        (results / "pending.json").write_text(
            json.dumps({"status": "failed", "detail": "сбой диска"}),
            encoding="utf-8",
        )
        updater.save_update_state(
            base, last_attempt={"version": "9.9.9", "at": 123.0})
        (Path(base, "previous", "20260101-000000-2.2.1")).mkdir(parents=True)
        assert agent_cli.main(
            ["update", "status", "--state-file", sf]) == 0
        out = capsys.readouterr().out
        assert "failed" in out and "сбой диска" in out
        assert "9.9.9" in out
        assert "20260101-000000-2.2.1" in out

    def test_rollback_blocked_off_windows(self, tmp_path, monkeypatch,
                                          capsys):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(updater, "auto_update_supported", lambda: False)
        assert agent_cli.main(
            ["update", "rollback", "--state-file", sf, "--yes"]) == 1
        assert "только на Windows" in capsys.readouterr().err


# ---------- краевые значения плана и helper'а ----------
class TestPlanAndStageEdges:
    def test_garbage_attempt_at_allows_retry(self):
        # Неверифицируемый момент попытки считается «древним»: повтор
        # разрешается, чтобы битое состояние не блокировало обновления.
        recent = {"version": "9.9.9", "at": "секунды"}
        assert updater.plan_update(
            CONFIG_NEWER, current_version="2.2.1",
            last_attempt=recent) is not None

    def test_garbage_size_bytes_normalized(self):
        cfg = {"auto_update": True,
               "build": dict(CONFIG_NEWER["build"], size_bytes="много")}
        task = updater.plan_update(cfg, current_version="2.2.1")
        assert task is not None
        assert task["size_bytes"] == 0

    def test_archive_removal_failure_tolerated(self, tmp_path, monkeypatch):
        base = str(tmp_path / "upd")
        info = _archive({"ncheck-agent.exe": b"MZ"})
        task = _task(sha=info["sha256"], size=info["size_bytes"])

        def getter(url, **kw):
            return _FakeResponse([info["raw"]])

        real_remove = os.remove

        def flaky_remove(path):
            if str(path).endswith("build.zip"):
                raise OSError("файл занят другим процессом")
            return real_remove(path)

        monkeypatch.setattr(updater.os, "remove", flaky_remove)
        manifest = updater.stage_update(task, base, getter=getter)
        assert manifest["files"] == 1
        assert Path(base, "pending", "9.9.9", "ncheck-agent.exe").is_file()


# ---------- откат: сбой запуска helper'а ----------
class TestRollbackRunnerErrors:
    def test_runner_oserror_reported(self, tmp_path, monkeypatch):
        base = tmp_path / "upd"
        (base / "previous" / "b1").mkdir(parents=True)
        monkeypatch.setattr(updater, "install_directory", lambda: "/fake")

        def runner(cmd):
            raise OSError("powershell недоступен")

        ok, message = updater.rollback_update(
            STATE, _state_file(tmp_path), base_dir=str(base),
            runner=runner,
        )
        assert ok is False
        assert "Не удалось запустить" in message


# ---------- CLI: оставшиеся ветки update ----------
class TestUpdateCliBranches:
    def _run_check(self, tmp_path, monkeypatch, config, supported,
                   install_dir):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(
            agent_cli, "fetch_agent_config",
            lambda state, timeout=15: config,
        )
        monkeypatch.setattr(updater, "auto_update_supported",
                            lambda: supported)
        monkeypatch.setattr(updater, "install_directory",
                            lambda: install_dir)
        return agent_cli.main(["update", "check", "--state-file", sf])

    def test_check_service_mode_message(self, tmp_path, monkeypatch,
                                        capsys):
        assert self._run_check(tmp_path, monkeypatch, dict(CONFIG_NEWER),
                               True, "/fake/install") == 0
        assert "сам в следующем цикле" in capsys.readouterr().out

    def test_check_manual_windows_message(self, tmp_path, monkeypatch,
                                          capsys):
        assert self._run_check(tmp_path, monkeypatch, dict(CONFIG_NEWER),
                               True, "") == 0
        assert "службой Windows" in capsys.readouterr().out

    def test_check_without_target(self, tmp_path, monkeypatch, capsys):
        cfg = dict(CONFIG_NEWER, build=None)
        assert self._run_check(tmp_path, monkeypatch, cfg, False, "") == 0
        out = capsys.readouterr().out
        assert "не назначена" in out
        assert "Обновлений нет" in out

    def test_status_empty_catalog(self, tmp_path, capsys):
        sf = _state_file(tmp_path)
        assert agent_cli.main(
            ["update", "status", "--state-file", sf]) == 0
        out = capsys.readouterr().out
        assert "Неотправленных результатов" in out
        assert "Копий для отката пока нет" in out

    def test_status_shows_pending_builds(self, tmp_path, capsys):
        sf = _state_file(tmp_path)
        base = updater.updates_base_for(sf)
        Path(base, "pending", "9.9.9").mkdir(parents=True)
        updater.save_update_state(
            base, last_attempt={"version": "9.9.9", "at": 7})
        assert agent_cli.main(
            ["update", "status", "--state-file", sf]) == 0
        out = capsys.readouterr().out
        assert "ожидают применения" in out
        assert "Последняя попытка подготовки" in out

    def test_rollback_success_message(self, tmp_path, monkeypatch, capsys):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(updater, "auto_update_supported", lambda: True)
        monkeypatch.setattr(
            updater, "rollback_update",
            lambda state, state_file: (True, "предыдущая версия восстановлена"),
        )
        assert agent_cli.main(
            ["update", "rollback", "--state-file", sf, "--yes"]) == 0
        assert "восстановлена" in capsys.readouterr().out

    def test_rollback_failure_to_stderr(self, tmp_path, monkeypatch,
                                        capsys):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(updater, "auto_update_supported", lambda: True)
        monkeypatch.setattr(
            updater, "rollback_update",
            lambda state, state_file: (False, "копия отсутствует"),
        )
        assert agent_cli.main(
            ["update", "rollback", "--state-file", sf, "--yes"]) == 1
        assert "копия отсутствует" in capsys.readouterr().err

    def test_rollback_confirmation_declined(self, tmp_path, monkeypatch,
                                            capsys):
        sf = _state_file(tmp_path)
        monkeypatch.setattr(updater, "auto_update_supported", lambda: True)
        monkeypatch.setattr("builtins.input", lambda prompt="": "n")
        called = []
        monkeypatch.setattr(
            updater, "rollback_update",
            lambda *a, **kw: called.append(1) or (True, ""),
        )
        assert agent_cli.main(
            ["update", "rollback", "--state-file", sf]) == 0
        assert "Откат отменён" in capsys.readouterr().out
        assert called == []

    def test_rollback_missing_state_file(self, tmp_path, monkeypatch,
                                         capsys):
        monkeypatch.setattr(updater, "auto_update_supported", lambda: True)
        missing = str(tmp_path / "absent" / "agent.json")
        assert agent_cli.main(
            ["update", "rollback", "--state-file", missing,
             "--yes"]) == 1
        assert "не найден" in capsys.readouterr().err

    def test_unknown_subcommand_fallback(self, tmp_path, capsys):
        args = types.SimpleNamespace(
            update_command="bpslit",
            state_file=str(tmp_path / "agent.json"),
        )
        assert agent_cli._run_update_command(args) == 1
        assert "Неизвестная команда" in capsys.readouterr().err
