#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты CLI агента (``ncheck/agent/cli.py``).

Сеть и запись состояния не затрагиваются: ``enroll``/``run_agent`` и
сбор инвентаря мокаются (стратегия тестирования, раздел 4.2).
"""

import json
import sys
import types
from pathlib import Path

import pytest

from ncheck.agent import cli
from ncheck.agent.client import AgentClientError


def test_default_state_file_uses_platformdirs(monkeypatch):
    fake = types.ModuleType("platformdirs")
    fake.user_config_dir = lambda app_name, appauthor=True: "/fake/config"
    monkeypatch.setitem(sys.modules, "platformdirs", fake)

    result = cli.default_state_file()
    assert result.endswith("agent.json")
    # Каталог взят из platformdirs; разделители зависят от ОС, поэтому
    # сравниваем через Path, а не литерал со слешами.
    assert Path(result).parent == Path("/fake/config")


def test_default_state_file_fallback_without_platformdirs(monkeypatch):
    monkeypatch.setitem(sys.modules, "platformdirs", None)

    path = cli.default_state_file()

    assert path.endswith("agent.json")
    assert "networkcheck" in path.lower()


def test_verify_value_modes():
    assert cli._verify_value() is True
    # Относительный путь проходит насквозь на любой ОС.
    assert cli._verify_value(ca_cert="ca.pem") == "ca.pem"
    # Абсолютный путь нормализуется под ОС, но сохраняется.
    abs_cert = str(Path("/tmp/ca.pem"))
    assert cli._verify_value(ca_cert=abs_cert) == abs_cert
    assert cli._verify_value(insecure=True) is False
    # insecure важнее ca_cert.
    assert cli._verify_value(ca_cert="ca.pem", insecure=True) is False


def test_collect_prints_report(monkeypatch, capsys):
    monkeypatch.setattr(cli, "collect_inventory", lambda: {"hostname": "pc"})
    monkeypatch.setattr(
        cli, "build_report",
        lambda inventory=None, collected_at=None: {"inventory": inventory},
    )

    assert cli.main(["collect"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload == {"inventory": {"hostname": "pc"}}


def test_collect_compact_single_line(monkeypatch, capsys):
    monkeypatch.setattr(cli, "collect_inventory", lambda: {})
    monkeypatch.setattr(cli, "build_report",
                        lambda inventory=None, **kwargs: {})

    assert cli.main(["collect", "--compact"]) == 0

    assert capsys.readouterr().out.strip() == "{}"


def test_enroll_requires_token(monkeypatch, capsys):
    monkeypatch.delenv("NCHECK_ENROLL_TOKEN", raising=False)

    code = cli.main(["enroll", "--server-url", "https://srv.local"])

    assert code == 1
    assert "Укажите --token" in capsys.readouterr().err


def test_enroll_success_with_explicit_token(monkeypatch, capsys, tmp_path):
    seen = {}

    def fake_enroll(server_url, token, state_file, name=None, timeout=None,
                    verify=True, force=False):
        seen.update(server_url=server_url, token=token,
                    state_file=state_file, name=name, timeout=timeout,
                    verify=verify, force=force)
        return {"agent_id": "AG-1", "server_url": server_url}

    monkeypatch.setattr(cli, "enroll", fake_enroll)
    state = str(tmp_path / "agent.json")

    code = cli.main(["enroll", "--server-url", "https://srv.local",
                     "--token", "REG-TOKEN", "--state-file", state])

    assert code == 0
    assert seen["token"] == "REG-TOKEN"
    assert seen["server_url"] == "https://srv.local"
    assert seen["state_file"] == state
    assert seen["verify"] is True
    assert seen["name"] is None
    assert "AG-1" in capsys.readouterr().out


def test_enroll_token_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("NCHECK_ENROLL_TOKEN", "ENV-TOKEN")
    seen = {}

    def fake_enroll(server_url, token, state_file, **kwargs):
        seen["token"] = token
        return {"agent_id": "AG-2", "server_url": server_url}

    monkeypatch.setattr(cli, "enroll", fake_enroll)

    code = cli.main(["enroll", "--server-url", "https://srv.local",
                     "--state-file", str(tmp_path / "a.json")])

    assert code == 0
    assert seen["token"] == "ENV-TOKEN"


def test_enroll_insecure_and_ca_cert(monkeypatch, tmp_path):
    seen = {}

    def fake_enroll(server_url, token, state_file, verify=True, **kwargs):
        seen["verify"] = verify
        return {"agent_id": "AG-3", "server_url": server_url}

    monkeypatch.setattr(cli, "enroll", fake_enroll)
    base = ["enroll", "--server-url", "https://srv.local",
            "--token", "T", "--state-file", str(tmp_path / "a.json")]

    assert cli.main(base + ["--insecure"]) == 0
    assert seen["verify"] is False

    assert cli.main(base + ["--ca-cert", "ca.pem"]) == 0
    assert seen["verify"] == "ca.pem"


def test_enroll_client_error(monkeypatch, capsys):
    def broken_enroll(*args, **kwargs):
        raise AgentClientError("сервер недоступен")

    monkeypatch.setattr(cli, "enroll", broken_enroll)

    code = cli.main(["enroll", "--server-url", "https://srv.local",
                     "--token", "T"])

    assert code == 1
    assert "сервер недоступен" in capsys.readouterr().err


def test_run_once_success(monkeypatch):
    seen = {}

    def fake_run(state_file, interval=None, once=None, timeout=None):
        seen.update(interval=interval, once=once, timeout=timeout)
        return True

    monkeypatch.setattr(cli, "run_agent", fake_run)

    assert cli.main(["run", "--once", "--interval", "60"]) == 0
    assert seen == {"interval": 60, "once": True, "timeout": 15}


def test_run_returns_failure_code(monkeypatch):
    monkeypatch.setattr(cli, "run_agent", lambda *args, **kwargs: False)

    assert cli.main(["run", "--once"]) == 1


def test_run_client_and_value_errors(monkeypatch, capsys):
    def broken_run(*args, **kwargs):
        raise AgentClientError("нет состояния агента")

    monkeypatch.setattr(cli, "run_agent", broken_run)
    assert cli.main(["run"]) == 1
    assert "нет состояния" in capsys.readouterr().err

    def value_error_run(*args, **kwargs):
        raise ValueError("битый файл состояния")

    monkeypatch.setattr(cli, "run_agent", value_error_run)
    assert cli.main(["run"]) == 1


def test_run_keyboard_interrupt_is_clean(monkeypatch, capsys):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli, "run_agent", interrupted)

    assert cli.main(["run"]) == 0
    assert "остановлен" in capsys.readouterr().err


def test_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])

    assert excinfo.value.code == 0
    assert "ncheck-agent" in capsys.readouterr().out


def test_missing_command_exits_two():
    with pytest.raises(SystemExit) as excinfo:
        cli.main([])

    assert excinfo.value.code == 2
