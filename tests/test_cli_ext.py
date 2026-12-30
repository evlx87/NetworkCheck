#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты непокрытых ветвей ``ncheck/cli.py``.

Пути логов, даунгрейд SYN-скана, диспетчер команд (migrate/db/assets),
--show-config, --check, объединение --ip с позиционным, режим инспекции
и все режимы отказов скана (snapshot/save/excel/json/html). Внешние
зависимости заменены фейками: тесты не пишут в рабочую БД и файлы.
"""

import logging
import os

import pytest

from ncheck import cli, discovery, settings


class _CaptureLogger:
    """Логи cli пишутся в список строк (не зависят от configure_logging)."""

    def __init__(self):
        self.messages = []

    def _record(self, level, msg, *args):
        self.messages.append(f"{level}: {msg % args if args else msg}")

    def debug(self, msg, *args):
        self._record("debug", msg, *args)

    def info(self, msg, *args):
        self._record("info", msg, *args)

    def warning(self, msg, *args):
        self._record("warning", msg, *args)

    def error(self, msg, *args):
        self._record("error", msg, *args)

    @property
    def text(self):
        return "\n".join(self.messages)


def _empty_snapshot():
    return {
        "timestamp": "2026-01-01T00:00:00",
        "subnet": "10.0.0.0/24",
        "ip_version": 4,
        "devices": [],
        "online_count": 0,
        "offline_count": 0,
        "passive_count": 0,
        "total_hosts": 254,
    }


@pytest.fixture
def cli_env(monkeypatch):
    """Нейтральное окружение main(): все внешние эффекты отключены."""
    env = {
        "snapshot": _empty_snapshot(),
        "online": [],
        "previous": None,
        "scan_error": None,
        "save_error": None,
        "excel_error": None,
        "json_error": None,
        "html_error": None,
        "diagnose_ok": True,
        "inspect_calls": [],
        "excel_calls": 0,
    }

    capture = _CaptureLogger()
    monkeypatch.setattr(cli, "logger", capture)
    env["log"] = capture

    monkeypatch.setattr(cli, "_install_signal_handler", lambda: None)
    monkeypatch.setattr(cli, "_setup_logging", lambda *a, **k: None)
    monkeypatch.setattr(
        cli, "check_subnet_matches", lambda subnet: [{"name": "eth0"}])
    monkeypatch.setattr(cli, "load_known_devices_from_db", lambda: {})
    monkeypatch.setattr(cli, "load_previous_snapshot_from_db",
                        lambda: env["previous"])
    monkeypatch.setattr(cli, "load_history_from_db", lambda: [])
    monkeypatch.setattr(
        cli, "diagnose_environment",
        lambda subnet, iface: env["diagnose_ok"])
    monkeypatch.setattr(
        cli, "_downgrade_syn_scan_for_non_root", lambda args: False)

    def fake_build_snapshot(*args, **kwargs):
        if env["scan_error"]:
            raise env["scan_error"]
        return env["snapshot"], env["online"]

    def fake_save_snapshot_to_db(snapshot, db_path=None, mode="scan"):
        if env["save_error"]:
            raise env["save_error"]
        return None

    def fake_write_excel(*args, **kwargs):
        if env["excel_error"]:
            raise env["excel_error"]
        env["excel_calls"] += 1

    def fake_write_json(*args, **kwargs):
        if env["json_error"]:
            raise env["json_error"]

    def fake_write_html(*args, **kwargs):
        if env["html_error"]:
            raise env["html_error"]

    def fake_run_inspect_mode(ips, args, known, history):
        env["inspect_calls"].append(
            {"ips": ips, "args": args, "known": known, "history": history})

    monkeypatch.setattr(cli, "build_snapshot", fake_build_snapshot)
    monkeypatch.setattr(cli, "save_snapshot_to_db", fake_save_snapshot_to_db)
    monkeypatch.setattr(cli, "write_excel_report", fake_write_excel)
    monkeypatch.setattr(cli, "write_json_report", fake_write_json)
    monkeypatch.setattr(cli, "write_html_dashboard", fake_write_html)
    monkeypatch.setattr(cli, "run_inspect_mode", fake_run_inspect_mode)
    return env


# ---------- Утилиты логирования ----------
def test_resolve_log_path_bare_name_uses_logs_dir(monkeypatch, tmp_path):
    logs_dir = tmp_path / "logs"
    monkeypatch.setattr(
        cli.settings, "get",
        lambda dotted, default=None: (
            str(logs_dir) if dotted == "storage.logs_dir" else default
        ),
    )

    path = cli._resolve_log_path("scan.log")

    assert path == str(logs_dir / "scan.log")
    assert logs_dir.is_dir()


def test_resolve_log_path_explicit_dir(monkeypatch, tmp_path):
    target = tmp_path / "sub" / "scan.log"

    path = cli._resolve_log_path(str(target))

    assert path == str(target)
    assert target.parent.is_dir()


def test_resolve_log_level_modes():
    class Quiet:
        quiet = True
        verbose = 0

    class Verbose:
        quiet = False
        verbose = 2

    class Normal:
        quiet = False
        verbose = 0

    assert cli._resolve_log_level(Quiet()) == logging.WARNING
    assert cli._resolve_log_level(Verbose()) == logging.DEBUG
    assert cli._resolve_log_level(Normal()) == logging.INFO


# ---------- Даунгрейд SYN-скана ----------
def test_downgrade_syn_disabled_without_geteuid(monkeypatch):
    monkeypatch.delattr(os, "geteuid", raising=False)

    class Args:
        nmap_args = "-sS -T4"

    # Нет geteuid (или ОС без него) — аргументы не трогаем.
    assert cli._downgrade_syn_scan_for_non_root(Args()) is False


def test_downgrade_syn_nt_mode(monkeypatch):
    monkeypatch.setattr(os, "name", "nt")

    class Args:
        nmap_args = "-sS"

    assert cli._downgrade_syn_scan_for_non_root(Args()) is False


def test_downgrade_syn_root_keeps_args(monkeypatch):
    # На Windows os.name == "nt" и geteuid отсутствует — эмулируем POSIX.
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)

    class Args:
        nmap_args = "-sS -T4"

    assert cli._downgrade_syn_scan_for_non_root(Args()) is False


def test_downgrade_syn_non_root_without_sS(monkeypatch):
    # На Windows os.name == "nt" и geteuid отсутствует — эмулируем POSIX.
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)

    class Args:
        nmap_args = "-T4"

    assert cli._downgrade_syn_scan_for_non_root(Args()) is False


def test_downgrade_syn_replaces_sS_with_sT(monkeypatch):
    # На Windows os.name == "nt" и geteuid отсутствует — эмулируем POSIX.
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    # Детерминизм: не зависим от CAP_NET_RAW машины запуска.
    monkeypatch.setattr(discovery, "has_raw_capability", lambda: False)

    class Args:
        nmap_args = "-sS -T4"

    args = Args()
    assert cli._downgrade_syn_scan_for_non_root(args) is True
    assert args.nmap_args == "-sT -T4"


# ---------- Диспетчер команд ----------
def test_main_migrate_command_delegates_to_admin(cli_env, monkeypatch):
    received = {}

    def fake_admin_main(argv):
        received["argv"] = argv
        return 0

    monkeypatch.setattr("ncheck.admin_cli.main", fake_admin_main)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["migrate"])

    assert excinfo.value.code == 0
    # `migrate` — псевдоним `db migrate`.
    assert received["argv"] == ["db", "migrate"]


def test_main_db_command_delegates_to_admin(cli_env, monkeypatch):
    received = {}

    def fake_admin_main(argv):
        received["argv"] = argv
        return 3

    monkeypatch.setattr("ncheck.admin_cli.main", fake_admin_main)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["db", "status"])

    assert excinfo.value.code == 3
    assert received["argv"] == ["db", "status"]


# ---------- --show-config / --check ----------
def test_main_show_config_exits_zero(cli_env, capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--show-config"])

    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "Файл конфигурации:" in out
    assert "scan" in out


def test_main_check_diagnose_exit_codes(cli_env):
    cli_env["diagnose_ok"] = False
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--check"])
    assert excinfo.value.code == 1

    cli_env["diagnose_ok"] = True
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--check"])
    assert excinfo.value.code == 0


# ---------- Режим инспекции ----------
def test_main_ip_merge_flag_and_positional(cli_env):
    cli.main(["--ip", "10.0.0.1", "10.0.0.2", "--enrich-mode", "fast"])

    assert len(cli_env["inspect_calls"]) == 1
    call = cli_env["inspect_calls"][0]
    assert call["ips"] == ["10.0.0.1", "10.0.0.2"]
    # Инспекция: deep-обогащение и полный диапазон портов.
    assert call["args"].enrich_mode == "deep"
    assert call["args"].ports == settings.get("scan.inspect_ports")


def test_main_ip_only_commas_errors(cli_env):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--ip", ", ,"])

    assert excinfo.value.code == 1
    assert "Не указан ни один IP" in cli_env["log"].text


# ---------- Предупреждения зависимостей ----------
def test_main_optional_dependency_warnings(cli_env, monkeypatch):
    monkeypatch.setattr(cli, "HAS_HOSTLENS", False)
    monkeypatch.setattr(cli, "HAS_MAC_VENDOR", False)

    cli.main(["--no-save"])

    assert "hostlens не найден" in cli_env["log"].text
    assert "mac-vendor-lookup не установлен" in cli_env["log"].text


def test_main_nmap_missing_info(cli_env, monkeypatch):
    monkeypatch.setattr(cli, "HAS_NMAP", False)

    cli.main(["--enable-ports", "--no-save"])

    assert "python-nmap не установлен" in cli_env["log"].text


# ---------- Отказы скана ----------
def test_main_scan_error_exits_one(cli_env):
    cli_env["scan_error"] = RuntimeError("сеть недоступна")

    with pytest.raises(SystemExit) as excinfo:
        cli.main([])

    assert excinfo.value.code == 1
    assert "Ошибка сканирования" in cli_env["log"].text


def test_main_save_error_logged_but_scan_continues(cli_env):
    cli_env["save_error"] = RuntimeError("БД заблокирована")

    cli.main([])

    # Ошибка записи не прерывает запуск: отчёт сформирован.
    assert cli_env["excel_calls"] == 1
    assert "Ошибка записи в базу данных" in cli_env["log"].text


def test_main_excel_error_exits_one(cli_env):
    cli_env["excel_error"] = RuntimeError("диск полон")

    with pytest.raises(SystemExit) as excinfo:
        cli.main([])

    assert excinfo.value.code == 1
    assert "Ошибка записи Excel" in cli_env["log"].text


def test_main_json_error_does_not_kill_scan(cli_env, capsys):
    cli_env["json_error"] = RuntimeError("нет места")

    cli.main(["--json", "out.json"])

    assert "В сети сейчас" in capsys.readouterr().out
    assert "Ошибка записи JSON" in cli_env["log"].text


def test_main_html_error_does_not_kill_scan(cli_env, capsys):
    cli_env["html_error"] = RuntimeError("нет места")

    cli.main(["--html", "dash.html"])

    assert "В сети сейчас" in capsys.readouterr().out
    assert "Ошибка записи HTML" in cli_env["log"].text


# ---------- Итоговая сводка ----------
def test_main_summary_prints_conflicts_and_changes(cli_env, capsys):
    cli_env["snapshot"]["devices"] = [{
        "ip": "10.0.0.5", "status": "conflict",
        "macs": ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
        "conflict": True,
    }]
    cli_env["snapshot"]["online_count"] = 1
    cli_env["previous"] = {"timestamp": "t0", "devices": []}

    cli.main([])

    out = capsys.readouterr().out
    assert "[!] 10.0.0.5" in out
    assert "Изменений с прошлого раза" in out


def test_main_summary_without_previous(cli_env, capsys):
    cli.main(["--no-save"])

    out = capsys.readouterr().out
    assert "Предыдущий снимок не найден" in out
    assert "--no-save: реестр и история не обновляются" in out


def test_main_full_scan_saves_registry(cli_env, capsys):
    cli.main([])

    out = capsys.readouterr().out
    assert "База данных обновлена" in out
    assert cli_env["excel_calls"] == 1
