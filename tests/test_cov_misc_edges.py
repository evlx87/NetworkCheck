#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Краевые ветки сохранения/поиска в модулях покрытия d2.

Цели: ``ncheck/inspect.py`` (сбой записи Excel-отчёта, 287–290),
``ncheck/state.py`` (ошибки записи реестра и истории, 73–75 и 221–223),
``ncheck/assets.py`` (пустой поиск по MAC/IP и актив отсутствующего
устройства, 101, 121, 182) и ``ncheck/cli.py`` (ветка ``--pdf``: успех
и перехват ошибки записи, 354–358). Всё детерминированно: tmp_path,
monkeypatch и фейки скана; сеть, subprocess и рабочая БД не трогаются.
"""

import logging
import sqlite3
import types

import pytest

from ncheck import assets, cli, db
from ncheck import inspect as insp
from ncheck import state


# ---------- inspect.py: сохранение Excel-отчёта ----------
def _inspect_args(output):
    """Минимальный argparse-совместимый объект для run_inspect_mode."""
    return types.SimpleNamespace(
        subnet="10.0.0.0/24",
        passive_timeout=0,
        iface=None,
        enrich_mode="fast",
        ports="1-1000",
        nmap_args="-sT",
        output=output,
        json=None,
    )


def test_run_inspect_mode_excel_save_error(tmp_path, caplog):
    """Каталога отчёта нет: logger.exception + проброс исходной ошибки."""
    bad_output = str(tmp_path / "no-dir" / "r.xlsx")

    with caplog.at_level(logging.ERROR, logger="ncheck.inspect"):
        with pytest.raises(OSError):
            # Некорректный IP: inspect_one_ip вернёт error-словарь без сети.
            insp.run_inspect_mode(["not-an-ip"], _inspect_args(bad_output),
                                  {}, [])

    assert "Не удалось сохранить Excel-отчёт инспекции" in caplog.text


def test_run_inspect_mode_excel_saved_ok(tmp_path, caplog):
    """Успешная запись того же отчёта в существующий каталог."""
    good_output = str(tmp_path / "r.xlsx")

    with caplog.at_level(logging.INFO, logger="ncheck.inspect"):
        results = insp.run_inspect_mode(
            ["not-an-ip"], _inspect_args(good_output), {}, [])

    assert len(results) == 1
    assert results[0]["error"] == "Некорректный IP-адрес"
    assert (tmp_path / "r.xlsx").exists()


# ---------- state.py: ошибки записи ----------
def test_save_known_devices_bad_path(tmp_path, caplog):
    """Реестр в несуществующий каталог: logger.exception + raise."""
    bad_path = str(tmp_path / "no-dir" / "known.json")

    with caplog.at_level(logging.ERROR, logger="ncheck.state"):
        with pytest.raises(OSError):
            state.save_known_devices({"10.0.0.1": {}}, bad_path)

    assert "Не удалось сохранить реестр устройств" in caplog.text


def test_save_snapshot_bad_path(tmp_path, caplog):
    """История в несуществующий каталог: logger.exception + raise."""
    bad_path = str(tmp_path / "no-dir" / "history.json")

    with caplog.at_level(logging.ERROR, logger="ncheck.state"):
        with pytest.raises(OSError):
            state.save_snapshot({"timestamp": "t", "devices": []}, bad_path)

    assert "Не удалось сохранить историю" in caplog.text


# ---------- assets.py: пустой поиск и отсутствующий актив ----------
@pytest.fixture
def conn(tmp_path):
    """Свежая клиентская БД со схемой (как в tests/test_assets_ext.py)."""
    path = str(tmp_path / "cov-misc.db")
    db.init_db(path)
    connection = db.get_connection(path)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def test_find_device_by_mac_without_match(conn, caplog):
    """MAC без совпадений — debug «совпадений нет» (строка 101)."""
    with caplog.at_level(logging.DEBUG, logger="ncheck.assets"):
        row = assets.find_device(conn, "DE:AD:BE:EF:00:01")

    assert row is None
    assert "Поиск устройства по MAC DE:AD:BE:EF:00:01: совпадений нет" \
        in caplog.text


def test_find_device_by_ip_without_match(conn, caplog):
    """IP-строка без совпадений — debug «совпадений нет» (строка 121)."""
    with caplog.at_level(logging.DEBUG, logger="ncheck.assets"):
        row = assets.find_device(conn, "10.9.8.7")

    assert row is None
    assert "Поиск устройства по IP 10.9.8.7: совпадений нет" in caplog.text


def test_get_asset_missing_device(conn, caplog):
    """get_asset для несуществующего id — None + debug (строка 182)."""
    with caplog.at_level(logging.DEBUG, logger="ncheck.assets"):
        row = assets.get_asset(conn, 9999)

    assert row is None
    assert "Актив: устройство 9999 в БД не найдено" in caplog.text


# ---------- cli.py: ветка --pdf (354–358) ----------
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
        cli, "diagnose_environment", lambda subnet, iface: True)
    monkeypatch.setattr(cli, "_downgrade_syn_scan_for_non_root",
                        lambda args: False)
    monkeypatch.setattr(cli, "has_raw_capability", lambda: False)

    def fake_build_snapshot(*args, **kwargs):
        return env["snapshot"], env["online"]

    def fake_write_excel(*args, **kwargs):
        env["excel_calls"] += 1

    monkeypatch.setattr(cli, "build_snapshot", fake_build_snapshot)
    monkeypatch.setattr(
        cli, "save_snapshot_to_db",
        lambda snapshot, db_path=None, mode="scan": None)
    monkeypatch.setattr(cli, "write_excel_report", fake_write_excel)
    monkeypatch.setattr(cli, "write_json_report", lambda *a, **k: None)
    monkeypatch.setattr(cli, "write_html_dashboard", lambda *a, **k: None)
    monkeypatch.setattr(
        cli, "run_inspect_mode", lambda ips, args, known, history: None)
    # write_pdf_report НЕ подменяем: проверяется реальное поведение.
    return env


def test_main_pdf_success(tmp_path, cli_env, capsys):
    """--pdf в существующий каталог: файл создан, лог «PDF сохранён»."""
    pdf_path = tmp_path / "scan-report.pdf"

    cli.main(["--no-save", "--pdf", str(pdf_path)])

    log_text = cli_env["log"].text
    assert f"PDF сохранён: {pdf_path}" in log_text
    assert pdf_path.exists() and pdf_path.stat().st_size > 0
    assert "В сети сейчас" in capsys.readouterr().out


def test_main_pdf_error_does_not_kill_scan(tmp_path, cli_env, capsys):
    """--pdf в несуществующий каталог: logger.error, скан продолжается."""
    bad_pdf = str(tmp_path / "no-dir" / "r.pdf")

    cli.main(["--no-save", "--pdf", bad_pdf])

    log_text = cli_env["log"].text
    assert "Ошибка записи PDF" in log_text
    assert "В сети сейчас" in capsys.readouterr().out
    assert not (tmp_path / "no-dir").exists()
