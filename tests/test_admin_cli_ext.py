#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты административного CLI (``ncheck/admin_cli.py``).

БД — настоящая SQLite во ``tmp_path`` (путь подменяется через
``db.get_db_path``); сеть не затрагивается, файлы пишутся только в
временный каталог. Тесты кроссплатформенны.
"""

import csv
import json
from types import SimpleNamespace

import pytest

from ncheck import admin_cli, db


@pytest.fixture
def db_path(monkeypatch, tmp_path):
    path = tmp_path / "admin.db"
    # Реальная сигнатура — get_db_path(db_path=None); подменяем на
    # временный файл, игнорируя явный аргумент.
    monkeypatch.setattr(db, "get_db_path", lambda arg=None: path)
    return path


def _init_with_device(db_path):
    """Создаёт схему и одна строка устройства для актив-команд."""
    assert db.init_db() is not None
    conn = db.get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO devices (uid, current_ip, hostname, primary_mac,"
            " status, last_seen)"
            " VALUES ('ip:10.0.0.5', '10.0.0.5', 'pc-1',"
            " 'AA:BB:CC:DD:EE:FF', 'online', '2026-01-01T00:00:00')"
        )
        conn.commit()
    finally:
        conn.close()


# ---------- хелперы вывода ----------
def test_cell_converts_values():
    assert admin_cli._cell(None) == ""
    assert admin_cli._cell(42) == "42"
    assert admin_cli._cell("") == ""


def test_print_table_empty(capsys):
    admin_cli._print_table([], ["id", "ip"])

    assert "Нет данных." in capsys.readouterr().out


def test_print_table_rows_and_none_cells(capsys):
    rows = [
        {"id": 1, "ip": "10.0.0.5", "hostname": None},
        {"id": 2, "ip": "10.0.0.6", "hostname": "pc-2"},
    ]

    admin_cli._print_table(rows, ["id", "ip", "hostname"])

    out = capsys.readouterr().out
    lines = out.splitlines()
    assert "id" in lines[0] and "ip" in lines[0] and "hostname" in lines[0]
    assert set(lines[1]) <= set("-+ ")       # разделитель
    assert "10.0.0.5" in out and "pc-2" in out


# ---------- db init / upgrade / status ----------
def test_db_init_schema_error_returns_one(db_path, monkeypatch, capsys):
    def broken_init():
        raise db.SchemaVersionError("схема новее программы")

    monkeypatch.setattr(db, "init_db", broken_init)

    assert admin_cli.main(["db", "init"]) == 1
    assert "схема новее программы" in capsys.readouterr().out


def test_db_init_success_reports_version(db_path, capsys):
    assert admin_cli.main(["db", "init"]) == 0

    out = capsys.readouterr().out
    assert "База данных инициализирована" in out
    assert f"Версия схемы: {db.SCHEMA_VERSION}" in out


def test_db_upgrade_applies_and_errors(db_path, monkeypatch, capsys):
    # Устаревшая схема: user_version = 0 при живых таблицах.
    assert db.init_db() is not None
    conn = db.get_connection(db_path)
    try:
        conn.execute("PRAGMA user_version = 0")
        conn.commit()
    finally:
        conn.close()

    assert admin_cli.main(["db", "upgrade"]) == 0
    out = capsys.readouterr().out
    assert "Применены миграции" in out
    assert "*.bak" in out

    # Повторный upgrade — схема уже актуальна.
    assert admin_cli.main(["db", "upgrade"]) == 0
    assert "Схема уже актуальна" in capsys.readouterr().out

    # Ошибка схемы пробрасывается в код возврата 1.
    def broken_init():
        raise db.SchemaVersionError("не совместимо")

    monkeypatch.setattr(db, "init_db", broken_init)
    assert admin_cli.main(["db", "upgrade"]) == 1
    assert "не совместимо" in capsys.readouterr().out


def test_db_status_without_file(db_path, capsys):
    assert admin_cli.main(["db", "status"]) == 0

    out = capsys.readouterr().out
    assert "База данных ещё не создана" in out


def test_db_fix_time_without_file(db_path, capsys):
    assert admin_cli.main(["db", "fix-time"]) == 0

    out = capsys.readouterr().out
    assert "База данных ещё не создана" in out


def test_db_fix_time_reports_counts(db_path, monkeypatch, capsys):
    assert db.init_db() is not None
    monkeypatch.setattr(
        db, "migrate_timestamps_to_utc",
        lambda path: {"total": 9, "devices": 4, "mac_addresses": 2,
                      "assets": 1, "scan_runs": 1, "events": 1})

    assert admin_cli.main(["db", "fix-time"]) == 0

    out = capsys.readouterr().out
    assert "Миграция времени завершена." in out
    assert "Обновлено значений: 9" in out
    assert "devices" in out and "events" in out


def test_db_upgrade_without_file(db_path, capsys):
    assert admin_cli.main(["db", "upgrade"]) == 0

    out = capsys.readouterr().out
    assert "База данных ещё не создана" in out
    assert "ncheck db init" in out


def test_db_status_reports_versions_and_tables(db_path, monkeypatch, capsys):
    _init_with_device(db_path)

    # Ветка «версия схемы сервера» — фейक返回 значения.
    monkeypatch.setattr(
        admin_cli.server_store, "server_schema_version", lambda conn: 7)

    assert admin_cli.main(["db", "status"]) == 0
    out = capsys.readouterr().out
    assert f"актуальная: {db.SCHEMA_VERSION}" in out
    assert "Версия схемы сервера: 7" in out
    assert "Таблицы:" in out
    assert "devices" in out

    # Клиентская схема «новее программы».
    conn = db.get_connection(db_path)
    try:
        conn.execute(f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}")
        conn.commit()
    finally:
        conn.close()

    assert admin_cli.main(["db", "status"]) == 0
    assert "Схема новее программы" in capsys.readouterr().out


def test_db_status_outdated_shows_upgrade_hint(db_path, capsys):
    _init_with_device(db_path)
    conn = db.get_connection(db_path)
    try:
        conn.execute("PRAGMA user_version = 0")
        conn.commit()
    finally:
        conn.close()

    assert admin_cli.main(["db", "status"]) == 0
    assert "Требуется обновление: ncheck db upgrade" in \
        capsys.readouterr().out


# ---------- db migrate ----------
def test_db_migrate_without_devices(db_path, tmp_path, capsys):
    known_file = tmp_path / "known.json"
    known_file.write_text("{}", encoding="utf-8")

    code = admin_cli.main(["db", "migrate", "--known-file",
                           str(known_file)])

    assert code == 0
    assert "нет устройств" in capsys.readouterr().out


def test_db_migrate_reports_count(db_path, monkeypatch, capsys):
    monkeypatch.setattr(admin_cli, "load_known_devices",
                        lambda path: {"10.0.0.5": {"hostname": "pc"}})
    migrated = []

    def fake_migrate(known):
        migrated.append(dict(known))
        return 1

    monkeypatch.setattr(db, "migrate_known_devices_to_db", fake_migrate)

    assert admin_cli.main(["db", "migrate", "--known-file",
                           "любой.json"]) == 0

    out = capsys.readouterr().out
    assert "Миграция завершена." in out
    assert "Устройств перенесено: 1" in out
    assert migrated == [{"10.0.0.5": {"hostname": "pc"}}]


# ---------- assets list ----------
def test_assets_list_table_and_json(db_path, capsys):
    _init_with_device(db_path)

    assert admin_cli.main(["assets", "list"]) == 0
    table = capsys.readouterr().out
    assert "ip" in table and "10.0.0.5" in table and "pc-1" in table

    assert admin_cli.main(["assets", "list", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert isinstance(rows, list)
    assert rows[0]["ip"] == "10.0.0.5"
    assert rows[0]["hostname"] == "pc-1"


def test_assets_list_filters(db_path, capsys):
    _init_with_device(db_path)

    # Поиск по маске срабатывает; заведомо чужая маска — пусто.
    assert admin_cli.main(["assets", "list", "--search", "10.0"]) == 0
    assert "10.0.0.5" in capsys.readouterr().out

    assert admin_cli.main(["assets", "list", "--search", "zzz-net"]) == 0
    assert "Нет данных." in capsys.readouterr().out


# ---------- assets show ----------
def test_assets_show_found_and_missing(db_path, capsys):
    _init_with_device(db_path)

    assert admin_cli.main(["assets", "show", "10.0.0.5"]) == 0
    asset = json.loads(capsys.readouterr().out)
    # Пустой актив всё равно отдаётся со всеми гарантированными ключами.
    assert "inventory_number" in asset

    assert admin_cli.main(["assets", "show", "нет-такого-хоста"]) == 1
    assert "Устройство не найдено" in capsys.readouterr().out


# ---------- assets edit ----------
def test_assets_edit_missing_target(db_path, capsys):
    _init_with_device(db_path)

    assert admin_cli.main(["assets", "edit", "нет-такого"]) == 1
    assert "Устройство не найдено" in capsys.readouterr().out


def test_assets_edit_without_fields(db_path, capsys):
    _init_with_device(db_path)

    assert admin_cli.main(["assets", "edit", "10.0.0.5"]) == 1
    out = capsys.readouterr().out
    assert "Не указано ни одного поля" in out
    assert "--help" in out


def test_assets_edit_updates_asset(db_path, capsys):
    _init_with_device(db_path)

    code = admin_cli.main(["assets", "edit", "10.0.0.5",
                           "--inventory-number", "INV-1",
                           "--location", "Кабинет 7"])

    assert code == 0
    out = capsys.readouterr().out
    assert "Актив обновлён для устройства: 10.0.0.5" in out
    asset = json.loads(out.split("\n", 1)[1])
    assert asset["inventory_number"] == "INV-1"
    assert asset["location"] == "Кабинет 7"

    # Значения действительно сохранены в БД.
    assert admin_cli.main(["assets", "show", "10.0.0.5"]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["inventory_number"] == "INV-1"


# ---------- assets export ----------
def test_assets_export_csv_default_name(db_path, monkeypatch, tmp_path,
                                        capsys):
    _init_with_device(db_path)
    monkeypatch.chdir(tmp_path)

    assert admin_cli.main(["assets", "export"]) == 0
    assert "Экспорт завершён" in capsys.readouterr().out

    raw = (tmp_path / "assets.csv").read_bytes()
    # CSV пишется с BOM (utf-8-sig) для Excel.
    assert raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    reader = csv.DictReader(text.splitlines())
    rows = list(reader)
    assert rows[0]["ip"] == "10.0.0.5"


def test_assets_export_explicit_output_creates_parents(db_path, tmp_path,
                                                       capsys):
    _init_with_device(db_path)
    target = tmp_path / "deep" / "dir" / "out.csv"

    assert admin_cli.main(["assets", "export", "--output",
                           str(target)]) == 0

    assert target.exists()
    assert "10.0.0.5" in target.read_text(encoding="utf-8-sig")


def test_assets_export_json_default_name(db_path, monkeypatch, tmp_path,
                                         capsys):
    _init_with_device(db_path)
    monkeypatch.chdir(tmp_path)

    assert admin_cli.main(["assets", "export", "--format", "json"]) == 0

    rows = json.loads((tmp_path / "assets.json").read_text(
        encoding="utf-8"))
    assert rows[0]["ip"] == "10.0.0.5"


def test_assets_export_json_explicit_output(db_path, tmp_path, capsys):
    _init_with_device(db_path)
    target = tmp_path / "export.json"

    assert admin_cli.main(["assets", "export", "--format", "json",
                           "--output", str(target),
                           "--search", "10.0"]) == 0

    rows = json.loads(target.read_text(encoding="utf-8"))
    assert len(rows) == 1
    assert rows[0]["primary_mac"] == "AA:BB:CC:DD:EE:FF"


# ================= РАУНД 4: ХВОСТЫ ПОКРЫТИЯ =================
# ===== ROUND-4 COV-TAILS =====
# Запасная ветка main() (строки 486–487): argparse с required=True не
# пропускает неизвестные команды, поэтому парсер подменяется заглушкой.


class _StubParser:
    """Заглушка парсера: заготовленная Namespace и протокол справки."""

    def __init__(self, **namespace):
        self._namespace = SimpleNamespace(**namespace)
        self.help_printed = False

    def parse_args(self, argv=None):
        return self._namespace

    def print_help(self):
        self.help_printed = True


def test_main_unknown_command_prints_help_and_returns_one(monkeypatch):
    """Команда вне db/assets — справка и код возврата 1."""
    stub = _StubParser(command="нет-такой")
    monkeypatch.setattr(admin_cli, "build_parser", lambda: stub)

    assert admin_cli.main(["что-то"]) == 1
    assert stub.help_printed


def test_main_unknown_assets_command_falls_back(monkeypatch):
    """Ветка assets с чужим assets_command доходит до того же хвоста."""
    stub = _StubParser(command="assets", assets_command="purge")
    monkeypatch.setattr(admin_cli, "build_parser", lambda: stub)

    assert admin_cli.main(["assets", "purge"]) == 1
    assert stub.help_printed
