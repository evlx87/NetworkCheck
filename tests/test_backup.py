#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты резервного копирования БД (направление 3, п. 3.3).

Ядро — ``ncheck/backup.py`` (копия через SQLite backup API,
``PRAGMA integrity_check`` до и после, ротация ``keep``); планировщик
— ``BackupScheduler`` (``ncheck/server/scheduler.py``); CLI —
``ncheck db backup`` (``ncheck/admin_cli.py``). БД — настоящие SQLite
во ``tmp_path``, время и конфигурация изолированы.
"""

import sqlite3
import time

import pytest

from ncheck import admin_cli, backup as backup_mod, db, settings
from ncheck.server import scheduler as scheduler_mod


def _wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


@pytest.fixture
def real_db(tmp_path, monkeypatch):
    """Настоящая БД со схемой и данными; storage.database — во tmp_path."""
    path = tmp_path / "ncheck.db"
    monkeypatch.setattr(db, "get_db_path", lambda arg=None: path)
    conn = db.get_connection(path)
    try:
        conn.execute("CREATE TABLE probe (id INTEGER PRIMARY KEY, v TEXT)")
        conn.execute("INSERT INTO probe (v) VALUES ('данные-до-копии')")
        conn.commit()
    finally:
        conn.close()
    return path


# ================= ЯДРО: ncheck/backup.py =================
def test_make_backup_creates_copy_with_timestamp_name(real_db, tmp_path):
    target = backup_mod.make_backup(backup_dir=str(tmp_path / "bk"))

    assert target is not None
    assert target.parent == tmp_path / "bk"
    assert target.name.startswith("ncheck-") and target.name.endswith(".db")
    # Копия — валидная SQLite с теми же данными.
    conn = sqlite3.connect(str(target))
    try:
        row = conn.execute("SELECT v FROM probe").fetchone()
    finally:
        conn.close()
    assert row == ("данные-до-копии",)


def test_make_backup_default_dir_is_backups_next_to_db(real_db, tmp_path):
    target = backup_mod.make_backup()

    assert target is not None
    assert target.parent == tmp_path / "backups"


def test_make_backup_missing_db_returns_none(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(
        db, "get_db_path", lambda arg=None: tmp_path / "absent.db")

    with caplog.at_level("WARNING"):
        assert backup_mod.make_backup() is None

    assert "отсутствует" in caplog.text


def test_make_backup_broken_source_skips_copy(real_db, tmp_path, caplog):
    # Битый файл: не SQLite вовсе — integrity_check до копии не пройден.
    real_db.write_bytes(b"not a database at all" * 10)

    with caplog.at_level("WARNING"):
        target = backup_mod.make_backup(backup_dir=str(tmp_path / "bk"))

    assert target is None
    assert not (tmp_path / "bk").exists() or not list(
        (tmp_path / "bk").glob("ncheck-*.db"))
    assert "integrity_check" in caplog.text


def test_make_backup_broken_copy_is_removed(real_db, tmp_path, monkeypatch,
                                            caplog):
    # Integrity до копии — ok, после — провал: копия должна быть удалена.
    results = iter([True, False])
    monkeypatch.setattr(
        backup_mod, "_integrity_ok", lambda conn: next(results))

    with caplog.at_level("ERROR"):
        target = backup_mod.make_backup(backup_dir=str(tmp_path / "bk"))

    assert target is None
    assert not list((tmp_path / "bk").glob("ncheck-*.db"))
    assert "копия удалена" in caplog.text


def test_make_backup_integrity_disabled_skips_checks(real_db, tmp_path,
                                                     monkeypatch):
    def broken_check(conn):
        raise AssertionError("integrity_check не должен вызываться")

    monkeypatch.setattr(backup_mod, "_integrity_ok", broken_check)

    target = backup_mod.make_backup(
        backup_dir=str(tmp_path / "bk"), integrity_check=False)

    assert target is not None and target.exists()


def test_rotate_backups_keeps_latest(real_db, tmp_path):
    directory = tmp_path / "bk"
    directory.mkdir()
    # Пять «старых» копий с различающимися timestamp в имени.
    for i in range(5):
        (directory / f"ncheck-2020010{i + 1}-000000.db").write_bytes(b"x")

    removed = backup_mod.rotate_backups(directory, keep=2)

    assert len(removed) == 3
    remaining = sorted(p.name for p in directory.glob("ncheck-*.db"))
    assert remaining == ["ncheck-20200104-000000.db",
                         "ncheck-20200105-000000.db"]


def test_rotate_backups_zero_keep_does_not_delete_everything(real_db,
                                                             tmp_path):
    directory = tmp_path / "bk"
    directory.mkdir()
    (directory / "ncheck-20200101-000000.db").write_bytes(b"x")

    assert backup_mod.rotate_backups(directory, keep=0) == []
    assert list(directory.glob("ncheck-*.db"))  # копия цела


def test_make_backup_rotates_to_keep(real_db, tmp_path):
    directory = tmp_path / "bk"

    for _ in range(3):
        target = backup_mod.make_backup(
            backup_dir=str(directory), keep=2)
        assert target is not None

    copies = sorted(directory.glob("ncheck-*.db"))
    assert len(copies) == 2
    assert copies[-1].name >= copies[0].name


def test_make_backup_error_does_not_raise(real_db, tmp_path):
    # Сбой внутри (каталог копий занят файлом) — функция логирует
    # и возвращает None, не падая.
    blocker = tmp_path / "bk"
    blocker.write_text("не каталог", encoding="utf-8")

    assert backup_mod.make_backup(backup_dir=str(blocker)) is None


def test_list_backups_sorted_and_empty(real_db, tmp_path):
    directory = tmp_path / "bk"

    assert backup_mod.list_backups(backup_dir=str(directory)) == []

    directory.mkdir()
    (directory / "ncheck-20200102-000000.db").write_bytes(b"x")
    (directory / "ncheck-20200101-000000.db").write_bytes(b"x")
    (directory / "random.txt").write_bytes(b"x")  # не копия — игнорируется

    names = [p.name for p in backup_mod.list_backups(backup_dir=str(directory))]
    assert names == ["ncheck-20200101-000000.db", "ncheck-20200102-000000.db"]


# ================= КОНФИГУРАЦИЯ =================
def test_backup_defaults_in_config():
    assert settings.DEFAULT_CONFIG["backup"]["enabled"] is False
    assert settings.DEFAULT_CONFIG["backup"]["interval_hours"] == 24
    assert settings.DEFAULT_CONFIG["backup"]["keep"] == 7
    assert settings.DEFAULT_CONFIG["backup"]["dir"] == ""
    assert settings.DEFAULT_CONFIG["backup"]["integrity_check"] is True


# ================= ПЛАНИРОВЩИК: BackupScheduler =================
def test_backup_scheduler_zero_interval_rejected():
    with pytest.raises(ValueError):
        scheduler_mod.BackupScheduler(0, lambda: None)
    with pytest.raises(ValueError):
        scheduler_mod.BackupScheduler(-5, lambda: None)


def test_backup_scheduler_run_once_success_and_failure():
    calls = []
    sched = scheduler_mod.BackupScheduler(
        3600, lambda: calls.append(1), run_immediately=False)
    assert sched.run_once() is True
    assert len(calls) == 1

    def broken():
        raise RuntimeError("копия упала")

    bad = scheduler_mod.BackupScheduler(3600, broken, run_immediately=False)
    # Ошибка глотается и логируется: поток не должен падать.
    assert bad.run_once() is False


def test_backup_scheduler_run_once_skipped_when_busy():
    sched = scheduler_mod.BackupScheduler(
        3600, lambda: None, run_immediately=False)

    acquired = sched._backup_lock.acquire(blocking=False)
    try:
        assert acquired
        assert sched.run_once() is False
    finally:
        sched._backup_lock.release()


def test_backup_scheduler_run_loop_backs_up_periodically():
    calls = []
    sched = scheduler_mod.BackupScheduler(
        0.01, lambda: calls.append(1), run_immediately=True,
        name="test-backup")
    sched.start()
    try:
        assert _wait_until(lambda: len(calls) >= 2)
    finally:
        sched.stop(timeout=2.0)

    sched.join(timeout=2.0)
    assert not sched.is_alive()


def test_backup_scheduler_default_func_makes_real_copy(real_db, tmp_path):
    # Значение по умолчанию — настоящий make_backup в каталог БД.
    sched = scheduler_mod.BackupScheduler(3600, run_immediately=False)

    assert sched.run_once() is True
    copies = list((tmp_path / "backups").glob("ncheck-*.db"))
    assert len(copies) == 1


def test_backup_scheduler_lease_prevents_duplicates(real_db, tmp_path):
    # Аренда db-backup держится другим владельцем — тик пропускается.
    other = scheduler_mod.BackupScheduler(
        3600, lambda: None, run_immediately=False,
        db_path=str(real_db), lease_owner="other-process")
    assert other._acquire_lease() is True

    calls = []
    sched = scheduler_mod.BackupScheduler(
        3600, lambda: calls.append(1), run_immediately=False,
        db_path=str(real_db), lease_owner="this-process")
    assert sched.run_once() is False
    assert calls == []


# ================= CLI: ncheck db backup =================
def test_cli_db_backup_creates_copy(real_db, tmp_path, capsys):
    assert admin_cli.main(["db", "backup", "--dir", str(tmp_path / "bk")]) == 0

    out = capsys.readouterr().out
    assert "Резервная копия создана" in out
    copies = list((tmp_path / "bk").glob("ncheck-*.db"))
    assert len(copies) == 1


def test_cli_db_backup_missing_db_returns_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        db, "get_db_path", lambda arg=None: tmp_path / "absent.db")

    assert admin_cli.main(["db", "backup"]) == 1
    assert "не создана" in capsys.readouterr().out


def test_cli_db_backup_list(real_db, tmp_path, capsys):
    backup_mod.make_backup(backup_dir=str(tmp_path / "bk"))

    assert admin_cli.main(["db", "backup", "--list",
                           "--dir", str(tmp_path / "bk")]) == 0

    out = capsys.readouterr().out
    assert "Резервные копии (1)" in out
    assert "ncheck-" in out


def test_cli_db_backup_list_empty(real_db, tmp_path, capsys):
    assert admin_cli.main(["db", "backup", "--list",
                           "--dir", str(tmp_path / "empty")]) == 0

    assert "копий нет" in capsys.readouterr().out


def test_cli_db_backup_keep_override(real_db, tmp_path):
    directory = tmp_path / "bk"
    for _ in range(3):
        assert admin_cli.main(
            ["db", "backup", "--dir", str(directory), "--keep", "1"]) == 0

    assert len(list(directory.glob("ncheck-*.db"))) == 1


# ================= ИНТЕГРАЦИЯ С SERVE =================
class _FakeApp:
    def __init__(self):
        self.interrupt = True

    def run(self, **kwargs):
        raise KeyboardInterrupt()


class _FakeBackupScheduler:
    instances = []

    def __init__(self, **kwargs):
        self.started = False
        self.stopped = False
        self.kwargs = kwargs
        _FakeBackupScheduler.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True


def _patch_serve_settings(monkeypatch, tmp_path, **extra):
    from ncheck.server import cli as server_cli

    overrides = {
        "storage.database": str(tmp_path / "server.db"),
        "server.host": "127.0.0.1",
        "server.port": 8020,
        "server.agent_stale_after_seconds": 300,
        "server.auto_scan": False,
        "server.scan_interval_seconds": 3600,
        "server.report_history_limit": 50,
        "scan.enrich_mode": "fast",
        "scan.passive_timeout": 0,
        "scan.ports": "1-1024",
        "scan.nmap_args": "-T4",
    }
    overrides.update(extra)
    real_get = server_cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(server_cli.settings, "get", fake_get)
    return server_cli


def test_serve_starts_backup_scheduler_when_enabled(monkeypatch, tmp_path,
                                                    capsys):
    server_cli = _patch_serve_settings(
        monkeypatch, tmp_path, **{"backup.enabled": True,
                                  "backup.interval_hours": 12,
                                  "backup.keep": 5})
    _FakeBackupScheduler.instances.clear()
    app = _FakeApp()
    monkeypatch.setattr(server_cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(server_cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("скан не нужен"))
    monkeypatch.setattr(server_cli, "BackupScheduler", _FakeBackupScheduler)
    monkeypatch.setattr(server_cli, "_use_waitress", lambda: False)

    assert server_cli.main(["serve", "--host", "127.0.0.1",
                            "--port", "9011"]) == 0

    out = capsys.readouterr().out
    assert "Резервное копирование БД каждые 12 ч" in out
    sched = _FakeBackupScheduler.instances[0]
    assert sched.started and sched.stopped
    assert sched.kwargs["interval_seconds"] == 12 * 3600.0


def test_serve_without_backup_when_disabled(monkeypatch, tmp_path, capsys):
    server_cli = _patch_serve_settings(monkeypatch, tmp_path)
    _FakeBackupScheduler.instances.clear()
    app = _FakeApp()
    monkeypatch.setattr(server_cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(server_cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("скан не нужен"))
    monkeypatch.setattr(server_cli, "BackupScheduler",
                        lambda **kwargs: pytest.fail(
                            "backup выключен — планировщик не создаётся"))
    monkeypatch.setattr(server_cli, "_use_waitress", lambda: False)

    assert server_cli.main(["serve", "--host", "127.0.0.1",
                            "--port", "9012"]) == 0

    out = capsys.readouterr().out
    assert "Резервное копирование" not in out
