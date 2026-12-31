#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты прав на файл БД при старте сервера (пункт 4.5 плана развития).

POSIX-логика эмулируется подменой ``os.name`` и записью вызовов
``os.chmod`` через monkeypatch (стиль tests/test_cov_discovery_scanner.py
и tests/test_cli_ext.py): основные тесты детерминированы и на Linux,
и на Windows-ранере. Единственный тест с реальным chmod 0600
пропускается на Windows (skipif).
"""

import logging
import os

import pytest

from ncheck.server import store


class _ChmodRecorder:
    """Записывает вызовы os.chmod вместо реальных изменений прав."""

    def __init__(self):
        self.calls = []

    def __call__(self, path, mode):
        self.calls.append((str(path), mode))

    def modes_for(self, path_str):
        return [mode for p, mode in self.calls if p == path_str]


def _patch_posix(monkeypatch):
    """Эмулирует POSIX-окружение: os.name == "posix" + записи chmod."""
    monkeypatch.setattr(os, "name", "posix")
    recorder = _ChmodRecorder()
    monkeypatch.setattr(os, "chmod", recorder)
    return recorder


# ---------- ensure_db_file_permissions: POSIX ----------

def test_posix_broad_perms_warn_and_chmod_0600(tmp_path, monkeypatch, caplog):
    """Широкие права (0644) → предупреждение + chmod 0600 (пункт 4.5).

    На Windows st_mode нового файла тоже содержит биты группы/остальных
    (0o666/0o444), поэтому ветка «широкие права» детерминирована везде.
    """
    db_file = tmp_path / "ncheck.db"
    db_file.write_bytes(b"")
    os.chmod(str(db_file), 0o644)  # реальная подготовка до подмены chmod
    recorder = _patch_posix(monkeypatch)

    with caplog.at_level(logging.WARNING, logger="ncheck.server.store"):
        assert store.ensure_db_file_permissions(str(db_file)) is True

    assert store._DB_FILE_MODE in recorder.modes_for(str(db_file))
    assert "Чрезмерно широкие права" in caplog.text


def test_posix_missing_file_returns_false(tmp_path, monkeypatch):
    """Файл БД отсутствует → False, без исключений и без chmod."""
    recorder = _patch_posix(monkeypatch)
    missing = tmp_path / "no-dir" / "ncheck.db"

    assert store.ensure_db_file_permissions(str(missing)) is False
    assert recorder.calls == []


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-права 0600 нельзя реально выставить на Windows",
)
def test_posix_already_0600_no_change(tmp_path, monkeypatch, caplog):
    """Права уже 0600 → ни chmod, ни предупреждения."""
    db_file = tmp_path / "ncheck.db"
    db_file.write_bytes(b"")
    os.chmod(str(db_file), 0o600)
    recorder = _patch_posix(monkeypatch)

    with caplog.at_level(logging.WARNING, logger="ncheck.server.store"):
        assert store.ensure_db_file_permissions(str(db_file)) is True

    assert recorder.calls == []
    assert "Чрезмерно широкие права" not in caplog.text


def test_posix_chmod_error_logged_not_raised(tmp_path, monkeypatch, caplog):
    """Ошибка chmod → предупреждение в журнал, без исключения."""
    db_file = tmp_path / "ncheck.db"
    db_file.write_bytes(b"")
    os.chmod(str(db_file), 0o644)
    monkeypatch.setattr(os, "name", "posix")

    def _boom(path, mode):
        raise OSError("эмуляция ошибки chmod")

    monkeypatch.setattr(os, "chmod", _boom)

    with caplog.at_level(logging.WARNING, logger="ncheck.server.store"):
        assert store.ensure_db_file_permissions(str(db_file)) is True

    assert "Не удалось выставить права" in caplog.text


# ---------- ensure_db_file_permissions: Windows ----------

def test_nt_logs_recommendation_without_chmod(tmp_path, monkeypatch, caplog):
    """os.name == "nt" → только info-рекомендация, без chmod (пункт 4.5)."""
    db_file = tmp_path / "ncheck.db"
    db_file.write_bytes(b"")
    monkeypatch.setattr(os, "name", "nt")
    recorder = _ChmodRecorder()
    monkeypatch.setattr(os, "chmod", recorder)

    with caplog.at_level(logging.INFO, logger="ncheck.server.store"):
        assert store.ensure_db_file_permissions(str(db_file)) is False

    assert recorder.calls == []
    assert "ACL" in caplog.text


# ---------- init_server_db: интеграция прав ----------

def test_init_server_db_new_dir_gets_0700_and_file_0600(tmp_path, monkeypatch):
    """Новый каталог БД: 0700 на каталог, 0600 на файл (пункт 4.5)."""
    db_file = tmp_path / "data" / "ncheck.db"
    recorder = _patch_posix(monkeypatch)

    store.init_server_db(str(db_file))

    assert store._DB_FILE_MODE in recorder.modes_for(str(db_file))
    assert store._DB_DIR_MODE in recorder.modes_for(str(tmp_path / "data"))


def test_init_server_db_existing_dir_not_chmodded(tmp_path, monkeypatch):
    """Существующий каталог БД не меняет права (трогали только файл)."""
    db_file = tmp_path / "ncheck.db"
    recorder = _patch_posix(monkeypatch)

    store.init_server_db(str(db_file))

    assert all(p != str(tmp_path) for p, _ in recorder.calls)
    assert store._DB_FILE_MODE in recorder.modes_for(str(db_file))
