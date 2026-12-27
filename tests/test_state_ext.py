#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты legacy-хелперов состояния (``ncheck/state.py``).

Скан-путь давно работает на SQLite (ncheck/db.py); эти функции — миграция
и обратная совместимость с JSON-реестром/историей. Тесты изолированы
в ``tmp_path`` и не трогают рабочий реестр или историю.
"""

import json

import pytest

from ncheck import state
from ncheck.config import STATUS_OFFLINE, STATUS_OCCUPIED


def _patch_settings_get(monkeypatch, mapping):
    """settings.get: известные ключи — из mapping, остальные — оригинал."""
    original = state.settings.get

    def fake_get(dotted, default=None):
        if dotted in mapping:
            return mapping[dotted]
        return original(dotted, default)

    monkeypatch.setattr(state.settings, "get", fake_get)


# ---------- Реестр: load/save ----------
def test_load_known_devices_default_path_from_settings(monkeypatch, tmp_path):
    known_file = tmp_path / "known.json"
    known_file.write_text(json.dumps({
        "10.0.0.1": {"hostname": "router"},
        "10.0.0.2": "не словарь",
    }), encoding="utf-8")
    _patch_settings_get(monkeypatch,
                        {"storage.known_devices_file": str(known_file)})

    result = state.load_known_devices()

    # Записи-не-словари отбрасываются: реестр — это {ip: entry}.
    assert result == {"10.0.0.1": {"hostname": "router"}}


def test_load_known_devices_broken_json_returns_empty(tmp_path):
    known_file = tmp_path / "known.json"
    known_file.write_text("{сломанный json", encoding="utf-8")

    assert state.load_known_devices(str(known_file)) == {}


def test_save_known_devices_default_path_from_settings(monkeypatch, tmp_path):
    known_file = tmp_path / "known.json"
    _patch_settings_get(monkeypatch,
                        {"storage.known_devices_file": str(known_file)})

    state.save_known_devices({"10.0.0.1": {"hostname": "router"}})

    data = json.loads(known_file.read_text(encoding="utf-8"))
    assert data["10.0.0.1"]["hostname"] == "router"


# ---------- Очистка по ретенции ----------
def test_cleanup_known_devices_keeps_non_dict_and_drops_stale():
    known = {
        "10.0.0.1": "не словарь",  # не-словари не трогаем
        "10.0.0.2": {"hostname": "старое", "last_seen": "2020-01-01T00:00:00"},
        "10.0.0.3": {"hostname": "новое", "last_seen": "2999-01-01T00:00:00"},
    }

    result = state.cleanup_known_devices(known, retention_days=90)

    assert "10.0.0.1" in result
    assert "10.0.0.2" not in result
    assert "10.0.0.3" in result


def test_cleanup_known_devices_keeps_unreadable_last_seen():
    known = {"10.0.0.1": {"hostname": "х", "last_seen": "мусор"}}

    result = state.cleanup_known_devices(known, retention_days=90)

    # Консервативно: нечитаемую дату не удаляем.
    assert result == known


# ---------- История: чтение ----------
def test_load_previous_snapshot_default_path_from_settings(monkeypatch,
                                                           tmp_path):
    history_file = tmp_path / "history.json"
    history_file.write_text(json.dumps([
        {"timestamp": "t1", "devices": []},
        {"timestamp": "t2", "devices": []},
    ]), encoding="utf-8")
    _patch_settings_get(monkeypatch, {"storage.history_file": str(history_file)})

    assert state.load_previous_snapshot()["timestamp"] == "t2"


def test_load_previous_snapshot_missing_file(tmp_path):
    assert state.load_previous_snapshot(str(tmp_path / "absent.json")) is None


def test_load_previous_snapshot_single_dict_format(tmp_path):
    history_file = tmp_path / "history.json"
    history_file.write_text(
        json.dumps({"timestamp": "t1"}), encoding="utf-8")

    assert state.load_previous_snapshot(str(history_file)) == {"timestamp": "t1"}


def test_load_previous_snapshot_broken_file(tmp_path):
    history_file = tmp_path / "history.json"
    history_file.write_text("{сломанный", encoding="utf-8")

    assert state.load_previous_snapshot(str(history_file)) is None


def test_load_full_history_default_path_and_broken(monkeypatch, tmp_path):
    history_file = tmp_path / "history.json"
    _patch_settings_get(monkeypatch, {"storage.history_file": str(history_file)})

    # Файла нет -> пустой список.
    assert state.load_full_history() == []

    history_file.write_text("[1, 2]", encoding="utf-8")
    assert state.load_full_history() == [1, 2]

    history_file.write_text("{сломанный", encoding="utf-8")
    assert state.load_full_history() == []


# ---------- История: запись ----------
def test_save_snapshot_default_path_appends(monkeypatch, tmp_path):
    history_file = tmp_path / "history.json"
    _patch_settings_get(monkeypatch, {"storage.history_file": str(history_file)})

    state.save_snapshot({"timestamp": "t1"})
    state.save_snapshot({"timestamp": "t2"})

    history = json.loads(history_file.read_text(encoding="utf-8"))
    assert [snap["timestamp"] for snap in history] == ["t1", "t2"]


def test_save_snapshot_converts_dict_history_to_list(tmp_path):
    history_file = tmp_path / "history.json"
    history_file.write_text(
        json.dumps({"timestamp": "старый"}), encoding="utf-8")

    state.save_snapshot({"timestamp": "новый"}, str(history_file))

    history = json.loads(history_file.read_text(encoding="utf-8"))
    assert [snap["timestamp"] for snap in history] == ["старый", "новый"]


def test_save_snapshot_broken_history_starts_fresh(tmp_path):
    history_file = tmp_path / "history.json"
    history_file.write_text("{сломанный", encoding="utf-8")

    state.save_snapshot({"timestamp": "новый"}, str(history_file))

    history = json.loads(history_file.read_text(encoding="utf-8"))
    assert history == [{"timestamp": "новый"}]


def test_save_snapshot_max_entries_caps_history(tmp_path):
    history_file = tmp_path / "history.json"

    state.save_snapshot({"timestamp": "t1"}, str(history_file), max_entries=1)
    state.save_snapshot({"timestamp": "t2"}, str(history_file), max_entries=1)

    history = json.loads(history_file.read_text(encoding="utf-8"))
    assert [snap["timestamp"] for snap in history] == ["t2"]


def test_save_snapshot_zero_max_entries_empties_history(tmp_path):
    history_file = tmp_path / "history.json"
    state.save_snapshot({"timestamp": "t1"}, str(history_file))

    state.save_snapshot({"timestamp": "t2"}, str(history_file), max_entries=0)

    history = json.loads(history_file.read_text(encoding="utf-8"))
    assert history == []


def test_save_snapshot_negative_max_entries_raises(tmp_path):
    with pytest.raises(ValueError):
        state.save_snapshot({"timestamp": "t1"},
                            str(tmp_path / "h.json"), max_entries=-1)


# ---------- Статистика по IP ----------
def test_ip_history_stats_skips_other_ips_and_offline():
    history = [
        {"timestamp": "t1", "devices": [
            {"ip": "10.0.0.1", "status": STATUS_OFFLINE, "macs": []},
            {"ip": "10.0.0.2", "status": STATUS_OCCUPIED,
             "macs": ["BB"], "hostname": "другой"},
        ]},
        {"timestamp": "t2", "devices": [
            {"ip": "10.0.0.1", "status": STATUS_OCCUPIED,
             "macs": ["AA", "BB"], "hostname": "host",
             "friendly_name": "friendly", "conflict": True},
        ]},
    ]

    stats = state.ip_history_stats("10.0.0.1", history)

    # t1 — IP был offline (не считается), 10.0.0.2 — другой IP.
    assert stats["appeared"] == 1
    assert stats["first_seen"] == "t2"
    assert stats["last_seen"] == "t2"
    assert stats["macs_seen"] == ["AA", "BB"]
    assert stats["hostnames_seen"] == ["friendly", "host"]
    assert stats["conflict_count"] == 1


def test_ip_history_stats_empty_history():
    stats = state.ip_history_stats("10.0.0.1", [])

    assert stats["appeared"] == 0
    assert stats["first_seen"] is None
    assert stats["last_seen"] is None
    assert stats["macs_seen"] == []
    assert stats["hostnames_seen"] == []
    assert stats["conflict_count"] == 0
