#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты организационной информации об устройствах (``ncheck/assets.py``).

Используют временную SQLite-базу (фикстура ``tmp_path``): рабочая БД
никогда не затрагивается (стратегия тестирования, раздел 4.3).
"""

import sqlite3

import pytest

from ncheck import assets, db


@pytest.fixture
def conn(tmp_path):
    """Свежая клиентская БД со схемой (devices/mac_addresses/assets)."""
    path = str(tmp_path / "assets-test.db")
    db.init_db(path)
    connection = db.get_connection(path)
    # Явный row_factory: тесты не зависят от настроек соединения.
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def _add_device(conn, uid="uid-1", mac="AA:BB:CC:DD:EE:FF", ip="10.0.0.5",
                hostname="host-1", friendly="", status="online",
                last_seen="2026-12-01T00:00:00+00:00"):
    cursor = conn.execute(
        """
        INSERT INTO devices (uid, primary_mac, current_ip, hostname,
                             friendly_name, status, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (uid, mac, ip, hostname, friendly, status, last_seen, last_seen),
    )
    device_id = cursor.lastrowid
    if mac:
        conn.execute(
            "INSERT INTO mac_addresses (device_id, mac, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?)",
            (device_id, mac.upper(), last_seen, last_seen),
        )
    conn.commit()
    return device_id


# ---------- find_device ----------
def test_find_device_empty_target_is_none(conn):
    assert assets.find_device(conn, "") is None
    assert assets.find_device(conn, "   ") is None


def test_find_device_by_id(conn):
    device_id = _add_device(conn)

    row = assets.find_device(conn, str(device_id))

    assert row is not None
    assert row["uid"] == "uid-1"


def test_find_device_by_id_not_found(conn):
    _add_device(conn)

    assert assets.find_device(conn, "9999") is None


def test_find_device_by_mac_normalizes_case_and_dashes(conn):
    _add_device(conn, mac="AA:BB:CC:DD:EE:FF")

    row = assets.find_device(conn, "aa-bb-cc-dd-ee-ff")

    assert row is not None
    assert row["primary_mac"] == "AA:BB:CC:DD:EE:FF"


def test_find_device_by_ip(conn):
    _add_device(conn, ip="10.0.0.5")

    row = assets.find_device(conn, "10.0.0.5")

    assert row is not None
    assert row["current_ip"] == "10.0.0.5"


def test_find_device_by_hostname(conn):
    _add_device(conn, hostname="sklad-pc")

    row = assets.find_device(conn, "sklad-pc")

    assert row is not None
    assert row["hostname"] == "sklad-pc"


def test_find_device_by_friendly_name(conn):
    _add_device(conn, friendly="Бухгалтерия")

    row = assets.find_device(conn, "Бухгалтерия")

    assert row is not None
    assert row["friendly_name"] == "Бухгалтерия"


def test_find_device_unknown_returns_none(conn):
    _add_device(conn)

    assert assets.find_device(conn, "no-such-target") is None


# ---------- get_asset / set_asset ----------
def test_get_asset_without_asset_record(conn):
    device_id = _add_device(conn)

    row = assets.get_asset(conn, device_id)

    assert row is not None
    assert row["ip"] == "10.0.0.5"
    # LEFT JOIN: поля актива нет — значения активa None.
    assert row["inventory_number"] is None


def test_set_asset_rejects_empty_fields(conn):
    device_id = _add_device(conn)

    assert assets.set_asset(conn, device_id, {}) is False
    assert assets.set_asset(conn, device_id, None) is False


def test_set_asset_rejects_unknown_fields(conn):
    device_id = _add_device(conn)

    with pytest.raises(ValueError) as excinfo:
        assets.set_asset(conn, device_id, {"invентарь": "X"})

    assert "Неизвестные поля актива" in str(excinfo.value)

    with pytest.raises(ValueError) as excinfo:
        assets.set_asset(conn, device_id, {"zeta": "1", "alpha": "2"})

    # Поля перечисляются отсортированными.
    assert "alpha, zeta" in str(excinfo.value)


def test_set_asset_creates_and_updates_record(conn):
    device_id = _add_device(conn)

    created = assets.set_asset(
        conn, device_id,
        {"inventory_number": "INV-001", "location": "Кабинет 5",
         "responsible_person": "Иванов И.И."},
    )
    assert created is True

    row = assets.get_asset(conn, device_id)
    assert row["inventory_number"] == "INV-001"
    assert row["location"] == "Кабинет 5"
    assert row["responsible_person"] == "Иванов И.И."
    assert row["asset_updated_at"]

    # Повторное обновление: None очищает поле, остальные меняются.
    assets.set_asset(conn, device_id,
                     {"inventory_number": None, "room": "501"})

    row = assets.get_asset(conn, device_id)
    assert row["inventory_number"] == ""
    assert row["room"] == "501"
    assert row["location"] == "Кабинет 5"


def test_set_asset_clears_with_empty_string(conn):
    device_id = _add_device(conn)
    assets.set_asset(conn, device_id, {"notes": "важное"})
    assets.set_asset(conn, device_id, {"notes": ""})

    row = assets.get_asset(conn, device_id)

    assert row["asset_notes"] == ""


# ---------- list_assets ----------
def test_list_assets_orders_and_filters(conn):
    older = _add_device(conn, uid="uid-old", ip="10.0.0.10",
                        hostname="old-pc", status="offline",
                        last_seen="2026-11-01T00:00:00+00:00")
    newer = _add_device(conn, uid="uid-new", ip="10.0.0.11",
                        hostname="new-pc", status="online",
                        last_seen="2026-12-01T00:00:00+00:00")
    _add_device(conn, uid="uid-noip", ip=None, hostname="",
                last_seen="2026-12-02T00:00:00+00:00")

    assets.set_asset(conn, newer, {"inventory_number": "INV-NEW",
                                   "location": "Этаж 2",
                                   "device_category": "Сервер"})

    rows = assets.list_assets(conn)

    # Устройства с IP первыми, внутри — по убыванию last_seen;
    # устройство без IP — в конце.
    ips = [row["ip"] for row in rows]
    assert ips[:2] == ["10.0.0.11", "10.0.0.10"]
    assert ips[2] is None

    # Поиск по инвентарному номеру.
    assert [row["id"] for row in assets.list_assets(conn, search="INV-NEW")] \
        == [newer]
    # Поиск по hostname (LIKE).
    assert [row["id"] for row in assets.list_assets(conn, search="old-pc")] \
        == [older]
    # Фильтр по статусу.
    assert [row["id"] for row in
            assets.list_assets(conn, status="offline")] == [older]
    # Фильтры актива.
    assert [row["id"] for row in
            assets.list_assets(conn, location="Этаж 2")] == [newer]
    assert [row["id"] for row in
            assets.list_assets(conn, category="Сервер")] == [newer]


def test_list_assets_unregistered(conn):
    with_asset = _add_device(conn, uid="uid-a", ip="10.0.0.20")
    without_asset = _add_device(conn, uid="uid-b", ip="10.0.0.21")
    empty_asset = _add_device(conn, uid="uid-c", ip="10.0.0.22")

    assets.set_asset(conn, with_asset, {"inventory_number": "INV-A"})
    assets.set_asset(conn, empty_asset, {"inventory_number": "   "})

    rows = assets.list_assets(conn, unregistered=True)
    ids = {row["id"] for row in rows}

    assert ids == {without_asset, empty_asset}
    assert with_asset not in ids
