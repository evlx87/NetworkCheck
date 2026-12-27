#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ===== ROUND-4 COV-TAILS =====
"""Расширенные тесты организационной информации (``ncheck/assets.py``).

Раунд 4: фильтр ``responsible`` в ``list_assets`` (строки 284–285) —
единственное актив-поле, которое раньше не проверялось фильтрами.
БД — временная SQLite в ``tmp_path``; рабочая база и сеть не
затрагиваются. Тесты кроссплатформенны.
"""

import sqlite3

import pytest

from ncheck import assets, db


@pytest.fixture
def conn(tmp_path):
    """Свежая клиентская БД со схемой (devices/mac_addresses/assets)."""
    path = str(tmp_path / "assets-ext-test.db")
    db.init_db(path)
    connection = db.get_connection(path)
    # Явный row_factory: тесты не зависят от настроек соединения.
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def _add_device(conn, uid, ip, hostname):
    """Одно устройство с фиксированными полями; возвращает id."""
    last_seen = "2026-12-01T00:00:00+00:00"
    cursor = conn.execute(
        """
        INSERT INTO devices (uid, primary_mac, current_ip, hostname,
                             friendly_name, status, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (uid, "AA:BB:CC:DD:EE:FF", ip, hostname, "", "online",
         last_seen, last_seen),
    )
    conn.commit()
    return cursor.lastrowid


# ---------- list_assets: фильтр responsible ----------
def test_list_assets_filters_by_responsible(conn):
    """Точный фильтр по ответственному находит только своего."""
    ivanov = _add_device(conn, "uid-ivanov", "10.0.0.5", "pc-ivanov")
    petrov = _add_device(conn, "uid-petrov", "10.0.0.6", "pc-petrov")
    assets.set_asset(conn, ivanov, {"responsible_person": "Иванов И.И."})
    assets.set_asset(conn, petrov, {"responsible_person": "Петров П.П."})

    rows = assets.list_assets(conn, responsible="Иванов И.И.")

    assert [row["id"] for row in rows] == [ivanov]


def test_list_assets_responsible_no_match_and_combined(conn):
    """Чужой ответственный и комбинация фильтров дают ожидаемый состав."""
    ivanov = _add_device(conn, "uid-ivanov", "10.0.0.5", "pc-ivanov")
    no_asset = _add_device(conn, "uid-noasset", "10.0.0.7", "pc-free")
    assets.set_asset(conn, ivanov, {"responsible_person": "Иванов И.И."})

    # Несуществующий ответственный — пусто (NULL у актива тоже не подходит).
    assert assets.list_assets(conn, responsible="Сидоров С.С.") == []

    # Фильтры складываются через AND: статус совпадает, ответственный — нет.
    assert assets.list_assets(
        conn, responsible="Сидоров С.С.", status="online") == []

    # Ответственный + подходящий статус — своя строка.
    rows = assets.list_assets(
        conn, responsible="Иванов И.И.", status="online")
    assert [row["id"] for row in rows] == [ivanov]
    # Устройство без записи актива никогда не проходит фильтр.
    assert no_asset not in [row["id"] for row in rows]
