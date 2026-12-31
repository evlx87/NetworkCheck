#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты жизненного цикла активов (пункт 5.4 плана развития).

Покрытие: миграция v6 → v7 (purchase_price, warranty_until,
decommission_reason в assets) с сохранением данных и откатом при
сбое; валидация дат и цены в assets.set_asset; CRUD с новыми
полями; инвентаризационный отчёт «куплено/списано за период»
(границы периода включительно); CLI-команды ``assets edit`` /
``assets inventory``; контракт ``GET /api/assets/inventory``.

БД — настоящая SQLite в ``tmp_path``; рабочая база не затрагивается.
"""

import json
import sqlite3

import pytest

from ncheck import admin_cli, assets, db


# ---------- фикстуры ----------

@pytest.fixture
def conn(tmp_path):
    """Свежая клиентская БД с актуальной схемой."""
    path = str(tmp_path / "lifecycle.db")
    db.init_db(path)
    connection = db.get_connection(path)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def _add_device(conn, ip="10.0.0.5", hostname="pc-1"):
    last_seen = "2026-12-01T00:00:00+00:00"
    cursor = conn.execute(
        """
        INSERT INTO devices (uid, primary_mac, current_ip, hostname,
                             friendly_name, status, first_seen, last_seen)
        VALUES (?, 'AA:BB:CC:DD:EE:FF', ?, ?, '', 'online', ?, ?)
        """,
        (f"ip:{ip}", ip, hostname, last_seen, last_seen),
    )
    conn.commit()
    return cursor.lastrowid


# ---------- миграция v6 → v7 ----------

def _build_v6_db(path):
    """База уровня v6: миграции v1–v6, живые данные.

    Версия зафиксирована: последующие пункты плана развития добавляют
    собственные миграции, и динамическое «SCHEMA_VERSION - 1»
    перестало бы означать v6.
    """
    connection = sqlite3.connect(path)
    try:
        for _version, sql in db.MIGRATIONS[:6]:
            connection.executescript(sql)
        connection.execute(
            "INSERT INTO devices (uid, hostname)"
            " VALUES ('mac:AA:BB:CC:DD:EE:FF', 'old-host')"
        )
        connection.execute(
            "INSERT INTO assets (device_id, inventory_number,"
            " purchase_date, writeoff_date)"
            " VALUES (1, 'INV-1', '2020-01-15', '2026-06-01')"
        )
        connection.execute("PRAGMA user_version = 6")
        connection.commit()
    finally:
        connection.close()


def test_migration_v6_to_v7_keeps_asset_data(tmp_path):
    path = str(tmp_path / "v6.db")
    _build_v6_db(path)

    applied = db.init_db(path)

    # Из v6 применяются все миграции выше v6 (v7 — жизненный цикл
    # активов; далее — последующие пункты плана развития).
    assert applied == [
        version for version, _ in db.MIGRATIONS if version > 6
    ]
    connection = db.get_connection(path)
    try:
        row = connection.execute(
            "SELECT inventory_number, purchase_date, writeoff_date,"
            " purchase_price, warranty_until, decommission_reason"
            " FROM assets WHERE device_id = 1"
        ).fetchone()
        # Данные v6 сохранены; новые колонки — значения по умолчанию.
        assert row["inventory_number"] == "INV-1"
        assert row["purchase_date"] == "2020-01-15"
        assert row["writeoff_date"] == "2026-06-01"
        assert row["purchase_price"] is None
        assert row["warranty_until"] == ""
        assert row["decommission_reason"] == ""
    finally:
        connection.close()


def test_failed_v7_migration_rolls_back(tmp_path, monkeypatch):
    path = str(tmp_path / "broken.db")
    _build_v6_db(path)
    # Версия зафиксирована (v7 — жизненный цикл активов): последующие
    # пункты плана развития добавляют собственные миграции, поэтому
    # «последняя миграция» уже не обязана быть v7. Динамическое значение
    # сломало бы симуляцию отката: реальная v7 в цепочке уже добавила
    # purchase_price, и битый SQL упал бы на duplicate column, который
    # глотает идемпотентный повтор ALTER.
    asset_version = 7
    broken_sql = (
        "ALTER TABLE assets ADD COLUMN purchase_price REAL;\n"
        "INSERT INTO missing_table (x) VALUES (1);"
    )
    monkeypatch.setattr(
        db, "MIGRATIONS",
        db.MIGRATIONS[:asset_version - 1] + ((asset_version, broken_sql),),
    )

    with pytest.raises(sqlite3.OperationalError):
        db.init_db(path)

    connection = db.get_connection(path)
    try:
        # Версия не продвинулась, данные целы, ALTER откачен.
        assert db.current_schema_version(connection) == asset_version - 1
        row = connection.execute(
            "SELECT inventory_number FROM assets WHERE device_id = 1"
        ).fetchone()
        assert row["inventory_number"] == "INV-1"
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(assets)")
        }
        assert "purchase_price" not in columns
    finally:
        connection.close()


# ---------- валидация полей жизненного цикла ----------

@pytest.mark.parametrize("field,value", [
    ("purchase_date", "15.01.2020"),
    ("purchase_date", "2020-13-01"),
    ("purchase_date", "2020-01-32"),
    ("warranty_until", "завтра"),
    ("writeoff_date", "01.06.2026"),
])
def test_set_asset_rejects_broken_dates(conn, field, value):
    device_id = _add_device(conn)

    with pytest.raises(ValueError) as excinfo:
        assets.set_asset(conn, device_id, {field: value})

    assert field in str(excinfo.value)


@pytest.mark.parametrize("value", ["-100", "-0.01", "abc", "1,5"])
def test_set_asset_rejects_bad_price(conn, value):
    device_id = _add_device(conn)

    with pytest.raises(ValueError) as excinfo:
        assets.set_asset(conn, device_id, {"purchase_price": value})

    assert "purchase_price" in str(excinfo.value)


# ---------- CRUD с новыми полями ----------

def test_set_and_get_asset_lifecycle_fields(conn):
    device_id = _add_device(conn)

    assets.set_asset(conn, device_id, {
        "purchase_date": "2024-03-01",
        "purchase_price": "1500.50",
        "warranty_until": "2027-03-01",
        "decommission_reason": "гарантийный случай",
    })

    row = assets.get_asset(conn, device_id)
    assert row["purchase_date"] == "2024-03-01"
    assert row["purchase_price"] == pytest.approx(1500.5)
    assert row["warranty_until"] == "2027-03-01"
    assert row["decommission_reason"] == "гарантийный случай"

    # Пустая строка очищает цену (NULL в REAL-колонке).
    assets.set_asset(conn, device_id, {"purchase_price": ""})
    row = assets.get_asset(conn, device_id)
    assert row["purchase_price"] is None


def test_list_assets_returns_lifecycle_fields(conn):
    device_id = _add_device(conn, ip="10.0.0.7")
    assets.set_asset(conn, device_id, {
        "purchase_price": "100",
        "warranty_until": "2028-01-01",
        "decommission_reason": "износ",
    })

    rows = {row["id"]: row for row in assets.list_assets(conn)}
    row = rows[device_id]
    assert row["purchase_price"] == pytest.approx(100)
    assert row["warranty_until"] == "2028-01-01"
    assert row["decommission_reason"] == "износ"


# ---------- инвентаризационный отчёт ----------

def _seed_lifecycle(conn, ip, purchase_date="", writeoff_date=""):
    device_id = _add_device(conn, ip=ip)
    assets.set_asset(conn, device_id, {
        "purchase_date": purchase_date,
        "writeoff_date": writeoff_date,
    })
    return device_id


def test_inventory_report_purchased_period_inclusive(conn):
    first = _seed_lifecycle(conn, "10.0.0.1", purchase_date="2024-01-01")
    last = _seed_lifecycle(conn, "10.0.0.2", purchase_date="2026-12-31")
    _seed_lifecycle(conn, "10.0.0.3", purchase_date="2023-12-31")
    _seed_lifecycle(conn, "10.0.0.4", purchase_date="2027-01-01")
    _seed_lifecycle(conn, "10.0.0.5")  # без даты закупки

    items, total = assets.inventory_report(
        conn, kind="purchased",
        date_from="2024-01-01", date_to="2026-12-31",
    )

    # Границы периода включительно: from ≤ дата ≤ to.
    assert total == 2
    assert [item["id"] for item in items] == [first, last]


def test_inventory_report_decommissioned_by_writeoff_date(conn):
    written = _seed_lifecycle(conn, "10.0.0.6", writeoff_date="2026-06-15")
    _seed_lifecycle(conn, "10.0.0.7", writeoff_date="2025-06-15")
    _seed_lifecycle(conn, "10.0.0.8", purchase_date="2026-06-15")

    items, total = assets.inventory_report(
        conn, kind="decommissioned",
        date_from="2026-01-01", date_to="2026-12-31",
    )

    assert total == 1
    assert [item["id"] for item in items] == [written]


def test_inventory_report_without_bounds(conn):
    _seed_lifecycle(conn, "10.0.0.9", purchase_date="2020-05-05")
    _seed_lifecycle(conn, "10.0.0.10")

    items, total = assets.inventory_report(conn, kind="purchased")

    assert total == 1
    assert len(items) == 1


def test_inventory_report_pagination_and_total(conn):
    for index in range(5):
        _seed_lifecycle(
            conn, f"10.0.1.{index}",
            purchase_date=f"2024-01-0{index + 1}",
        )

    items, total = assets.inventory_report(
        conn, kind="purchased", limit=2, offset=2)

    assert total == 5
    assert len(items) == 2


@pytest.mark.parametrize("kwargs", [
    {"kind": "sold"},
    {"kind": "purchased", "date_from": "2024-13-01"},
    {"kind": "purchased", "date_to": "01.01.2024"},
])
def test_inventory_report_rejects_bad_args(conn, kwargs):
    with pytest.raises(ValueError):
        assets.inventory_report(conn, **kwargs)


# ---------- CLI ----------

@pytest.fixture
def db_path(monkeypatch, tmp_path):
    path = tmp_path / "admin-lifecycle.db"
    monkeypatch.setattr(db, "get_db_path", lambda arg=None: path)
    return path


def _init_cli_db(db_path):
    assert db.init_db() is not None
    conn = db.get_connection(db_path)
    try:
        cursor = conn.execute(
            "INSERT INTO devices (uid, current_ip, hostname, primary_mac,"
            " status, last_seen)"
            " VALUES ('ip:10.0.0.5', '10.0.0.5', 'pc-1',"
            " 'AA:BB:CC:DD:EE:FF', 'online', '2026-01-01T00:00:00')"
        )
        conn.commit()
        assets.set_asset(conn, cursor.lastrowid, {
            "purchase_date": "2026-05-05",
            "purchase_price": "2500",
        })
    finally:
        conn.close()


def test_cli_assets_inventory_json(db_path, capsys):
    _init_cli_db(db_path)

    code = admin_cli.main([
        "assets", "inventory", "--kind", "purchased",
        "--from", "2026-01-01", "--to", "2026-12-31",
        "--format", "json",
    ])

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 1
    assert payload["items"][0]["ip"] == "10.0.0.5"
    assert payload["items"][0]["purchase_price"] == pytest.approx(2500)


def test_cli_assets_inventory_table(db_path, capsys):
    _init_cli_db(db_path)

    code = admin_cli.main(["assets", "inventory", "--kind", "purchased"])

    assert code == 0
    out = capsys.readouterr().out
    assert "10.0.0.5" in out
    assert "Всего за период: 1" in out


def test_cli_assets_inventory_bad_date_returns_one(db_path, capsys):
    _init_cli_db(db_path)

    code = admin_cli.main(["assets", "inventory", "--from", "2026-13-01"])

    assert code == 1
    assert "[!]" in capsys.readouterr().out


def test_cli_assets_edit_lifecycle_fields(db_path, capsys):
    _init_cli_db(db_path)

    code = admin_cli.main([
        "assets", "edit", "10.0.0.5",
        "--purchase-price", "3000",
        "--warranty-until", "2028-01-01",
        "--decommission-reason", "срок службы",
    ])

    assert code == 0
    assert "3000" in capsys.readouterr().out


def test_cli_assets_edit_bad_price_returns_one(db_path, capsys):
    _init_cli_db(db_path)

    code = admin_cli.main([
        "assets", "edit", "10.0.0.5", "--purchase-price", "-5",
    ])

    assert code == 1
    assert "[!]" in capsys.readouterr().out


# ---------- API: GET /api/assets/inventory ----------

def _seed_api_asset(db_path, ip, purchase_date="", writeoff_date=""):
    conn = db.get_connection(db_path)
    try:
        cursor = conn.execute(
            "INSERT INTO devices (uid, current_ip, hostname, status,"
            " last_seen)"
            " VALUES (?, ?, ?, 'online', '2026-01-01T00:00:00')",
            (f"ip:{ip}", ip, f"pc-{ip}"),
        )
        assets.set_asset(conn, cursor.lastrowid, {
            "purchase_date": purchase_date,
            "writeoff_date": writeoff_date,
        })
    finally:
        conn.close()


def test_assets_inventory_endpoint_contract(api_client, tmp_db_path):
    _seed_api_asset(tmp_db_path, "10.0.0.5", purchase_date="2026-05-05")

    resp = api_client.get(
        "/api/assets/inventory?kind=purchased"
        "&from=2026-01-01&to=2026-12-31"
    )

    assert resp.status_code == 200
    data = resp.get_json()
    assert set(data) == {"items", "total", "limit", "offset"}
    assert data["total"] == 1
    assert data["items"][0]["ip"] == "10.0.0.5"


def test_assets_inventory_endpoint_decommissioned(api_client, tmp_db_path):
    _seed_api_asset(tmp_db_path, "10.0.0.6", writeoff_date="2026-06-06")

    resp = api_client.get(
        "/api/assets/inventory?kind=decommissioned&from=2026-01-01"
    )

    assert resp.status_code == 200
    assert resp.get_json()["total"] == 1


def test_assets_inventory_endpoint_viewer_can_read(viewer_client,
                                                    tmp_db_path):
    _seed_api_asset(tmp_db_path, "10.0.0.7", purchase_date="2026-05-05")

    resp = viewer_client.get("/api/assets/inventory")

    assert resp.status_code == 200


def test_assets_inventory_endpoint_anon_denied(anon_client):
    resp = anon_client.get("/api/assets/inventory")
    assert resp.status_code == 401


def test_assets_inventory_endpoint_bad_params(api_client):
    assert api_client.get(
        "/api/assets/inventory?kind=sold").status_code == 400
    assert api_client.get(
        "/api/assets/inventory?from=2026-13-01").status_code == 400
    assert api_client.get(
        "/api/assets/inventory?limit=0").status_code == 400
