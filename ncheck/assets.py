#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — активы.

Актив — это организационная информация об устройстве:
инвентарный номер, кабинет, ответственное лицо, категория, статус и т.д.
"""

import logging
import re

from ncheck.db import now_iso

logger = logging.getLogger(__name__)

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

ASSET_FIELDS = [
    "inventory_number",
    "location",
    "room",
    "department",
    "responsible_person",
    "device_category",
    "usage_status",
    "purchase_date",
    "writeoff_date",
    "notes",
]


LIST_FIELDS = [
    "id",
    "ip",
    "primary_mac",
    "hostname",
    "friendly_name",
    "manufacturer",
    "device_type",
    "status",
    "last_seen",
    "inventory_number",
    "location",
    "room",
    "department",
    "responsible_person",
    "device_category",
    "usage_status",
    "purchase_date",
    "writeoff_date",
    "asset_notes",
]


def find_device(conn, target):
    """Ищет устройство по:
    • id;
    • MAC;
    • IP;
    • hostname;
    • friendly_name.
    """
    target = str(target).strip()

    if not target:
        logger.debug("Поиск устройства: пустой запрос — пропущен")
        return None

    # Поиск по id: только ASCII-цифры («²» проходит isdigit(), но не int())
    if target.isascii() and target.isdigit():
        row = conn.execute(
            "SELECT * FROM devices WHERE id = ?",
            (int(target),),
        ).fetchone()
        logger.debug("Поиск устройства по id %s: %s", target,
                     "найден" if row else "не найден")
        return row

    # Поиск по MAC
    mac_candidate = target.upper().replace("-", ":")

    if _MAC_RE.match(mac_candidate):
        row = conn.execute(
            """
            SELECT d.*
            FROM devices d
            JOIN mac_addresses m ON m.device_id = d.id
            WHERE m.mac = ?
            ORDER BY d.last_seen DESC
            LIMIT 1
            """,
            (mac_candidate,),
        ).fetchone()

        if row:
            logger.debug("Поиск устройства по MAC %s: найден (id=%s)",
                         mac_candidate, row["id"])
            return row
        logger.debug("Поиск устройства по MAC %s: совпадений нет",
                     mac_candidate)

    # Поиск по IP
    if _IP_RE.match(target):
        row = conn.execute(
            """
            SELECT *
            FROM devices
            WHERE current_ip = ?
            ORDER BY last_seen DESC
            LIMIT 1
            """,
            (target,),
        ).fetchone()

        if row:
            logger.debug("Поиск устройства по IP %s: найден (id=%s)",
                         target, row["id"])
            return row
        logger.debug("Поиск устройства по IP %s: совпадений нет",
                     target)

    # Поиск по имени хоста или friendly_name
    row = conn.execute(
        """
        SELECT *
        FROM devices
        WHERE hostname = ?
           OR friendly_name = ?
           OR current_ip = ?
        ORDER BY last_seen DESC
        LIMIT 1
        """,
        (target, target, target),
    ).fetchone()
    logger.debug("Поиск устройства по имени %r: %s", target,
                 "найден" if row else "не найден")
    return row


def get_asset(conn, device_id):
    """Возвращает устройство + актив одной записью."""
    row = conn.execute(
        """
        SELECT
            d.id,
            d.uid,
            d.primary_mac,
            d.current_ip AS ip,
            d.hostname,
            d.friendly_name,
            d.manufacturer,
            d.device_type,
            d.model,
            d.os,
            d.confidence,
            d.first_seen,
            d.last_seen,
            d.status,
            d.notes AS device_notes,

            a.inventory_number,
            a.location,
            a.room,
            a.department,
            a.responsible_person,
            a.device_category,
            a.usage_status,
            a.purchase_date,
            a.writeoff_date,
            a.notes AS asset_notes,
            a.updated_at AS asset_updated_at

        FROM devices d
        LEFT JOIN assets a ON a.device_id = d.id
        WHERE d.id = ?
        """,
        (device_id,),
    ).fetchone()
    if row is None:
        logger.debug("Актив: устройство %s в БД не найдено", device_id)
    return row


def set_asset(conn, device_id, fields):
    """Обновляет поля актива.

    Обновляются только те поля, которые переданы.
    Значение "" очищает поле.
    """
    if not fields:
        logger.debug("Актив устройства %s: обновление пропущено (пустой набор полей)", device_id)
        return False

    bad_fields = set(fields) - set(ASSET_FIELDS)

    if bad_fields:
        logger.warning("Актив устройства %s: неизвестные поля: %s",
                       device_id, ", ".join(sorted(bad_fields)))
        raise ValueError(
            f"Неизвестные поля актива: {', '.join(sorted(bad_fields))}"
        )

    # Создаём запись актива, если её ещё нет
    conn.execute(
        """
        INSERT INTO assets (
            device_id,
            updated_at
        )
        VALUES (?, ?)
        ON CONFLICT(device_id)
        DO UPDATE SET
            updated_at = excluded.updated_at
        """,
        (device_id, now_iso()),
    )

    set_parts = []
    params = {}

    for key, value in fields.items():
        set_parts.append(f"{key} = :{key}")
        params[key] = value if value is not None else ""

    params["device_id"] = device_id
    params["updated_at"] = now_iso()

    sql = f"""
        UPDATE assets
        SET
            {", ".join(set_parts)},
            updated_at = :updated_at
        WHERE device_id = :device_id
    """

    conn.execute(sql, params)
    conn.commit()
    logger.info("Актив устройства %s обновлён: поля [%s]", device_id,
                ", ".join(sorted(fields)))

    return True


def list_assets(
    conn,
    search=None,
    status=None,
    location=None,
    responsible=None,
    category=None,
    unregistered=False,
):
    """Возвращает список устройств с активами."""
    sql = """
        SELECT
            d.id,
            d.current_ip AS ip,
            d.primary_mac,
            d.hostname,
            d.friendly_name,
            d.manufacturer,
            d.device_type,
            d.status,
            d.last_seen,

            a.inventory_number,
            a.location,
            a.room,
            a.department,
            a.responsible_person,
            a.device_category,
            a.usage_status,
            a.purchase_date,
            a.writeoff_date,
            a.notes AS asset_notes

        FROM devices d
        LEFT JOIN assets a ON a.device_id = d.id
        WHERE 1 = 1
    """

    params = []

    if search:
        like = f"%{search}%"
        sql += """
            AND (
                d.current_ip LIKE ?
                OR d.hostname LIKE ?
                OR d.friendly_name LIKE ?
                OR d.manufacturer LIKE ?
                OR d.device_type LIKE ?
                OR a.inventory_number LIKE ?
                OR a.responsible_person LIKE ?
                OR a.location LIKE ?
            )
        """
        params.extend([like] * 8)

    if status:
        sql += " AND d.status = ?"
        params.append(status)

    if location:
        sql += " AND a.location = ?"
        params.append(location)

    if responsible:
        sql += " AND a.responsible_person = ?"
        params.append(responsible)

    if category:
        sql += " AND a.device_category = ?"
        params.append(category)

    if unregistered:
        sql += """
            AND (
                a.inventory_number IS NULL
                OR TRIM(a.inventory_number) = ''
            )
        """

    sql += """
        ORDER BY
            CASE WHEN d.current_ip IS NULL THEN 1 ELSE 0 END,
            d.last_seen DESC
    """

    rows = conn.execute(sql, params).fetchall()
    filters = {
        "search": search, "status": status, "location": location,
        "responsible": responsible, "category": category,
        "unregistered": unregistered,
    }
    active_filters = {k: v for k, v in filters.items() if v}
    logger.debug("Список активов: фильтры %s, строк %d",
                 active_filters or "нет", len(rows))
    return rows


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print("ASSET_FIELDS:")
    for field in ASSET_FIELDS:
        print(f"  - {field}")

    print("\nLIST_FIELDS:")
    for field in LIST_FIELDS:
        print(f"  - {field}")

    print("\nМодуль assets.py готов.")
