#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — активы.

Актив — это организационная информация об устройстве:
инвентарный номер, расположение (здание/стойка/комната),
ответственное лицо, категория, статус и т.д.
"""

import logging
import math
import re
from datetime import date

from ncheck.db import now_iso

logger = logging.getLogger(__name__)

# \Z вместо $: $ в Python также матчит перед хвостовым \n
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\Z")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\Z")

ASSET_FIELDS = [
    "inventory_number",
    "location",
    "building",
    "rack",
    "room",
    "department",
    "responsible_person",
    "device_category",
    "usage_status",
    "purchase_date",
    "writeoff_date",
    "purchase_price",
    "warranty_until",
    "decommission_reason",
    "notes",
]


_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Поля assets с датой: пустое значение означает очистку поля.
_DATE_ASSET_FIELDS = ("purchase_date", "warranty_until", "writeoff_date")


def _validate_iso_date(value, field):
    """Проверяет, что value — пустое или ISO-дата YYYY-MM-DD.

    Пустая строка/None допустимы (очистка поля либо отсутствующая
    граница отчёта). Невалидная дата — ValueError.
    """
    if value is None or str(value).strip() == "":
        return
    text = str(value).strip()
    if not _ISO_DATE_RE.match(text):
        raise ValueError(
            f"Поле {field}: ожидается дата в ISO-формате YYYY-MM-DD,"
            f" получено: {value!r}"
        )
    try:
        date.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"Поле {field}: некорректная дата: {value!r}"
        ) from None


def _normalize_asset_value(key, value):
    """Валидирует поле актива и приводит значение к хранимому виду.

    Даты жизненного цикла — ISO YYYY-MM-DD (пустое значение очищает
    поле); purchase_price — float >= 0 (пустое значение -> NULL);
    остальные поля — строки (None -> пустая строка, как прежде).
    Бросает ValueError при невалидном значении.
    """
    if value is None:
        return None if key == "purchase_price" else ""
    if key in _DATE_ASSET_FIELDS:
        _validate_iso_date(value, key)
        return str(value).strip()
    if key == "purchase_price":
        text = str(value).strip()
        if text == "":
            return None
        try:
            price = float(text)
        except ValueError:
            raise ValueError(
                f"Поле purchase_price: ожидается число,"
                f" получено: {value!r}"
            ) from None
        if not math.isfinite(price) or price < 0:
            raise ValueError(
                "Поле purchase_price: цена должна быть конечной "
                f"неотрицательной, получено: {value!r}"
            )
        return price
    return value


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
    "building",
    "rack",
    "room",
    "department",
    "responsible_person",
    "device_category",
    "usage_status",
    "purchase_date",
    "writeoff_date",
    "purchase_price",
    "warranty_until",
    "decommission_reason",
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
            a.building,
            a.rack,
            a.room,
            a.department,
            a.responsible_person,
            a.device_category,
            a.usage_status,
            a.purchase_date,
            a.writeoff_date,
            a.purchase_price,
            a.warranty_until,
            a.decommission_reason,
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

    # Валидация до записи (пункт 5.4): при ошибке в БД не остаётся
    # полупустой карточки актива.
    normalized = {
        key: _normalize_asset_value(key, value)
        for key, value in fields.items()
    }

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

    for key, value in normalized.items():
        set_parts.append(f"{key} = :{key}")
        params[key] = value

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
            a.building,
            a.rack,
            a.room,
            a.department,
            a.responsible_person,
            a.device_category,
            a.usage_status,
            a.purchase_date,
            a.writeoff_date,
            a.purchase_price,
            a.warranty_until,
            a.decommission_reason,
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
                OR a.building LIKE ?
                OR a.rack LIKE ?
            )
        """
        params.extend([like] * 10)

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


# ---------- Инвентаризационный отчёт (пункт 5.4) ----------

# Виды отчёта: по дате закупки либо по дате списания. Дату списания
# не дублируем: writeoff_date — существующее поле assets.
INVENTORY_KINDS = ("purchased", "decommissioned")
_INVENTORY_DATE_COLUMN = {
    "purchased": "purchase_date",
    "decommissioned": "writeoff_date",
}

_INVENTORY_COLUMNS = (
    "d.id, d.current_ip AS ip, d.hostname, d.friendly_name,"
    " a.inventory_number, a.department, a.responsible_person,"
    " a.building, a.rack,"
    " a.purchase_date, a.purchase_price, a.warranty_until,"
    " a.writeoff_date, a.decommission_reason"
)


def inventory_report(conn, kind="purchased", date_from=None, date_to=None,
                     limit=None, offset=0):
    """Инвентаризационный отчёт «куплено/списано за период».

    kind — "purchased" (по purchase_date) или "decommissioned"
    (по writeoff_date). Границы периода включительно:
    date_from <= дата <= date_to; None/«» — граница не задана.
    Активы с пустой датой в отчёт не попадают. Даты ISO YYYY-MM-DD
    сравниваются как строки — для этого формата лексикографическое
    сравнение равно сравнению дат.

    Бросает ValueError при неизвестном виде отчёта или невалидной
    дате. Возвращает (items, total): items — список словарей
    (с учётом limit/offset), total — полное число строк отчёта.
    """
    if kind not in INVENTORY_KINDS:
        raise ValueError(
            f"Неизвестный вид отчёта: {kind!r}; допустимы:"
            f" {', '.join(INVENTORY_KINDS)}"
        )
    date_from = str(date_from).strip() if date_from is not None else ""
    date_to = str(date_to).strip() if date_to is not None else ""
    _validate_iso_date(date_from, "from")
    _validate_iso_date(date_to, "to")
    column = _INVENTORY_DATE_COLUMN[kind]

    conditions = [
        f"a.{column} IS NOT NULL",
        f"TRIM(a.{column}) != ''",
    ]
    params = []
    if date_from:
        conditions.append(f"a.{column} >= ?")
        params.append(date_from)
    if date_to:
        conditions.append(f"a.{column} <= ?")
        params.append(date_to)
    where_sql = " AND ".join(conditions)

    total = conn.execute(
        "SELECT COUNT(*) FROM devices d"
        " JOIN assets a ON a.device_id = d.id"
        f" WHERE {where_sql}",
        params,
    ).fetchone()[0]

    sql = (
        f"SELECT {_INVENTORY_COLUMNS} FROM devices d"
        " JOIN assets a ON a.device_id = d.id"
        f" WHERE {where_sql}"
        f" ORDER BY a.{column}, d.id"
    )
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
    rows = conn.execute(sql, params).fetchall()
    logger.debug(
        "Инвентаризационный отчёт (%s): период [%s..%s],"
        " строк %d (всего %d)",
        kind, date_from or "-", date_to or "-", len(rows), total,
    )
    return [dict(row) for row in rows], total


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    print("ASSET_FIELDS:")
    for field in ASSET_FIELDS:
        print(f"  - {field}")

    print("\nLIST_FIELDS:")
    for field in LIST_FIELDS:
        print(f"  - {field}")

    print("\nМодуль assets.py готов.")
