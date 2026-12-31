#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Индикатор полноты карточки устройств (план развития, п. 2.7).

Честный ответ на вопросы «насколько заполнена карточка устройства?» и
«что ещё нужно заполнять вручную или агентом?»: каждое поле карточки
имеет источник заполнения (сканер / агент / вручную) и признак
заполненности. Модуль не работает с БД — оперирует значениями, которые
извлекает вызывающая сторона (``ncheck/server/store.py``).
"""

# Поля карточки: (ключ, метка для UI, источник). Всего 12 (пункт 2.7).
# Источники: "scanner" — зонды сканера и OUI-определение, "agent" —
# инвентарь агента, "manual" — заполняется администратором вручную.
CARD_FIELDS = (
    ("mac", "MAC-адрес", "scanner"),
    ("ip", "IP-адрес", "scanner"),
    ("hostname", "Hostname", "scanner"),
    ("friendly_name", "Понятное имя", "manual"),
    ("manufacturer", "Производитель", "scanner"),
    ("device_type", "Тип устройства", "scanner"),
    ("model", "Модель", "scanner"),
    ("os", "ОС", "scanner"),
    ("open_ports", "Открытые порты", "scanner"),
    ("ssh_keys", "SSH host keys", "scanner"),
    ("certificate", "TLS-сертификат", "scanner"),
    ("agent_inventory", "Инвентарь агента", "agent"),
)

CARD_FIELD_COUNT = len(CARD_FIELDS)
FIELD_LABELS = {key: label for key, label, _ in CARD_FIELDS}
FIELD_SOURCES = {key: source for key, _, source in CARD_FIELDS}
SOURCE_LABELS = {"scanner": "сканер", "agent": "агент", "manual": "вручную"}

# Пустые JSON-представления: agents.latest_inventory_json и подобные.
_EMPTY_JSON = ("", "[]", "{}", "null")


def is_filled(value):
    """Признак заполненности поля карточки.

    Считается заполненным: непустая строка (не ``''``/``'[]'``/``'{}'``/
    ``'null'``), непустой список/кортеж/словарь/множество, ``True`` и
    ненулевое число. ``None``, ``False``, ``0`` и пустые структуры —
    не заполнено.
    """
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip() not in _EMPTY_JSON
    if isinstance(value, (list, tuple, dict, set)):
        return len(value) > 0
    if isinstance(value, (int, float)):
        return value != 0
    return bool(value)


def device_completeness(values):
    """Полнота одной карточки: {filled, total, missing, fields}.

    ``values`` — словарь значений полей CARD_FIELDS; отсутствие ключа
    трактуется как «не заполнено». ``fields`` — булев признак по каждому
    полю (для подсветки в UI), ``missing`` — ключи пробелов,
    ``missing_labels`` — их метки для UI.
    """
    fields = {}
    missing = []
    for key, _label, _source in CARD_FIELDS:
        filled = is_filled(values.get(key))
        fields[key] = filled
        if not filled:
            missing.append(key)
    return {
        "filled": CARD_FIELD_COUNT - len(missing),
        "total": CARD_FIELD_COUNT,
        "missing": missing,
        "missing_labels": [FIELD_LABELS[key] for key in missing],
        "fields": fields,
    }


def completeness_from_row(row):
    """Значения полей карточки из строки запроса устройств (store.py).

    Ожидаются ключи ``ip``, ``mac``, ``hostname``, ``friendly_name``,
    ``manufacturer``, ``device_type``, ``model``, ``os``, ``open_ports``
    и флаги обогащения ``has_ssh_keys``, ``has_certificate``,
    ``has_agent_inventory`` (EXISTS-подзапросы SQL).
    """
    return {
        "mac": row.get("mac"),
        "ip": row.get("ip"),
        "hostname": row.get("hostname"),
        "friendly_name": row.get("friendly_name"),
        "manufacturer": row.get("manufacturer"),
        "device_type": row.get("device_type"),
        "model": row.get("model"),
        "os": row.get("os"),
        "open_ports": row.get("open_ports") or [],
        "ssh_keys": row.get("has_ssh_keys"),
        "certificate": row.get("has_certificate"),
        "agent_inventory": row.get("has_agent_inventory"),
    }


def network_gaps(devices, worst_limit=20):
    """Отчёт «пробелы обогащения» по сети (пункт 2.7).

    ``devices`` — список словарей с ключами ``id``, ``ip``, ``hostname``,
    ``friendly_name`` и заранее вычисленным ``completeness``
    (``device_completeness``). Возвращает: ``devices_total``, заполненность
    каждого поля карточки (с источником), ``avg_filled`` (среднее число
    заполненных полей на устройство) и ``worst`` — устройства с наименьшей
    полнотой (не более ``worst_limit``, сортировка по возрастанию
    заполненности).
    """
    total = len(devices)
    counters = {key: 0 for key, _label, _source in CARD_FIELDS}
    filled_sum = 0
    worst = []
    for device in devices:
        comp = device.get("completeness") or device_completeness({})
        filled_sum += comp["filled"]
        for key, filled in comp["fields"].items():
            if filled:
                counters[key] += 1
        worst.append({
            "id": device.get("id"),
            "ip": device.get("ip") or "",
            "hostname": device.get("hostname") or "",
            "friendly_name": device.get("friendly_name") or "",
            "filled": comp["filled"],
            "missing": comp["missing"],
            "missing_labels": comp["missing_labels"],
        })
    fields = []
    for key, label, source in CARD_FIELDS:
        filled = counters[key]
        fields.append({
            "key": key,
            "label": label,
            "source": source,
            "source_label": SOURCE_LABELS[source],
            "filled": filled,
            "total": total,
            "pct": round(100.0 * filled / total, 1) if total else 0.0,
        })
    worst.sort(key=lambda item: (item["filled"], item["ip"]))
    return {
        "devices_total": total,
        "fields": fields,
        "avg_filled": round(filled_sum / total, 1) if total else 0.0,
        "worst": worst[:worst_limit],
    }
