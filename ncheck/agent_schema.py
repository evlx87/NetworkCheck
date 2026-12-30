#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Общая схема отчёта агента для клиента и сервера."""

import logging
from datetime import datetime
from ipaddress import IPv4Address

logger = logging.getLogger(__name__)

REPORT_SCHEMA_VERSION = 1

# Направление 6.2 (server-driven конфигурация агентов): границы интервала
# отчётов. Общая константа клиента и сервера: сервер валидирует значение
# при записи (store.set_agent_setting), агент — при применении
# (client._config_interval).
REPORT_INTERVAL_MIN_SECONDS = 10
REPORT_INTERVAL_MAX_SECONDS = 86400


class ReportValidationError(ValueError):
    """Структура отчёта агента не прошла проверку."""


def _valid_iso(value):
    if not isinstance(value, str) or not value.strip():
        return False
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return False
    return True


def _require_string(value, name, max_length=255, required=False):
    if value is None:
        if required:
            raise ReportValidationError(f"Поле {name} обязательно")
        return
    if not isinstance(value, str):
        raise ReportValidationError(f"Поле {name} должно быть строкой")
    if len(value) > max_length:
        raise ReportValidationError(
            f"Поле {name} длиннее {max_length} символов"
        )
    if required and not value.strip():
        raise ReportValidationError(f"Поле {name} не может быть пустым")


def _require_list(value, name, max_items=128):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ReportValidationError(f"Поле {name} должно быть списком")
    if len(value) > max_items:
        raise ReportValidationError(
            f"Поле {name} содержит слишком много элементов"
        )
    return value


def _require_int(value, name, minimum=0):
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReportValidationError(f"Поле {name} должно быть целым числом")
    if value < minimum:
        raise ReportValidationError(
            f"Поле {name} должно быть не меньше {minimum}"
        )


def validate_report_payload(payload):
    """Проверяет отчёт и возвращает его без изменений.

    Допускаются дополнительные поля для совместимости будущих версий.
    """
    try:
        validated = _validate_report_payload(payload)
    except ReportValidationError as exc:
        # Отказ валидации — частая причина «молча» пропавших отчётов:
        # фиксируем в логах и сохраняем поведение (исключение наружу).
        logger.warning("отчёт агента не прошёл проверку схемы: %s", exc)
        raise
    logger.debug("отчёт агента прошёл проверку схемы v%d",
                 REPORT_SCHEMA_VERSION)
    return validated


def _validate_report_payload(payload):
    if not isinstance(payload, dict):
        raise ReportValidationError("Отчёт должен быть JSON-объектом")
    version = payload.get("schema_version")
    if isinstance(version, bool) or version != REPORT_SCHEMA_VERSION:
        raise ReportValidationError(
            f"Поддерживается только schema_version={REPORT_SCHEMA_VERSION}"
        )
    if not _valid_iso(payload.get("collected_at")):
        raise ReportValidationError(
            "Поле collected_at должно быть ISO-датой и временем"
        )

    inventory = payload.get("inventory")
    if not isinstance(inventory, dict):
        raise ReportValidationError("Поле inventory должно быть объектом")

    _require_string(inventory.get("hostname"), "inventory.hostname",
                    required=True)
    for key in ("fqdn", "domain", "os_family", "os_name", "os_version",
                "kernel", "architecture", "manufacturer", "model", "os",
                "hardware_id", "cpu_model", "primary_ip"):
        _require_string(inventory.get(key), f"inventory.{key}", max_length=512)
    for key in ("cpu_logical_count", "memory_total_bytes", "uptime_seconds"):
        _require_int(inventory.get(key), f"inventory.{key}")
    if "part_of_domain" in inventory and not isinstance(
            inventory.get("part_of_domain"), bool):
        raise ReportValidationError(
            "Поле inventory.part_of_domain должно быть логическим"
        )

    primary_ip = inventory.get("primary_ip")
    if primary_ip:
        try:
            IPv4Address(primary_ip)
        except ValueError as exc:
            raise ReportValidationError(
                "Поле inventory.primary_ip должно быть IPv4-адресом"
            ) from exc

    macs = _require_list(inventory.get("macs"), "inventory.macs")
    _require_string(None, "inventory.macs")
    for mac in macs:
        _require_string(mac, "inventory.macs[]", max_length=32)

    interfaces = _require_list(inventory.get("network_interfaces"),
                               "inventory.network_interfaces")
    for iface in interfaces:
        if not isinstance(iface, dict):
            raise ReportValidationError(
                "Элемент network_interfaces должен быть объектом"
            )
        _require_string(iface.get("name"), "network_interfaces[].name")
        _require_string(iface.get("mac"), "network_interfaces[].mac",
                        max_length=32)
        for ip in _require_list(iface.get("ips"), "network_interfaces[].ips",
                                max_items=64):
            _require_string(ip, "network_interfaces[].ips[]", max_length=64)

    disks = _require_list(inventory.get("disks"), "inventory.disks")
    for disk in disks:
        if not isinstance(disk, dict):
            raise ReportValidationError(
                "Элемент inventory.disks должен быть объектом"
            )
        _require_string(disk.get("mountpoint"),
                        "inventory.disks[].mountpoint", max_length=64)
        for key in ("total_bytes", "used_bytes", "free_bytes"):
            _require_int(disk.get(key), f"inventory.disks[].{key}")

    return payload
