#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты валидации ``ncheck/agent_schema.py``: все ветки отказа.

Валидация отчёта агента (schema_version, collected_at, inventory,
interfaces, disks) — каждая проверка должна реально срабатывать.
"""

import pytest

from ncheck.agent_schema import (
    REPORT_SCHEMA_VERSION,
    ReportValidationError,
    _valid_iso,
    validate_report_payload,
)


def _valid_payload():
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00Z",
        "inventory": {
            "hostname": "pc-01",
            "primary_ip": "10.0.0.5",
            "macs": ["aa:bb:cc:dd:ee:01"],
            "network_interfaces": [
                {"name": "eth0", "mac": "aa:bb:cc:dd:ee:01",
                 "ips": ["10.0.0.5/24"]},
            ],
            "disks": [
                {"mountpoint": "/", "total_bytes": 100, "used_bytes": 50,
                 "free_bytes": 50},
            ],
        },
    }


# ---------- Успешные пути ----------
def test_valid_payload_passes_unchanged():
    payload = _valid_payload()

    assert validate_report_payload(payload) is payload


def test_valid_payload_allows_extra_fields():
    payload = _valid_payload()
    payload["future_field"] = {"любая": "структура"}

    assert validate_report_payload(payload) is payload


def test_valid_payload_minimal_inventory():
    payload = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "collected_at": "2026-01-01T00:00:00",
        "inventory": {"hostname": "минимальный"},
    }

    assert validate_report_payload(payload) is payload


def test_valid_iso_helper():
    assert _valid_iso("2026-01-01T00:00:00Z") is True
    assert _valid_iso("2026-01-01T00:00:00+03:00") is True
    assert _valid_iso("2026-01-01") is True       # дата тоже парсится
    assert _valid_iso("") is False
    assert _valid_iso("   ") is False
    assert _valid_iso(None) is False
    assert _valid_iso(42) is False
    assert _valid_iso("не дата") is False


# ---------- Отказ: контейнер и версия ----------
def test_rejects_non_dict_payload():
    with pytest.raises(ReportValidationError, match="JSON-объектом"):
        validate_report_payload(["не", "объект"])


def test_rejects_wrong_schema_version():
    payload = _valid_payload()
    payload["schema_version"] = REPORT_SCHEMA_VERSION + 1
    with pytest.raises(ReportValidationError, match="schema_version"):
        validate_report_payload(payload)

    # True — не версия (bool — подкласс int).
    payload = _valid_payload()
    payload["schema_version"] = True
    with pytest.raises(ReportValidationError, match="schema_version"):
        validate_report_payload(payload)


def test_rejects_bad_collected_at():
    for bad in (None, "", "   ", 42, "не дата", "2026-13-45T99:99"):
        payload = _valid_payload()
        payload["collected_at"] = bad
        with pytest.raises(ReportValidationError, match="collected_at"):
            validate_report_payload(payload)


def test_rejects_non_dict_inventory():
    payload = _valid_payload()
    payload["inventory"] = []

    with pytest.raises(ReportValidationError, match="inventory"):
        validate_report_payload(payload)


# ---------- Отказ: строки inventory ----------
def test_rejects_non_string_hostname():
    payload = _valid_payload()
    payload["inventory"]["hostname"] = 42

    with pytest.raises(ReportValidationError, match="должно быть строкой"):
        validate_report_payload(payload)


def test_rejects_overlong_hostname():
    payload = _valid_payload()
    payload["inventory"]["hostname"] = "a" * 256

    with pytest.raises(ReportValidationError, match="длиннее"):
        validate_report_payload(payload)


def test_rejects_blank_required_hostname():
    payload = _valid_payload()
    payload["inventory"]["hostname"] = "   "

    with pytest.raises(ReportValidationError, match="не может быть пустым"):
        validate_report_payload(payload)


def test_rejects_non_list_macs():
    payload = _valid_payload()
    payload["inventory"]["macs"] = "aa:bb:cc:dd:ee:01"

    with pytest.raises(ReportValidationError, match="должно быть списком"):
        validate_report_payload(payload)


def test_rejects_too_many_macs():
    payload = _valid_payload()
    payload["inventory"]["macs"] = ["mac"] * 129

    with pytest.raises(ReportValidationError, match="слишком много"):
        validate_report_payload(payload)


# ---------- Отказ: числа inventory ----------
def test_rejects_bool_or_non_int_counts():
    payload = _valid_payload()
    payload["inventory"]["cpu_logical_count"] = True

    with pytest.raises(ReportValidationError, match="целым числом"):
        validate_report_payload(payload)

    payload = _valid_payload()
    payload["inventory"]["uptime_seconds"] = "8"

    with pytest.raises(ReportValidationError, match="целым числом"):
        validate_report_payload(payload)


def test_rejects_negative_uptime():
    payload = _valid_payload()
    payload["inventory"]["uptime_seconds"] = -1

    with pytest.raises(ReportValidationError, match="не меньше"):
        validate_report_payload(payload)


def test_rejects_non_bool_part_of_domain():
    payload = _valid_payload()
    payload["inventory"]["part_of_domain"] = "да"

    with pytest.raises(ReportValidationError, match="part_of_domain"):
        validate_report_payload(payload)


def test_rejects_bad_primary_ip():
    payload = _valid_payload()
    payload["inventory"]["primary_ip"] = "300.1.1.1"

    with pytest.raises(ReportValidationError, match="IPv4"):
        validate_report_payload(payload)


# ---------- Отказ: вложенные списки ----------
def test_rejects_non_dict_interface():
    payload = _valid_payload()
    payload["inventory"]["network_interfaces"] = ["eth0"]

    with pytest.raises(ReportValidationError, match="объектом"):
        validate_report_payload(payload)


def test_rejects_non_dict_disk():
    payload = _valid_payload()
    payload["inventory"]["disks"] = [42]

    with pytest.raises(ReportValidationError, match="объектом"):
        validate_report_payload(payload)
