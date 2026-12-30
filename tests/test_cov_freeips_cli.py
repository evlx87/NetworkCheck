#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты непокрытых строк ``ncheck/freeips.py`` (раунд покрытия d2).

Покрываются: ошибка «Не заданы подсети» в ``build_report`` (строка 274)
и ветки табличного вывода ``_print_report`` — пропущенная подсеть
(332–333), последний скан (348), отсутствие свободного (350) и его
пустота (353), обрезка списка блоков (364) и подозрительных адресов
(374). Сеть, subprocess и реальная БД не затрагиваются: отчёты
собираются руками, конфигурация подменяется только monkeypatch.
"""

import pytest

from ncheck import freeips, settings


def _make_report(items):
    """Полный report-словарь для ``_print_report``."""
    return {"generated_at": "2026-01-01T12:00:00", "subnets": items}


def _ok_item(**overrides):
    """Элемент отчёта со статусом ok; указанные поля переопределяются."""
    item = {
        "subnet": "10.0.0.0/24",
        "status": "ok",
        "total": 254,
        "occupied": 3,
        freeips.STATUS_SUSPECT: 2,
        freeips.STATUS_RESERVED: 1,
        freeips.STATUS_FREE: 248,
        "busy_pct": 2.4,
        "latest_scan": {"id": 7, "started_at": "2026-01-01T00:00:00"},
        "free_blocks": [
            {"start": "10.0.0.10", "end": "10.0.0.20", "count": 11},
        ],
        "suspect_addresses": [{"ip": "10.0.0.5", "device": "router"}],
    }
    item.update(overrides)
    return item


# ---------- build_report: строка 274 ----------
def test_build_report_raises_when_no_subnets_configured(monkeypatch):
    """Ни --subnet, ни конфигурации: FreeIpError «Не заданы подсети»."""
    monkeypatch.setattr(settings, "get_scan_subnets", lambda: [])

    with pytest.raises(freeips.FreeIpError, match="Не заданы подсети"):
        freeips.build_report(reserved=freeips.ReservedRanges())


# ---------- _print_report ----------
def test_print_report_skipped_subnet(capsys):
    """Пропущенная подсеть печатается строкой «subnet: note» (332–333)."""
    item = {
        "subnet": "2001:db8::/64",
        "status": "skipped",
        "note": "IPv6: активный перебор /64 невыполним",
    }

    freeips._print_report(_make_report([item]))

    out = capsys.readouterr().out
    assert "2001:db8::/64: IPv6: активный перебор /64 невыполним" in out


def test_print_report_latest_scan_and_device_suffix(capsys):
    """Печатаются номер последнего скана и имя suspect-устройства (348)."""
    item = _ok_item(
        latest_scan={"id": 1, "started_at": "2026-01-01T00:00:00"},
        free_blocks=[],
    )

    freeips._print_report(_make_report([item]))

    out = capsys.readouterr().out
    assert "Последний скан: #1, 2026-01-01T00:00:00" in out
    assert "10.0.0.5 [router]" in out


def test_print_report_without_latest_scan(capsys):
    """Без сканов печатается пояснение «весь реестр — suspect» (350)."""
    item = _ok_item(latest_scan=None, free_blocks=[])

    freeips._print_report(_make_report([item]))

    out = capsys.readouterr().out
    assert "Последний скан: отсутствует" in out
    assert "Свободные блоки: нет" in out


def test_print_report_empty_free_blocks(capsys):
    """Пустой список блоков — «Свободные блоки: нет» (353)."""
    item = _ok_item(free_blocks=[])

    freeips._print_report(_make_report([item]))

    out = capsys.readouterr().out
    assert "Свободные блоки: нет" in out
    assert "Свободные блоки (" not in out


def test_print_report_truncates_too_many_blocks(capsys):
    """Блок больше _MAX_BLOCKS_SHOWN — остаток одной строкой (364)."""
    blocks = [
        {"start": f"10.0.{index}.1", "end": f"10.0.{index}.1", "count": 1}
        for index in range(freeips._MAX_BLOCKS_SHOWN + 1)
    ]
    item = _ok_item(free_blocks=blocks, suspect_addresses=[])

    freeips._print_report(_make_report([item]))

    out = capsys.readouterr().out
    assert f"Свободные блоки ({len(blocks)}):" in out
    assert "… и ещё 1 блок(ов) (полный список — --json)" in out


def test_print_report_truncates_too_many_suspects(capsys):
    """Suspect-адресов больше _MAX_SUSPECTS_SHOWN — остаток (374)."""
    suspects = [
        {"ip": f"10.0.2.{index}", "device": ""}
        for index in range(freeips._MAX_SUSPECTS_SHOWN + 1)
    ]
    item = _ok_item(suspect_addresses=suspects)

    freeips._print_report(_make_report([item]))

    out = capsys.readouterr().out
    assert f"Адреса в реестре без подтверждения ({len(suspects)}):" in out
    assert "… и ещё 1 (полный список — --json)" in out
