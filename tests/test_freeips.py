#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты отчёта о свободных IP-адресах (``ncheck/freeips.py``, направление 1).

Проверяются: разбор спецификаторов reserved (адрес/CIDR/диапазон и варианты отказа), честная классификация статусов по данным последнего
скана и реестра, связные блоки свободных адресов, пропуск IPv6 и отказ
для огромных подсетей, CLI (таблица, --json, коды выхода, наслоение
--reserved поверх конфигурации) и диспетчер ``ncheck free-ips``.
БД — временные каталоги; рабочая база и файлы не трогаются.
"""

import json

import pytest

from ncheck import cli, db, freeips, settings
from ncheck.config import STATUS_CONFLICT, STATUS_OCCUPIED
from ncheck.freeips import FreeIpError, ReservedRanges, build_report


@pytest.fixture
def db_file(tmp_path):
    """Инициализированная пустая БД во временном каталоге."""
    path = tmp_path / "ncheck.db"
    db.init_db(db_path=str(path))
    return str(path)


def _seed_device(db_path, ip, name="", status="offline"):
    conn = db.get_connection(str(db_path))
    try:
        conn.execute(
            "INSERT INTO devices (uid, current_ip, hostname, status)"
            " VALUES (?, ?, ?, ?)", (f"uid-{ip}", ip, name, status))
        conn.commit()
    finally:
        conn.close()


def _seed_scan(db_path, subnet, entries,
               started_at="2026-01-01T00:00:00+00:00"):
    conn = db.get_connection(str(db_path))
    try:
        cur = conn.execute(
            "INSERT INTO scan_runs (started_at, subnet, mode)"
            " VALUES (?, ?, ?)", (started_at, subnet, "scan"))
        run_id = int(cur.lastrowid)
        for ip, status in entries:
            conn.execute(
                "INSERT INTO scan_devices (run_id, ip, status)"
                " VALUES (?, ?, ?)", (run_id, ip, status))
        conn.commit()
        return run_id
    finally:
        conn.close()


@pytest.fixture
def cli_env(monkeypatch, tmp_path):
    """Нейтральное окружение cli_main(): временные cwd, конфиг и сброс кэша."""
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        '[storage]\ndatabase = "test.db"\n\n'
        '[scan]\nsubnet = "10.0.0.0/24"\n\n'
        "[free_ips]\nreserved = []\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("NCHECK_CONFIG", str(cfg))
    monkeypatch.chdir(tmp_path)
    settings.reset_settings()
    yield tmp_path
    settings.reset_settings()


# ----------------------------------------------------------------------
# ReservedRanges.parse
# ----------------------------------------------------------------------

def test_parse_reserved_single_cidr_and_range():
    ranges = ReservedRanges.parse([
        "10.0.0.1",          # одиночный адрес
        "10.0.0.8/29",       # CIDR (.8-.15)
        "10.0.1.10-10.0.1.12",  # диапазон
        "",                  # пустые элементы игнорируются
        "   ",
    ])
    assert ranges
    assert ranges.contains("10.0.0.1")
    assert not ranges.contains("10.0.0.2")
    assert ranges.contains("10.0.0.8") and ranges.contains("10.0.0.15")
    assert not ranges.contains("10.0.0.16")
    assert ranges.contains("10.0.1.11")
    assert not ranges.contains("10.0.1.13")


def test_parse_reserved_invalid_specs():
    with pytest.raises(ValueError, match="bogus"):
        ReservedRanges.parse(["bogus"])
    with pytest.raises(ValueError, match="начало диапазона"):
        ReservedRanges.parse(["10.0.0.20-10.0.0.10"])
    with pytest.raises(ValueError, match="семейств"):
        ReservedRanges.parse(["10.0.0.1-2001:db8::1"])
    assert not ReservedRanges.parse([])
    assert not ReservedRanges.parse(None)


# ----------------------------------------------------------------------
# Классификация статусов
# ----------------------------------------------------------------------

def test_report_classification_by_latest_scan_and_registry(db_file):
    # /29: адреса .1-.6 (.0 — сеть, .7 — широковещательный).
    _seed_scan(db_file, "10.0.0.0/29", [
        ("10.0.0.1", STATUS_OCCUPIED),
        ("10.0.0.2", STATUS_CONFLICT),
    ])
    _seed_device(db_file, "10.0.0.3", name="printer-01")
    report = build_report(subnets=["10.0.0.0/29"], db_path=db_file,
                          reserved=["10.0.0.6"])
    item = report["subnets"][0]
    assert item["status"] == "ok"
    assert item["total"] == 6
    assert item["occupied"] == 2      # подтверждены сканом
    assert item["suspect"] == 1       # в реестре, но не в скане
    assert item["reserved"] == 1
    assert item["free"] == 2          # .4 и .5
    assert item["busy_pct"] == pytest.approx(66.7, abs=0.1)
    assert item["latest_scan"]["id"] is not None
    assert item["free_blocks"] == [
        {"start": "10.0.0.4", "end": "10.0.0.5", "count": 2}
    ]
    assert item["suspect_addresses"] == [
        {"ip": "10.0.0.3", "device": "printer-01"}
    ]


def test_report_without_scans_marks_registry_as_suspect(db_file):
    _seed_device(db_file, "10.0.0.1")
    _seed_device(db_file, "10.0.0.2", name="srv-1")
    item = build_report(subnets=["10.0.0.0/29"], db_path=db_file,
                        reserved=[])["subnets"][0]
    assert item["latest_scan"] is None
    assert item["occupied"] == 0
    assert item["suspect"] == 2
    assert item["free"] == 4          # .3-.6 одним блоком
    assert item["free_blocks"] == [
        {"start": "10.0.0.3", "end": "10.0.0.6", "count": 4}
    ]
    assert {entry["ip"] for entry in item["suspect_addresses"]} == {
        "10.0.0.1", "10.0.0.2"
    }


def test_report_fully_reserved_has_no_free(db_file):
    item = build_report(subnets=["10.0.0.0/29"], db_path=db_file,
                        reserved=["10.0.0.0/29"])["subnets"][0]
    assert item["free"] == 0
    assert item["reserved"] == 6
    assert item["busy_pct"] == 100.0
    assert item["free_blocks"] == []


def test_report_blocks_split_by_reserved_odd_addresses(db_file):
    # Резерв .2 и .4 рвут непрерывность: свободны .1 | .3 | .5-.6.
    item = build_report(subnets=["10.0.0.0/29"], db_path=db_file,
                        reserved=["10.0.0.2", "10.0.0.4"])["subnets"][0]
    assert [block["count"] for block in item["free_blocks"]] == [1, 1, 2]
    assert item["free_blocks"][0]["start"] == "10.0.0.1"
    assert item["free_blocks"][2] == {
        "start": "10.0.0.5", "end": "10.0.0.6", "count": 2
    }


def test_report_ipv6_is_skipped_honestly(db_file):
    item = build_report(subnets=["fd00::/64"], db_path=db_file,
                        reserved=[])["subnets"][0]
    assert item["status"] == "skipped"
    assert "IPv6" in item["note"]


def test_report_rejects_huge_subnets(db_file):
    with pytest.raises(FreeIpError, match="крупнее /16"):
        build_report(subnets=["10.0.0.0/8"], db_path=db_file, reserved=[])


def test_report_empty_database_raises(tmp_path):
    fresh = tmp_path / "fresh.db"  # схема не создавалась
    with pytest.raises(FreeIpError, match="не инициализирована"):
        build_report(subnets=["10.0.0.0/24"], db_path=str(fresh),
                     reserved=[])


def test_report_garbage_in_db_does_not_crash(db_file):
    _seed_device(db_file, "not-an-ip")
    _seed_scan(db_file, "10.0.0.0/29", [("also-bogus", STATUS_OCCUPIED)])
    item = build_report(subnets=["10.0.0.0/29"], db_path=db_file,
                        reserved=[])["subnets"][0]
    assert item["total"] == 6
    assert item["occupied"] == 0  # мусор проигнорирован, отчёт жив


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def test_cli_table_output(cli_env, capsys):
    target = cli_env / "test.db"
    db.init_db(db_path=str(target))
    _seed_device(target, "10.0.0.50", name="printer-01")
    code = freeips.cli_main(["free-ips"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Отчёт о свободных IP-адресах" in out
    assert "10.0.0.0/24" in out
    assert "Свободно:" in out
    assert "printer-01" in out


def test_cli_json_file(cli_env, tmp_path):
    target = cli_env / "test.db"
    db.init_db(db_path=str(target))
    code = freeips.cli_main(["free-ips", "--json", "out/report.json"])
    assert code == 0
    data = json.loads((tmp_path / "out" / "report.json").read_text(
        encoding="utf-8"))
    assert len(data["subnets"]) == 1
    assert data["subnets"][0]["subnet"] == "10.0.0.0/24"
    assert data["subnets"][0]["total"] == 254


def test_cli_bad_subnet_returns_one(cli_env, capsys):
    db.init_db(db_path=str(cli_env / "test.db"))
    code = freeips.cli_main(["free-ips", "-s", "bogus"])
    assert code == 1
    assert "Ошибка" in capsys.readouterr().err


def test_cli_too_large_subnet_returns_one(cli_env, capsys):
    db.init_db(db_path=str(cli_env / "test.db"))
    code = freeips.cli_main(["free-ips", "-s", "10.0.0.0/8"])
    assert code == 1
    assert "крупнее /16" in capsys.readouterr().err


def test_cli_reserved_overlay_on_top_of_config(cli_env):
    target = cli_env / "test.db"
    db.init_db(db_path=str(target))
    base_code = freeips.cli_main(
        ["free-ips", "--json", "base.json"])
    overlay_code = freeips.cli_main(
        ["free-ips", "--json", "overlay.json", "--reserved", "10.0.0.254"])
    assert base_code == 0 and overlay_code == 0
    base = json.loads((cli_env / "base.json").read_text(encoding="utf-8"))
    over = json.loads((cli_env / "overlay.json").read_text(encoding="utf-8"))
    b, o = base["subnets"][0], over["subnets"][0]
    assert o["reserved"] == b["reserved"] + 1 == 1
    assert o["free"] == b["free"] - 1
    assert all(block["start"] != "10.0.0.254" for block in o["free_blocks"])


def test_dispatch_free_ips_from_cli_main(monkeypatch):
    # Диспетчер ncheck/cli.py передаёт аргументы в freeips.cli_main.
    seen = {}

    def fake_cli_main(argv):
        seen["argv"] = argv
        return 0

    monkeypatch.setattr(freeips, "cli_main", fake_cli_main)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["free-ips", "-s", "10.0.0.0/24"])
    assert excinfo.value.code == 0
    assert seen["argv"] == ["free-ips", "-s", "10.0.0.0/24"]
