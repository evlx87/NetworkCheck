#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дополнительное покрытие ``ncheck/server/scan_service.py``.

Сканирование, БД и уведомления полностью мокаются: тесты не делают
сетевых вызовов, не запускают фоновые потоки и не трогают реальную БД.
"""

from types import SimpleNamespace

from ncheck.server import notifications, scan_service


TS = "2026-01-01T00:00:00+00:00"

SETTINGS_VALUES = {
    "scan.subnet": "10.10.0.0/24",
    "scan.enrich_mode": "auto",
    "scan.passive_timeout": 0,
    "scan.ports": "22,80",
    "scan.nmap_args": [],
    "scan.subnets": ["10.10.0.0/24"],
}


def _fake_settings(**extra):
    """Подстановка ``settings`` с фиксированными значениями."""
    values = dict(SETTINGS_VALUES)
    values.update(extra)
    return SimpleNamespace(
        get=lambda dotted, default=None: values[dotted],
        get_scan_subnets=lambda: values["scan.subnets"],
    )


def _install_fakes(monkeypatch, record):
    """Мокает все внешние зависимости run_network_scan."""
    monkeypatch.setattr(scan_service, "settings", _fake_settings())
    snapshot = {"timestamp": TS, "hosts": []}

    def fake_build(subnet, known, **kwargs):
        record["build"] = {"subnet": subnet, "kwargs": kwargs}
        return snapshot, [{"ip": "10.10.0.5"}]

    monkeypatch.setattr(scan_service, "build_snapshot", fake_build)
    monkeypatch.setattr(scan_service, "load_known_devices_from_db",
                        lambda path: [])
    monkeypatch.setattr(scan_service, "cleanup_known_devices",
                        lambda known: known)
    monkeypatch.setattr(scan_service, "load_previous_snapshot_from_db",
                        lambda path: None)
    monkeypatch.setattr(scan_service, "update_known_devices",
                        lambda known, online, ts: list(online))
    monkeypatch.setattr(
        scan_service, "save_snapshot_to_db",
        lambda snap, db_path=None, mode=None:
            record.setdefault("saved", []).append((db_path, mode)),
    )
    return snapshot


def test_run_network_scan_success_with_defaults(monkeypatch, tmp_path):
    """Дефолты из settings, статистика уведомлений, запись отчёта."""
    record = {}
    _install_fakes(monkeypatch, record)
    monkeypatch.setattr(
        notifications, "notify_pending_events",
        lambda db_path: {"events": 2, "delivered": 1, "failed": 1},
    )
    report_writes = []
    monkeypatch.setattr(
        scan_service, "write_excel_report",
        lambda snap, previous, path, known_count: report_writes.append(
            (path, known_count)),
    )
    report_path = tmp_path / "report.xlsx"
    result = scan_service.run_network_scan(
        db_path=str(tmp_path / "scan.db"), report_path=str(report_path),
    )
    # subnet берётся из settings (None -> settings.get("scan.subnet"))
    assert record["build"]["subnet"] == "10.10.0.0/24"
    assert record["build"]["kwargs"]["enrich_mode"] == "auto"
    assert record["saved"] == [(str(tmp_path / "scan.db"), "server_scan")]
    assert report_writes == [(str(report_path), 1)]
    assert result["timestamp"] == TS


def test_notification_failure_does_not_break_scan(monkeypatch, tmp_path):
    """Исключение доставки уведомлений глотается, скан успешен."""
    record = {}
    _install_fakes(monkeypatch, record)

    def boom(db_path):
        raise RuntimeError("уведомления недоступны")

    monkeypatch.setattr(notifications, "notify_pending_events", boom)
    result = scan_service.run_network_scan(db_path=str(tmp_path / "scan.db"))
    assert result["timestamp"] == TS
    assert record["saved"]


def test_zero_notification_stats_no_report(monkeypatch, tmp_path):
    """Нулевая статистика уведомлений и без report_path — тихий путь."""
    record = {}
    _install_fakes(monkeypatch, record)
    monkeypatch.setattr(
        notifications, "notify_pending_events",
        lambda db_path: {"events": 0, "delivered": 0, "failed": 0},
    )
    result = scan_service.run_network_scan(db_path=str(tmp_path / "scan.db"))
    assert result["timestamp"] == TS
    assert record["saved"]


def test_run_network_scans_iterates_subnets(monkeypatch):
    """Каждая подсеть запускает отдельный скан (этап 3.5)."""
    calls = []
    monkeypatch.setattr(
        scan_service, "run_network_scan",
        lambda subnet=None, db_path=None, **kwargs:
            calls.append((subnet, db_path)) or {"subnet": subnet},
    )
    snapshots = scan_service.run_network_scans(
        subnets=["10.0.0.0/24", "10.0.1.0/24"], db_path="db.sqlite"
    )
    assert calls == [("10.0.0.0/24", "db.sqlite"),
                     ("10.0.1.0/24", "db.sqlite")]
    assert [s["subnet"] for s in snapshots] == ["10.0.0.0/24", "10.0.1.0/24"]


def test_run_network_scans_default_subnets_from_settings(monkeypatch):
    """subnets=None — список берётся из settings.get_scan_subnets()."""
    calls = []
    monkeypatch.setattr(scan_service, "settings",
                        _fake_settings(**{"scan.subnets": ["192.0.2.0/24"]}))
    monkeypatch.setattr(
        scan_service, "run_network_scan",
        lambda **kwargs: calls.append(kwargs) or {},
    )
    snapshots = scan_service.run_network_scans(db_path="db.sqlite")
    assert calls[0]["subnet"] == "192.0.2.0/24"
    assert len(snapshots) == 1


def test_report_path_for_subnet_naming():
    """Имя отчёта получает суффикс подсети, пустой путь -> None."""
    assert scan_service.report_path_for_subnet("", "10.0.0.0/24") is None
    assert (
        scan_service.report_path_for_subnet("rep.xlsx", "10.0.0.0/24")
        == "rep_10-0-0-0_24.xlsx"
    )
