#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты непокрытых ветвей ``ncheck/reports.py``.

Все ветки compute_changes, листы «Сравнение» и «Инспекция IP»,
круговая диаграмма (Counter/список/усечение/ноль), защита дашборда
от битого шаблона и истории. Excel проверяется перезагрузкой файла.
"""

import json
from collections import Counter

import pytest
from openpyxl import Workbook, load_workbook

from ncheck import reports
from ncheck.config import (
    STATUS_CONFLICT,
    STATUS_FREE,
    STATUS_OFFLINE,
    STATUS_OCCUPIED,
)


def _device(ip, status=STATUS_OCCUPIED, macs=("aa:bb:cc:dd:ee:01",),
            hostname="", friendly_name="", conflict=False,
            open_ports=(), last_seen="2026-01-01T00:00:00",
            passive_only=False):
    return {
        "ip": ip,
        "status": status,
        "macs": list(macs),
        "hostname": hostname,
        "friendly_name": friendly_name,
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "open_ports": [{"port": p, "service": ""} for p in open_ports],
        "banners": {},
        "snmp": {},
        "smb": None,
        "conflict": conflict,
        "online": status in (STATUS_OCCUPIED, STATUS_CONFLICT),
        "passive_only": passive_only,
        "last_seen": last_seen,
    }


def _snapshot(devices, timestamp="2026-01-01T00:00:00",
              subnet="10.0.0.0/24", total_hosts=254):
    online = sum(1 for d in devices
                 if d["status"] in (STATUS_OCCUPIED, STATUS_CONFLICT))
    offline = sum(1 for d in devices if d["status"] == STATUS_OFFLINE)
    return {
        "timestamp": timestamp,
        "subnet": subnet,
        "ip_version": 4,
        "devices": devices,
        "online_count": online,
        "offline_count": offline,
        "passive_count": 0,
        "total_hosts": total_hosts,
    }


# ---------- Сортировка адресов ----------
def test_report_ip_sort_key_families():
    assert reports._report_ip_sort_key("10.0.0.1")[0] == 0
    assert reports._report_ip_sort_key("2001:db8::1")[0] == 1
    # Ни IPv4, ни IPv6 — текст в конец.
    assert reports._report_ip_sort_key("мусор") == (2, "мусор")
    assert reports._report_ip_sort_key(None) == (2, "None")


# ---------- compute_changes: все ветки ----------
def test_changes_new_offline_device_appears_in_registry():
    prev = _snapshot([])
    curr = _snapshot([_device("10.0.0.9", status=STATUS_OFFLINE,
                              last_seen="2025-12-01T00:00:00")])

    changes = reports.compute_changes(prev, curr)

    assert changes == [("10.0.0.9", "Появилось в реестре", "—",
                        "Host: —; не в сети")]


def test_changes_device_returns_to_network():
    prev = _snapshot([_device("10.0.0.1", status=STATUS_OFFLINE,
                              last_seen="2025-12-01T00:00:00")])
    curr = _snapshot([_device("10.0.0.1", hostname="host")])

    changes = reports.compute_changes(prev, curr)

    assert changes[0][1] == "Вернулось в сеть"
    assert "не в сети с 2025-12-01T00:00:00" in changes[0][2]
    assert "host" in changes[0][3]


def test_changes_device_left_network():
    prev = _snapshot([_device("10.0.0.1", hostname="host")])
    curr = _snapshot([_device("10.0.0.1", status=STATUS_OFFLINE)])

    changes = reports.compute_changes(prev, curr)

    assert changes[0][1] == "Ушло из сети"
    assert "не отвечает с" in changes[0][3]


def test_changes_mac_hostname_and_conflict():
    prev = _snapshot([_device("10.0.0.1", macs=("aa",), hostname="старое")])
    curr = _snapshot([_device("10.0.0.1", macs=("bb",),
                              friendly_name="новое", conflict=True)])

    types = [c[1] for c in reports.compute_changes(prev, curr)]

    assert "Изменение MAC" in types
    assert "Изменение имени хоста" in types
    assert "Появился конфликт" in types


def test_changes_conflict_resolved():
    prev = _snapshot([_device("10.0.0.1", macs=("aa", "bb"), conflict=True)])
    curr = _snapshot([_device("10.0.0.1", macs=("aa", "bb"))])

    types = [c[1] for c in reports.compute_changes(prev, curr)]

    assert "Устранён конфликт" in types


def test_changes_ports_added_and_removed():
    prev = _snapshot([_device("10.0.0.1", open_ports=(80, 443))])
    curr = _snapshot([_device("10.0.0.1", open_ports=(443, 8080))])

    changes = [c for c in reports.compute_changes(prev, curr)
               if c[1] == "Изменение портов"]

    assert changes
    assert "открылись: 8080" in changes[0][3]
    assert "закрылись: 80" in changes[0][3]


def test_changes_ports_only_added():
    prev = _snapshot([_device("10.0.0.1", open_ports=(80,))])
    curr = _snapshot([_device("10.0.0.1", open_ports=(80, 443))])

    changes = reports.compute_changes(prev, curr)

    assert changes[0][1] == "Изменение портов"
    assert changes[0][3] == "открылись: 443"


def test_changes_ports_only_removed():
    prev = _snapshot([_device("10.0.0.1", open_ports=(80, 443))])
    curr = _snapshot([_device("10.0.0.1", open_ports=(80,))])

    changes = reports.compute_changes(prev, curr)

    assert changes[0][3] == "закрылись: 443"


# ---------- Лист «Сравнение» ----------
def test_comparison_sheet_with_changes(tmp_path):
    prev = _snapshot([_device("10.0.0.1")], timestamp="t1")
    curr = _snapshot([_device("10.0.0.2")], timestamp="t2")

    wb = Workbook()
    wb.remove(wb.active)
    reports.write_comparison_sheet(wb, prev, curr)

    path = tmp_path / "compare.xlsx"
    wb.save(path)
    sheet = load_workbook(path)["Сравнение"]

    assert sheet["A1"].value == "Сравнение с предыдущим сканированием"
    assert "Предыдущее: t1" in sheet["A2"].value
    assert "Текущее:    t2" in sheet["A3"].value
    # 10.0.0.1 ушло, 10.0.0.2 новое — две строки изменений.
    assert sheet["A6"].value == "10.0.0.1"
    assert sheet["A7"].value == "10.0.0.2"


def test_comparison_sheet_without_changes():
    snap = _snapshot([_device("10.0.0.1")])

    wb = Workbook()
    wb.remove(wb.active)
    reports.write_comparison_sheet(wb, snap, snap)

    assert wb["Сравнение"]["A6"].value == "Изменений не обнаружено"


def test_excel_report_includes_comparison_sheet(tmp_path):
    prev = _snapshot([_device("10.0.0.1")], timestamp="t1")
    curr = _snapshot([_device("10.0.0.1"), _device("10.0.0.2")],
                     timestamp="t2")
    path = tmp_path / "report.xlsx"

    reports.write_excel_report(curr, prev, str(path), known_count=1)

    wb = load_workbook(path)
    assert "Сравнение" in wb.sheetnames


# ---------- Лист «Все IP»: строка конфликта ----------
def test_current_sheet_conflict_row(tmp_path):
    snap = _snapshot([_device("10.0.0.5", macs=("aa", "bb"),
                              conflict=True, status=STATUS_CONFLICT)])

    wb = Workbook()
    wb.remove(wb.active)
    reports.write_current_sheet(wb, snap)

    path = tmp_path / "current.xlsx"
    wb.save(path)
    sheet = load_workbook(path)["Все IP"]

    # 10.0.0.5 — пятый адрес подсети -> строка 6; колонка 21 — примечание.
    assert sheet.cell(row=6, column=1).value == "10.0.0.5"
    assert sheet.cell(row=6, column=2).value == STATUS_CONFLICT
    assert sheet.cell(row=6, column=21).value == "Несколько MAC на один IP"


# ---------- Круговая диаграмма ----------
def test_pie_chart_from_counter_and_list():
    html = reports._svg_pie_chart(Counter({"a": 2, "b": 1}))
    assert "<svg" in html
    assert "a — 2" in html

    # Список пар (не Counter, не dict) — тоже поддерживается.
    html_list = reports._svg_pie_chart([("x", 1), ("y", 2)])
    assert "x — 1" in html_list


def test_pie_chart_truncates_to_max_items():
    counts = Counter({f"t{i}": 1 for i in range(20)})

    html = reports._svg_pie_chart(counts, max_items=5)

    # 4 первых + «прочие» (16 одиночных) = 20.
    assert "прочие — 16" in html


def test_pie_chart_no_data():
    assert (reports._svg_pie_chart(Counter())
            == '<div class="no-data">Нет данных</div>')
    assert (reports._svg_pie_chart(Counter({"a": 0}))
            == '<div class="no-data">Нет данных</div>')


def test_pie_chart_single_slice_full_circle():
    html = reports._svg_pie_chart(Counter({"only": 3}))

    # Полный круг рисуется двумя дугами A ... A ...
    assert html.count("<path") == 1
    assert "A " in html


# ---------- Дашборд ----------
def test_dashboard_payload_survives_broken_history():
    snapshot = _snapshot([_device("10.0.0.1")])
    # Предыдущий снимок без status/macs — compute_changes на нём упадёт.
    broken_prev = {"timestamp": "t0", "devices": [{"ip": "10.0.0.2"}]}

    payload = reports.build_dashboard_payload(
        snapshot, history=[broken_prev])

    # Исключение глотается: события пусты, payload собран.
    assert payload["events"]["total"] == 0
    assert payload["devices"]["total"] == 1
    assert payload["scans"]["total"] == 2


def test_write_html_dashboard_missing_marker_raises(monkeypatch, tmp_path):
    template = tmp_path / "dashboard.html"
    template.write_text("<html>без маркера</html>", encoding="utf-8")
    monkeypatch.setattr(reports, "_DASHBOARD_TEMPLATE_PATH", template)

    snapshot = _snapshot([_device("10.0.0.1")])

    with pytest.raises(RuntimeError, match="маркер"):
        reports.write_html_dashboard(
            snapshot, [], str(tmp_path / "out.html"))


# ---------- Лист «Инспекция IP» ----------
def _inspect_result(ip, *, error=None, online=False, passive_seen=False,
                    in_subnet=True, known_entry=False, conflict=False,
                    macs=("aa:bb:cc:dd:ee:01",), open_ports=()):
    if error:
        return {"ip": ip, "error": error}
    return {
        "ip": ip,
        "profile": {
            "manufacturer": "Zyxel", "device_type": "network_device",
            "model": "Router", "os": "RouterOS", "hostname": "router",
            "friendly_name": "Главный роутер", "confidence": 0.7,
        },
        "history_stats": {
            "appeared": 3, "first_seen": "2026-01-01T00:00:00",
            "last_seen": "2026-02-01T00:00:00",
            "macs_seen": ["aa:bb:cc:dd:ee:01"], "hostnames_seen": ["router"],
            "conflict_count": 1,
        },
        "conflict": conflict,
        "online": online,
        "passive_seen": passive_seen,
        "in_subnet": in_subnet,
        "known_entry": known_entry,
        "macs": list(macs),
        "open_ports": [{"port": p, "service": "http"} for p in open_ports],
    }


def test_inspect_sheet_all_statuses(tmp_path):
    results = [
        _inspect_result("10.0.0.1", error="ICMP не отвечает"),
        _inspect_result("10.0.0.2", conflict=True),
        _inspect_result("10.0.0.3", online=True, open_ports=(80,)),
        _inspect_result("10.0.0.4", passive_seen=True),
        _inspect_result("10.0.0.5", known_entry=True),
        _inspect_result("10.0.0.6"),  # всё ложно -> свободен
    ]

    wb = Workbook()
    wb.remove(wb.active)
    reports.write_inspect_sheet(wb, results)

    path = tmp_path / "inspect.xlsx"
    wb.save(path)
    sheet = load_workbook(path)["Инспекция IP"]

    # Строка ошибки.
    assert sheet["A2"].value == "10.0.0.1"
    assert sheet["B2"].value == "ошибка"
    assert sheet["C2"].value == "ICMP не отвечает"
    # Статусы по приоритету: конфликт > online/passive > known > free.
    assert sheet["B3"].value == STATUS_CONFLICT
    assert sheet["B4"].value == STATUS_OCCUPIED
    assert sheet["B5"].value == STATUS_OCCUPIED
    assert sheet["B6"].value == STATUS_OFFLINE
    assert sheet["B7"].value == STATUS_FREE
    # Колонки истории: appeared/first_seen/в трафике/MAC/conflict_count.
    assert sheet.cell(row=4, column=12).value == "нет"
    assert sheet.cell(row=5, column=12).value == "да"
    assert sheet.cell(row=4, column=14).value == 3
    assert sheet.cell(row=4, column=15).value == "2026-01-01T00:00:00"
    assert sheet.cell(row=7, column=17).value == "aa:bb:cc:dd:ee:01"
    assert sheet.cell(row=7, column=19).value == 1


def test_inspect_sheet_empty_results():
    wb = Workbook()
    wb.remove(wb.active)

    reports.write_inspect_sheet(wb, [])

    sheet = wb["Инспекция IP"]
    assert sheet["A1"].value == "IP-адрес"
    assert sheet.auto_filter.ref == "A1:S1"


# ---------- JSON-отчёт ----------
def test_json_report_includes_changes(tmp_path):
    prev = _snapshot([_device("10.0.0.1")], timestamp="t1")
    curr = _snapshot([_device("10.0.0.2")], timestamp="t2")
    path = tmp_path / "report.json"

    reports.write_json_report(curr, prev, str(path), known_count=2)

    data = json.loads(path.read_text(encoding="utf-8"))

    assert data["summary"]["known_in_registry"] == 2
    assert any(c["type"] == "Новое устройство" for c in data["changes"])
