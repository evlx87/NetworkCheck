#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Покрытие ncheck/reports.py: ветки ошибок записи и пустые ячейки отчётов.

Только offline-сценарии без сети и subprocess:
  • write_excel_report / write_json_report / write_pdf_report /
    write_html_dashboard — несуществующий каталог: logger.exception + raise;
  • build_pdf_report_bytes — ячейки «Изменений не обнаружено.»,
    «…и ещё N — полный список в XLSX/JSON-отчёте.» (>60 изменений) и
    «Устройств не обнаружено.» (devices=[]);
  • build_html_report_bytes — шаблон дашборда не читается (OSError);
  • _freeips_sheet / _compare_devices_sheet — пустые rows => курсивная
    заметка в ячейке A2 (прямой вызов и roundtrip через bytes-строители).
"""

import io
import logging

import pytest
from openpyxl import Workbook, load_workbook

from ncheck import reports

TS = "2026-12-20T09:00:00+00:00"


def _device(ip, *, mac="", hostname="", status="occupied"):
    """Минимальное устройство снимка (структура как в test_reports_api)."""
    return {
        "ip": ip,
        "macs": [mac] if mac else [],
        "hostname": hostname,
        "friendly_name": "",
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "confidence": None,
        "status": status,
        "conflict": False,
        "online": status in ("occupied", "conflict"),
        "last_seen": "",
    }


def _snapshot(ts, devices):
    """Снимок скана для строителей отчётов."""
    return {
        "timestamp": ts,
        "subnet": "192.168.0.0/24",
        "devices": devices,
        "online_count": sum(
            1 for d in devices if d["status"] in ("occupied", "conflict")
        ),
        "offline_count": sum(1 for d in devices if d["status"] == "offline"),
        "passive_count": 0,
        "total_hosts": 254,
    }


@pytest.fixture
def pdf_cells(monkeypatch):
    """Перехват текстов, переданных напрямую в _ScanReportPDF.cell.

    Ячейки таблиц (table.row().cell) принадлежат объекту Table, а не PDF,
    поэтому перехват не мешает рендерингу — фиксируются только прямые
    вызовы pdf.cell(...), через которые и выводятся специальные подписи.
    """
    captured = []
    original = reports._ScanReportPDF.cell

    def spy(self, *args, **kwargs):
        text = args[2] if len(args) > 2 else kwargs.get("text", "")
        captured.append(str(text))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(reports._ScanReportPDF, "cell", spy)
    return captured


class TestWriteReportErrors:
    """Ветки except записи файлов: logger.exception + повторный raise."""

    def test_write_excel_report_bad_path(self, tmp_path, caplog):
        """Несуществующий каталог: Excel-отчёт не сохранён, ошибка
        залогирована."""
        snapshot = _snapshot(TS, [_device("192.168.0.10",
                                          mac="AA:BB:CC:00:00:01")])
        bad = tmp_path / "no_such_dir" / "report.xlsx"
        caplog.set_level(logging.ERROR, logger="ncheck.reports")
        with pytest.raises(OSError):
            reports.write_excel_report(snapshot, None, str(bad), 0)
        assert "Не удалось сохранить Excel-отчёт" in caplog.text
        assert not bad.exists()

    def test_write_json_report_bad_path(self, tmp_path, caplog):
        """Несуществующий каталог: JSON-отчёт не сохранён, ошибка
        залогирована."""
        snapshot = _snapshot(TS, [_device("192.168.0.10",
                                          mac="AA:BB:CC:00:00:01")])
        bad = tmp_path / "no_such_dir" / "report.json"
        caplog.set_level(logging.ERROR, logger="ncheck.reports")
        with pytest.raises(OSError):
            reports.write_json_report(snapshot, None, str(bad), 0)
        assert "Не удалось сохранить JSON-отчёт" in caplog.text
        assert not bad.exists()

    def test_write_pdf_report_success(self, tmp_path):
        """Успех: файл существует, начинается с %PDF и непустой."""
        snapshot = _snapshot(TS, [_device("192.168.0.10",
                                          mac="AA:BB:CC:00:00:01",
                                          hostname="pc-01")])
        out = tmp_path / "report.pdf"
        reports.write_pdf_report(snapshot, None, str(out), 0)
        body = out.read_bytes()
        assert out.exists()
        assert len(body) > 0
        assert body[:5] == b"%PDF-"

    def test_write_pdf_report_bad_path(self, tmp_path, caplog):
        """Несуществующий каталог: PDF не сохранён, ошибка залогирована."""
        snapshot = _snapshot(TS, [_device("192.168.0.10",
                                          mac="AA:BB:CC:00:00:01")])
        bad = tmp_path / "no_such_dir" / "report.pdf"
        caplog.set_level(logging.ERROR, logger="ncheck.reports")
        with pytest.raises(OSError):
            reports.write_pdf_report(snapshot, None, str(bad), 0)
        assert "Не удалось сохранить PDF-отчёт" in caplog.text
        assert not bad.exists()

    def test_write_html_dashboard_bad_path(self, tmp_path, caplog):
        """Плохой путь: HTML-дашборд не сохранён, ошибка залогирована."""
        snapshot = _snapshot(TS, [_device("192.168.0.10",
                                          mac="AA:BB:CC:00:00:01")])
        bad = tmp_path / "no_such_dir" / "dashboard.html"
        caplog.set_level(logging.ERROR, logger="ncheck.reports")
        with pytest.raises(OSError):
            reports.write_html_dashboard(snapshot, None, str(bad), 0)
        assert "Не удалось сохранить HTML-дашборд" in caplog.text
        assert not bad.exists()


class TestHtmlTemplateError:
    """build_html_report_bytes: шаблон дашборда не читается."""

    def test_template_unreadable_raises_and_logs(self, monkeypatch, caplog):
        """read_text бросает OSError -> logger.exception + raise."""

        class _BrokenTemplate:
            def read_text(self, encoding=None):
                raise OSError("нет доступа к шаблону")

        monkeypatch.setattr(reports, "_DASHBOARD_TEMPLATE_PATH",
                            _BrokenTemplate())
        snapshot = _snapshot(TS, [_device("192.168.0.10",
                                          mac="AA:BB:CC:00:00:01")])
        caplog.set_level(logging.ERROR, logger="ncheck.reports")
        with pytest.raises(OSError):
            reports.build_html_report_bytes(snapshot)
        assert "Шаблон дашборда не читается" in caplog.text


class TestPdfSpecialCells:
    """Специальные подписи build_pdf_report_bytes (перехват pdf.cell)."""

    def test_no_changes_cell(self, pdf_cells):
        """previous без различий -> «Изменений не обнаружено.»."""
        dev = _device("192.168.0.10", mac="AA:BB:CC:00:00:01",
                      hostname="pc-01")
        snapshot = _snapshot(TS, [dev])
        prev = _snapshot("2026-12-19T09:00:00+00:00", [_device(
            "192.168.0.10", mac="AA:BB:CC:00:00:01", hostname="pc-01")])
        assert reports.compute_changes(prev, snapshot) == []
        body = reports.build_pdf_report_bytes(snapshot, previous=prev)
        assert body[:5] == b"%PDF-"
        assert "Изменений не обнаружено." in pdf_cells

    def test_more_than_limit_changes_cell(self, pdf_cells):
        """changes > 60 -> ячейка «…и ещё N — полный список в …»."""
        prev = _snapshot(TS, [])
        devices = [
            _device(f"192.168.0.{i}", mac=f"AA:BB:CC:00:10:{i:02d}")
            for i in range(10, 75)
        ]
        snapshot = _snapshot(TS, devices)
        changes = reports.compute_changes(prev, snapshot)
        assert len(changes) > 60
        body = reports.build_pdf_report_bytes(snapshot, previous=prev)
        assert body[:5] == b"%PDF-"
        expected = (f"…и ещё {len(changes) - 60} — полный список в "
                    "XLSX/JSON-отчёте.")
        assert expected in pdf_cells

    def test_empty_devices_cell(self, pdf_cells):
        """devices=[] -> «Устройств не обнаружено.»."""
        snapshot = _snapshot(TS, [])
        body = reports.build_pdf_report_bytes(snapshot)
        assert body[:5] == b"%PDF-"
        assert "Устройств не обнаружено." in pdf_cells


class TestXlsxEmptySheetNotes:
    """Пустые строки листа XLSX: курсивная заметка в ячейке A2."""

    def test_freeips_sheet_empty_note_direct(self):
        """_freeips_sheet с rows=[] пишет empty_note курсивом в A2."""
        wb = Workbook()
        wb.remove(wb.active)
        ws = reports._freeips_sheet(wb, "Лист", ["Подсеть", "Итого"], [],
                                    "Отчёт пуст")
        cell = ws.cell(row=2, column=1)
        assert cell.value == "Отчёт пуст"
        assert cell.font.italic
        assert ws.freeze_panes == "A2"

    def test_freeips_xlsx_empty_report_roundtrip(self):
        """build_freeips_xlsx_bytes({}) — все три листа с заметками."""
        body = reports.build_freeips_xlsx_bytes({"subnets": []})
        wb = load_workbook(io.BytesIO(body))
        expected = {
            "Сводка": "Отчёт пуст",
            "Свободные блоки": "Свободных блоков нет",
            "Подозрительные": "Подозрительных адресов нет",
        }
        for title, note in expected.items():
            assert wb[title].cell(row=2, column=1).value == note

    def test_compare_devices_sheet_empty_note_direct(self):
        """_compare_devices_sheet с devices=[] -> «Нет записей» курсивом."""
        wb = Workbook()
        wb.remove(wb.active)
        ws = reports._compare_devices_sheet(wb, "Новые в B", [], False)
        cell = ws.cell(row=2, column=1)
        assert cell.value == "Нет записей"
        assert cell.font.italic
        assert ws.freeze_panes == "A2"

    def test_compare_xlsx_empty_groups_roundtrip(self):
        """build_compare_xlsx_bytes с пустыми группами — листы с «Нет
        записей» на всех трёх листах групп."""
        result = {
            "run_a": {"id": 1, "started_at": "2026-12-19T09:00:00+00:00"},
            "run_b": {"id": 2, "started_at": TS},
            "added": [], "removed": [], "changed": [],
        }
        body = reports.build_compare_xlsx_bytes(result)
        wb = load_workbook(io.BytesIO(body))
        for title in ("Новые в B", "Исчезли из B", "Изменились"):
            assert wb[title].cell(row=2, column=1).value == "Нет записей"
