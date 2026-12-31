#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — формирование отчётов.

Содержит:
  • autosize                 — автоширина колонок Excel
  • write_summary_sheet      — лист «Сводка»
  • write_current_sheet      — лист «Все IP»
  • compute_changes          — сравнение двух снимков
  • write_comparison_sheet   — лист «Сравнение»
  • write_stats_sheet        — лист «Статистика»
  • write_excel_report       — главный сборщик Excel-файла
  • write_json_report        — экспорт в JSON
  • build_pdf_report_bytes   — PDF-отчёт (fpdf2 + DejaVu)
  • _svg_pie_chart           — SVG круговая диаграмма
  • write_html_dashboard     — статический HTML из живого шаблона (3.2)
  • rows_to_csv/json/xlsx_bytes — выгрузка из API с фильтрами (3.4)
  • write_inspect_sheet      — лист «Инспекция IP» (для режима --ip)
"""

import csv
import io
import json
import logging
import math
from collections import Counter
from html import escape as html_escape
from ipaddress import IPv4Network, IPv4Address, IPv6Address
from pathlib import Path

from ncheck import __version__

from openpyxl import Workbook
from openpyxl.styles import Font
from openpyxl.utils import get_column_letter

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

from ncheck.config import (
    STATUS_CONFLICT, STATUS_FREE, STATUS_OCCUPIED, STATUS_OFFLINE,
    STATUS_RU,
)
from ncheck.excel_styles import (
    BORDER, CENTER, LEFT,
    FILL_CHANGE, FILL_CONFLICT, FILL_FREE, FILL_HEADER, FILL_OCCUPIED, FILL_OFFLINE,
)
from ncheck.utils import _confidence_str
from ncheck.discovery import format_ports
from ncheck.enrichment import (
    format_banners_for_excel,
    format_snmp_for_excel,
    format_smb_for_excel,
)

logger = logging.getLogger(__name__)


# ---------- Excel: утилиты ----------
def _report_ip_sort_key(ip):
    """Сортировка адресов: сначала IPv4 (численно), затем IPv6, затем текст.

    Нужна для снимков смешанного семейства (этап 3.6): IPv4Address сам по
    себе падает на IPv6-строках.
    """
    try:
        return (0, IPv4Address(ip))
    except (TypeError, ValueError):
        pass
    try:
        return (1, IPv6Address(ip))
    except (TypeError, ValueError):
        return (2, str(ip))


def autosize(ws, min_width=10, max_width=45):
    """Автоширина колонок по содержимому (с потолком max_width)."""
    for col_cells in ws.columns:
        letter = get_column_letter(col_cells[0].column)
        max_len = min_width
        for cell in col_cells:
            if cell.value is not None:
                max_len = max(max_len, len(str(cell.value)))
        ws.column_dimensions[letter].width = min(max_len + 2, max_width)


# ---------- Excel: листы ----------
def write_summary_sheet(wb, snapshot, known_count):
    ws = wb.create_sheet("Сводка")
    ws["A1"] = "Отчёт о сканировании локальной сети"
    ws["A1"].font = Font(bold=True, size=14)
    online  = snapshot["online_count"]
    offline = snapshot["offline_count"]
    total   = snapshot.get("total_hosts")
    # IPv6 (этап 3.6): total_hosts = None — число адресов префикса
    # не имеет смысла, «свободно» не вычисляется.
    total_value = total if isinstance(total, int) else "не оценивается (IPv6)"
    free_value = (total - online - offline) if isinstance(total, int) else "—"
    info = [
        ("Подсеть",                              snapshot["subnet"]),
        ("Дата и время",                         snapshot["timestamp"]),
        ("Всего адресов",                        total_value),
        ("В сети сейчас (занято)",               online),
        ("Из них только в трафике (ARP молчит)", snapshot.get("passive_count", 0)),
        ("Из них конфликтов IP",                 sum(1 for d in snapshot["devices"]
                                                     if d.get("conflict"))),
        ("Не в сети (известны, но молчат)",      offline),
        ("Свободно (никогда не видели)",        free_value),
        ("Всего устройств в реестре",            known_count),
    ]
    for i, (k, v) in enumerate(info, start=3):
        ws.cell(row=i, column=1, value=k).font = Font(bold=True)
        ws.cell(row=i, column=2, value=v)
    ws.column_dimensions["A"].width = 40
    ws.column_dimensions["B"].width = 32
    logger.debug("Лист «Сводка» заполнен: онлайн %d, офлайн %d",
                 online, offline)


def write_current_sheet(wb, snapshot):
    ws = wb.create_sheet("Все IP")
    headers = [
        "IP-адрес", "Статус", "MAC-адрес(а)",
        "Производитель", "Тип устройства", "Модель", "ОС",
        "Имя хоста", "Friendly name", "Уверенность",
        "Открытые порты",
        "HTTP/HTTPS", "TLS", "SSH/FTP/SMTP/VNC",
        "UPnP/SSDP", "TTL", "ОС (по TTL)",
        "SNMP", "SMB",
        "Последний раз в сети", "Примечание",
    ]
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.alignment = CENTER
        cell.border = BORDER

    dev_map = {d["ip"]: d for d in snapshot["devices"]}
    try:
        network = IPv4Network(snapshot["subnet"], strict=False)
        ip_sequence = [str(ip) for ip in network.hosts()]
    except ValueError:
        # IPv6 (этап 3.6): перебор адресов префикса невыполним — строки
        # только по обнаруженным/известным устройствам.
        ip_sequence = sorted(
            (d["ip"] for d in snapshot["devices"]),
            key=_report_ip_sort_key,
        )
    logger.debug("Лист «Все IP»: строк к записи %d", len(ip_sequence))
    row = 2
    for ip_str in ip_sequence:
        dev = dev_map.get(ip_str)

        if dev is None:
            values = [ip_str, STATUS_FREE, "—"] + [""] * 18
            fill = FILL_FREE
        else:
            b = format_banners_for_excel(dev.get("banners") or {})
            snmp_str = format_snmp_for_excel(dev.get("snmp"))
            smb_str  = format_smb_for_excel(dev.get("smb"))
            base = [
                ip_str, dev["status"], ", ".join(dev["macs"]) or "—",
                dev.get("manufacturer")  or "—",
                dev.get("device_type")   or "—",
                dev.get("model")         or "—",
                dev.get("os")            or "—",
                dev.get("hostname")      or "—",
                dev.get("friendly_name") or "—",
                _confidence_str(dev.get("confidence")),
                format_ports(dev.get("open_ports", [])),
                b["http"], b["tls"], b["simple"], b["ssdp"], b["ttl"], b["os_guess"],
                snmp_str, smb_str,
            ]
            if dev["status"] == STATUS_CONFLICT:
                values = base + ["сейчас", "Несколько MAC на один IP"]
                fill = FILL_CONFLICT
            elif dev["status"] == STATUS_OFFLINE:
                values = base + [dev.get("last_seen", ""), "Известен, но не отвечает"]
                fill = FILL_OFFLINE
            else:
                note = "Обнаружен только по трафику" if dev.get("passive_only") else ""
                values = base + ["сейчас", note]
                fill = FILL_OCCUPIED

        for col, v in enumerate(values, 1):
            cell = ws.cell(row=row, column=col, value=v)
            cell.fill = fill
            cell.border = BORDER
            # LEFT для длинных текстовых колонок: MAC, произв-ль, тип, ... порты, баннеры, SNMP, SMB
            cell.alignment = LEFT if col in (
                3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21
            ) else CENTER
        row += 1

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:U{row - 1}"
    autosize(ws, max_width=55)
    logger.debug("Лист «Все IP» готов: записано строк %d", row - 2)


# ---------- Сравнение снимков ----------
def compute_changes(prev, curr):
    """Сравнивает два снимка, возвращает список кортежей:
        (ip, тип_изменения, было, стало)

    Типы: Новое устройство, Ушло из сети, Вернулось в сеть,
          Забыто (устарело), Изменение MAC, Изменение имени хоста,
          Появился конфликт, Устранён конфликт, Изменение портов.
    """
    prev_map = {d["ip"]: d for d in prev.get("devices", [])}
    curr_map = {d["ip"]: d for d in curr.get("devices", [])}
    changes = []
    for ip in sorted(set(prev_map) | set(curr_map), key=_report_ip_sort_key):
        p = prev_map.get(ip)
        c = curr_map.get(ip)
        if p is None:
            macs = ", ".join(c["macs"]) or "—"
            host = c.get("friendly_name") or c.get("hostname") or "—"
            if c["status"] == STATUS_OFFLINE:
                changes.append((ip, "Появилось в реестре", "—",
                                f"Host: {host}; не в сети"))
            else:
                changes.append((ip, "Новое устройство", "—",
                                f"MAC: {macs}; Host: {host}"))
            continue
        if c is None:
            macs = ", ".join(p["macs"]) or "—"
            host = p.get("friendly_name") or p.get("hostname") or "—"
            changes.append((ip, "Забыто (устарело)",
                            f"MAC: {macs}; Host: {host}", "—"))
            continue
        p_status, c_status = p["status"], c["status"]
        if p_status == STATUS_OFFLINE and c_status in (STATUS_OCCUPIED, STATUS_CONFLICT):
            changes.append((ip, "Вернулось в сеть",
                            f"не в сети с {p.get('last_seen', '?')}",
                            f"MAC: {', '.join(c['macs']) or '—'}; "
                            f"Host: {c.get('friendly_name') or c.get('hostname') or '—'}"))
        elif p_status in (STATUS_OCCUPIED, STATUS_CONFLICT) and c_status == STATUS_OFFLINE:
            changes.append((ip, "Ушло из сети",
                            f"MAC: {', '.join(p['macs']) or '—'}; "
                            f"Host: {p.get('friendly_name') or p.get('hostname') or '—'}",
                            f"не отвечает с {c.get('last_seen', '?')}"))
        else:
            if set(p.get("macs", [])) != set(c.get("macs", [])):
                changes.append((ip, "Изменение MAC",
                                ", ".join(p.get("macs", [])) or "—",
                                ", ".join(c.get("macs", [])) or "—"))
            p_host = p.get("friendly_name") or p.get("hostname") or "—"
            c_host = c.get("friendly_name") or c.get("hostname") or "—"
            if p_host != c_host and not (p_host == "—" and c_host == "—"):
                changes.append((ip, "Изменение имени хоста", p_host, c_host))
            if p.get("conflict") != c.get("conflict"):
                typ = "Появился конфликт" if c.get("conflict") else "Устранён конфликт"
                changes.append((ip, typ,
                                ", ".join(p.get("macs", [])) or "—",
                                ", ".join(c.get("macs", [])) or "—"))
            p_ports = {x["port"] for x in p.get("open_ports", []) if isinstance(x, dict)}
            c_ports = {x["port"] for x in c.get("open_ports", []) if isinstance(x, dict)}
            if p_ports != c_ports:
                added   = sorted(c_ports - p_ports)
                removed = sorted(p_ports - c_ports)
                parts = []
                if added:
                    parts.append(f"открылись: {', '.join(map(str, added))}")
                if removed:
                    parts.append(f"закрылись: {', '.join(map(str, removed))}")
                changes.append((ip, "Изменение портов",
                                ", ".join(map(str, sorted(p_ports))) or "—",
                                "; ".join(parts)))
    logger.debug("Сравнение снимков: изменений %d", len(changes))
    return changes


def write_comparison_sheet(wb, prev, curr):
    ws = wb.create_sheet("Сравнение")
    ws["A1"] = "Сравнение с предыдущим сканированием"
    ws["A1"].font = Font(bold=True, size=14)
    ws["A2"] = f"Предыдущее: {prev.get('timestamp', '?')}"
    ws["A3"] = f"Текущее:    {curr['timestamp']}"
    headers = ["IP-адрес", "Тип изменения", "Было", "Стало"]
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=5, column=col, value=h)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.alignment = CENTER
        cell.border = BORDER
    changes = compute_changes(prev, curr)
    logger.debug("Лист «Сравнение»: изменений %d", len(changes))
    if not changes:
        ws.cell(row=6, column=1, value="Изменений не обнаружено").font = Font(italic=True)
    else:
        row = 6
        for ip, typ, old, new in changes:
            for col, v in enumerate([ip, typ, old, new], 1):
                cell = ws.cell(row=row, column=col, value=v)
                cell.fill = FILL_CHANGE
                cell.border = BORDER
                cell.alignment = CENTER if col == 1 else LEFT
            row += 1
    ws.freeze_panes = "A6"
    autosize(ws, max_width=60)


def write_stats_sheet(wb, snapshot):
    """Сводка по типам устройств, производителям, статусам."""
    ws = wb.create_sheet("Статистика")
    devices = snapshot["devices"]

    # --- По типу ---
    ws["A1"] = "По типу устройства"
    ws["A1"].font = Font(bold=True, size=12)
    row = 2
    for col, h in enumerate(("Тип", "Кол-во"), 1):
        cell = ws.cell(row=row, column=col, value=h)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.border = BORDER
        cell.alignment = CENTER
    row += 1
    type_counts = {}
    for d in devices:
        t = d.get("device_type") or "(не определён)"
        type_counts[t] = type_counts.get(t, 0) + 1
    for t, cnt in sorted(type_counts.items(), key=lambda x: -x[1]):
        ws.cell(row=row, column=1, value=t).border = BORDER
        c = ws.cell(row=row, column=2, value=cnt)
        c.border = BORDER
        c.alignment = CENTER
        row += 1

    # --- По производителю ---
    row += 1
    ws.cell(row=row, column=1, value="По производителю").font = Font(bold=True, size=12)
    row += 1
    for col, h in enumerate(("Производитель", "Кол-во"), 1):
        cell = ws.cell(row=row, column=col, value=h)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.border = BORDER
        cell.alignment = CENTER
    row += 1
    mfr_counts = {}
    for d in devices:
        m = d.get("manufacturer") or "(не определён)"
        mfr_counts[m] = mfr_counts.get(m, 0) + 1
    for m, cnt in sorted(mfr_counts.items(), key=lambda x: -x[1]):
        ws.cell(row=row, column=1, value=m).border = BORDER
        c = ws.cell(row=row, column=2, value=cnt)
        c.border = BORDER
        c.alignment = CENTER
        row += 1

    # --- По статусу ---
    row += 1
    ws.cell(row=row, column=1, value="По статусу").font = Font(bold=True, size=12)
    row += 1
    for col, h in enumerate(("Статус", "Кол-во"), 1):
        cell = ws.cell(row=row, column=col, value=h)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.border = BORDER
        cell.alignment = CENTER
    row += 1
    status_counts = {}
    for d in devices:
        s = d.get("status", "?")
        status_counts[s] = status_counts.get(s, 0) + 1
    for s, cnt in sorted(status_counts.items(), key=lambda x: -x[1]):
        ws.cell(row=row, column=1, value=STATUS_RU.get(s, s)).border = BORDER
        c = ws.cell(row=row, column=2, value=cnt)
        c.border = BORDER
        c.alignment = CENTER
        row += 1

    ws.column_dimensions["A"].width = 28
    ws.column_dimensions["B"].width = 12
    logger.debug("Лист «Статистика»: типов %d, производителей %d, статусов %d",
                 len(type_counts), len(mfr_counts), len(status_counts))


def write_subnet_trend_sheet(wb, subnet_trend):
    """Лист «Тренд подсетей» (пункт 1.1): матрица busy% подсетей × месяцы."""
    rows = [r for r in subnet_trend if isinstance(r, dict)]
    ws = wb.create_sheet("Тренд подсетей")
    months = sorted({str(r.get("month")) for r in rows if r.get("month")})
    subnets = sorted({str(r.get("subnet")) for r in rows if r.get("subnet")})
    if not months or not subnets:
        ws.append(["Нет данных трендов занятости подсетей."])
        return
    lookup = {}
    for row in rows:
        month = str(row.get("month") or "")
        subnet = str(row.get("subnet") or "")
        if month and subnet:
            lookup[(month, subnet)] = row.get("busy_pct")
    ws.append(["Месяц"] + subnets)
    for month in months:
        row = [month]
        for subnet in subnets:
            value = lookup.get((month, subnet))
            row.append(
                f"{value:.1f}%" if isinstance(value, (int, float)) else "—"
            )
        ws.append(row)
    autosize(ws)


# План 1.2: потолок строк раздела «Изменения сети» в отчётах.
MAX_CHANGES_ROWS = 100


def _changes_text(item):
    """Человекочитаемое «что изменилось» для записи ленты изменений (1.2)."""
    kind = str(item.get("kind") or "")
    if kind == "field_change":
        field = str(item.get("field") or "поле")
        old = str(item.get("old_value") or "").strip() or "—"
        new = str(item.get("new_value") or "").strip() or "—"
        return f"{field}: {old} → {new}"
    if kind == "agent_registration":
        return str(item.get("details") or "").strip() or "новая регистрация агента"
    return str(item.get("details") or "")


def write_changes_sheet(wb, changes, total=None):
    """Лист «Изменения сети» (пункт 1.2): единая хронология изменений
    инвентаря — события, пополевиные изменения, регистрации агентов."""
    rows = [r for r in (changes or []) if isinstance(r, dict)]
    ws = wb.create_sheet("Изменения сети")
    ws.append(["Время", "Тип", "Устройство", "IP", "Что изменилось"])
    shown = 0
    for item in rows:
        if shown >= MAX_CHANGES_ROWS:
            break
        device = str(item.get("friendly_name") or item.get("hostname") or "")
        ws.append([
            str(item.get("ts") or ""),
            str(item.get("event_type") or ""),
            device,
            str(item.get("ip") or ""),
            _changes_text(item),
        ])
        shown += 1
    if not shown:
        ws.append(["Нет данных."])
    total = len(rows) if total is None else int(total)
    if total > shown:
        ws.append([f"…показаны первые {shown} из {total} изменений."])
    autosize(ws)


def build_excel_report_bytes(snapshot, previous=None, known_count=0,
                            subnet_trend=None, changes=None,
                            changes_total=None):
    """Excel-отчёт как bytes: Сводка + Все IP + [Сравнение] + Статистика +
    [Тренд подсетей] (пункт 1.1) + [Изменения сети] (пункт 1.2)."""
    wb = Workbook()
    wb.remove(wb.active)
    write_summary_sheet(wb, snapshot, known_count)
    write_current_sheet(wb, snapshot)
    if previous:
        write_comparison_sheet(wb, previous, snapshot)
    write_stats_sheet(wb, snapshot)
    if subnet_trend:
        write_subnet_trend_sheet(wb, subnet_trend)
    if changes is not None:
        write_changes_sheet(wb, changes, total=changes_total)
    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def write_excel_report(snapshot, previous, filename, known_count):
    """Главный сборщик Excel-файла: Сводка + Все IP + [Сравнение] + Статистика."""
    logger.info("Формирование Excel-отчёта: %s", filename)
    body = build_excel_report_bytes(snapshot, previous, known_count)
    try:
        with open(filename, "wb") as f:
            f.write(body)
    except Exception:
        logger.exception("Не удалось сохранить Excel-отчёт: %s", filename)
        raise
    logger.info("Excel-отчёт сохранён: %s (%d байт)", filename, len(body))


def build_json_report_bytes(snapshot, previous=None, known_count=0):
    """JSON-отчёт как bytes: summary + devices + changes."""
    total = snapshot.get("total_hosts")
    data = {
        "timestamp": snapshot["timestamp"],
        "subnet": snapshot["subnet"],
        "ip_version": snapshot.get("ip_version", 4),
        "summary": {
            "total_hosts":      total,
            "online":           snapshot["online_count"],
            "offline":          snapshot["offline_count"],
            "passive_only":     snapshot.get("passive_count", 0),
            "free":             (total - snapshot["online_count"]
                                 - snapshot["offline_count"])
                                if isinstance(total, int) else None,
            "conflicts":        sum(1 for d in snapshot["devices"]
                                    if d.get("conflict")),
            "known_in_registry": known_count,
        },
        "devices": snapshot["devices"],
        "changes": [
            {"ip": ip, "type": typ, "old": old, "new": new}
            for ip, typ, old, new in (compute_changes(previous, snapshot)
                                      if previous else [])
        ],
    }
    return json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")


def write_json_report(snapshot, previous, filename, known_count):
    """Экспорт в JSON: summary + devices + changes."""
    logger.info("Формирование JSON-отчёта: %s", filename)
    body = build_json_report_bytes(snapshot, previous, known_count)
    try:
        with open(filename, "wb") as f:
            f.write(body)
    except Exception:
        logger.exception("Не удалось сохранить JSON-отчёт: %s", filename)
        raise
    logger.info("JSON-отчёт сохранён: %s (%d байт)", filename, len(body))


# ---------- PDF-отчёт (fpdf2) ----------
_PDF_FONTS_DIR = Path(__file__).resolve().parent / "fonts"
_PDF_FONT_FAMILY = "DejaVu"
_PDF_STATUS_COLORS = {
    STATUS_OCCUPIED: (4, 120, 87),
    STATUS_CONFLICT: (190, 18, 60),
    STATUS_OFFLINE: (100, 116, 139),
}


class _ScanReportPDF(FPDF):
    """A4 с колонтитулом «NetworkCheck · стр. N/M» на каждой странице."""

    def footer(self):
        self.set_y(-14)
        self.set_font(_PDF_FONT_FAMILY, "", 8)
        self.set_text_color(125, 135, 155)
        self.cell(0, 8, f"NetworkCheck v{__version__} · отчёт по скану · "
                        f"стр. {self.page_no()}/{{nb}}", align="C")


def _pdf_trunc(text, limit=64):
    """Обрезка длинных значений для компактных таблиц PDF."""
    text = str(text or "").strip()
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _pdf_subnet_trend_section(pdf, rows, max_subnets=6):
    """Секция «Тренд занятости подсетей» (пункт 1.1): таблица busy% × месяцы."""
    rows = [r for r in rows if isinstance(r, dict)]
    months = sorted({str(r.get("month")) for r in rows if r.get("month")})
    subnets = sorted({str(r.get("subnet")) for r in rows if r.get("subnet")})
    pdf.ln(3)
    pdf.set_text_color(15, 30, 55)
    pdf.set_font(_PDF_FONT_FAMILY, "B", 12)
    pdf.cell(0, 8, "Тренд занятости подсетей (по месяцам)",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(_PDF_FONT_FAMILY, "", 10)
    pdf.set_text_color(30, 41, 59)
    if not months or not subnets:
        pdf.set_text_color(95, 105, 125)
        pdf.cell(0, 6, "Нет данных.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        return
    shown = subnets[:max_subnets]
    lookup = {}
    for row in rows:
        month = str(row.get("month") or "")
        subnet = str(row.get("subnet") or "")
        if month and subnet:
            lookup[(month, subnet)] = row.get("busy_pct")
    with pdf.table(col_widths=(1.0,) * (len(shown) + 1), line_height=5,
                   padding=1.2,
                   headings_style=FontFace(emphasis="BOLD",
                                           fill_color=(226, 232, 240))) as table:
        head = table.row()
        head.cell("Месяц")
        for subnet in shown:
            head.cell(_pdf_trunc(subnet, 22))
        for month in months[-12:]:
            row = table.row()
            row.cell(month)
            for subnet in shown:
                value = lookup.get((month, subnet))
                row.cell(
                    f"{value:.1f}%"
                    if isinstance(value, (int, float)) else "—"
                )
    if len(subnets) > max_subnets:
        pdf.set_font(_PDF_FONT_FAMILY, "", 9)
        pdf.set_text_color(95, 105, 125)
        pdf.cell(
            0, 6,
            f"…показаны первые {max_subnets} подсетей из {len(subnets)}.",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT,
        )


def _pdf_changes_section(pdf, changes, total=None, max_rows=25):
    """Секция «Изменения сети за период» (пункт 1.2): хронология изменений."""
    rows = [r for r in (changes or []) if isinstance(r, dict)]
    pdf.ln(3)
    pdf.set_text_color(15, 30, 55)
    pdf.set_font(_PDF_FONT_FAMILY, "B", 12)
    pdf.cell(0, 8, "Изменения сети за период",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(_PDF_FONT_FAMILY, "", 10)
    pdf.set_text_color(30, 41, 59)
    if not rows:
        pdf.set_text_color(95, 105, 125)
        pdf.cell(0, 6, "Нет данных.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        return
    shown = rows[:max_rows]
    with pdf.table(col_widths=(2.2, 1.6, 1.0, 3.2), line_height=5,
                   padding=1.2,
                   headings_style=FontFace(emphasis="BOLD",
                                           fill_color=(226, 232, 240))) as table:
        head = table.row()
        head.cell("Время")
        head.cell("Тип")
        head.cell("IP")
        head.cell("Что изменилось")
        for item in shown:
            row = table.row()
            row.cell(_pdf_trunc(str(item.get("ts") or "—"), 24))
            row.cell(_pdf_trunc(str(item.get("event_type") or "—"), 20))
            row.cell(_pdf_trunc(str(item.get("ip") or "—"), 16))
            row.cell(_pdf_trunc(_changes_text(item), 60))
    total = len(rows) if total is None else int(total)
    if total > len(shown):
        pdf.set_font(_PDF_FONT_FAMILY, "", 9)
        pdf.set_text_color(95, 105, 125)
        pdf.cell(
            0, 6,
            f"…показаны первые {len(shown)} из {total} изменений.",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT,
        )


def build_pdf_report_bytes(snapshot, previous=None, known_count=0,
                          subnet_trend=None, changes=None,
                          changes_total=None):
    """PDF-отчёт как bytes: сводка, [сравнение], таблица устройств, тренд
    занятости подсетей (пункт 1.1), [изменения сети за период] (пункт 1.2).

    Кириллица — встроенным DejaVu Sans (ncheck/fonts/, лицензия приложена;
    стандартные шрифты PDF кириллицу не поддерживают). Используют API
    (/api/reports/download?format=pdf) и CLI (``--pdf FILE``); сравнение
    с предыдущим сканом включается автоматически, если он передан.
    """
    pdf = _ScanReportPDF(format="A4")
    pdf.alias_nb_pages()
    pdf.set_margins(14, 14, 14)
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_font(_PDF_FONT_FAMILY, "",
                 str(_PDF_FONTS_DIR / "DejaVuSans.ttf"))
    pdf.add_font(_PDF_FONT_FAMILY, "B",
                 str(_PDF_FONTS_DIR / "DejaVuSans-Bold.ttf"))
    pdf.add_page()
    pdf.set_font(_PDF_FONT_FAMILY, "", 10)

    # --- Заголовок ---
    pdf.set_text_color(15, 30, 55)
    pdf.set_font(_PDF_FONT_FAMILY, "B", 16)
    pdf.cell(0, 9, "Отчёт о сканировании локальной сети",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(_PDF_FONT_FAMILY, "", 10)
    pdf.set_text_color(95, 105, 125)
    pdf.cell(
        0, 6,
        f"Подсеть: {snapshot['subnet']} · Дата: {snapshot['timestamp']}"
        f" · Режим: {snapshot.get('mode', 'scan')}",
        new_x=XPos.LMARGIN, new_y=YPos.NEXT,
    )
    pdf.ln(4)

    # --- Сводка ---
    pdf.set_text_color(15, 30, 55)
    pdf.set_font(_PDF_FONT_FAMILY, "B", 12)
    pdf.cell(0, 8, "Сводка", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(_PDF_FONT_FAMILY, "", 10)
    total = snapshot.get("total_hosts")
    conflicts = sum(1 for d in snapshot["devices"] if d.get("conflict"))
    info = [
        ("Всего адресов",
         total if isinstance(total, int) else "не оценивается (IPv6)"),
        ("В сети сейчас (занято)", snapshot["online_count"]),
        ("Из них только в трафике (ARP молчит)",
         snapshot.get("passive_count", 0)),
        ("Из них конфликтов IP", conflicts),
        ("Не в сети (известны, но молчат)", snapshot["offline_count"]),
        ("Свободно (никогда не видели)",
         (total - snapshot["online_count"] - snapshot["offline_count"])
         if isinstance(total, int) else "—"),
        ("Всего устройств в реестре", known_count),
    ]
    pdf.set_text_color(25, 35, 55)
    for label, value in info:
        pdf.set_font(_PDF_FONT_FAMILY, "B", 10)
        pdf.cell(90, 6, label)
        pdf.set_font(_PDF_FONT_FAMILY, "", 10)
        pdf.cell(0, 6, str(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    # --- Сравнение с предыдущим сканом ---
    if previous:
        changes = compute_changes(previous, snapshot)
        pdf.set_text_color(15, 30, 55)
        pdf.set_font(_PDF_FONT_FAMILY, "B", 12)
        pdf.cell(0, 8, "Изменения с предыдущего скана",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(_PDF_FONT_FAMILY, "", 10)
        pdf.set_text_color(95, 105, 125)
        pdf.cell(
            0, 6,
            f"Предыдущий скан: {previous.get('timestamp', '?')}"
            f" · изменений: {len(changes)}",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT,
        )
        pdf.ln(1)
        if not changes:
            pdf.set_text_color(25, 35, 55)
            pdf.cell(0, 6, "Изменений не обнаружено.",
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        else:
            limit = 60
            headings = ["IP-адрес", "Тип изменения", "Было", "Стало"]
            with pdf.table(
                col_widths=(1.1, 1.5, 1.7, 1.7),
                line_height=5,
                padding=1.2,
                headings_style=FontFace(emphasis="BOLD",
                                        fill_color=(226, 232, 240)),
            ) as table:
                head = table.row()
                for title in headings:
                    head.cell(title)
                pdf.set_text_color(25, 35, 55)
                for ip, typ, old, new in changes[:limit]:
                    row = table.row()
                    row.cell(ip)
                    row.cell(typ)
                    row.cell(_pdf_trunc(old, 80))
                    row.cell(_pdf_trunc(new, 80))
            if len(changes) > limit:
                pdf.set_font(_PDF_FONT_FAMILY, "", 9)
                pdf.set_text_color(95, 105, 125)
                pdf.cell(
                    0, 6,
                    f"…и ещё {len(changes) - limit} — полный список в "
                    "XLSX/JSON-отчёте.",
                    new_x=XPos.LMARGIN, new_y=YPos.NEXT,
                )
        pdf.ln(3)

    # --- Таблица устройств ---
    devices = sorted(
        snapshot.get("devices", []),
        key=lambda d: _report_ip_sort_key(str(d.get("ip") or "")),
    )
    pdf.set_text_color(15, 30, 55)
    pdf.set_font(_PDF_FONT_FAMILY, "B", 12)
    pdf.cell(0, 8, f"Устройства ({len(devices)})",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)
    if not devices:
        pdf.set_text_color(95, 105, 125)
        pdf.cell(0, 6, "Устройств не обнаружено.",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        headings = ["IP-адрес", "Статус", "MAC-адрес(а)", "Имя", "ОС"]
        with pdf.table(
            col_widths=(1.15, 0.95, 1.5, 1.3, 1.1),
            line_height=5,
            padding=1.2,
            headings_style=FontFace(emphasis="BOLD",
                                    fill_color=(226, 232, 240)),
        ) as table:
            head = table.row()
            for title in headings:
                head.cell(title)
            for dev in devices:
                status = str(dev.get("status") or "")
                name = dev.get("friendly_name") or dev.get("hostname") or "—"
                row = table.row()
                row.cell(str(dev.get("ip") or "—"))
                row.cell(STATUS_RU.get(status, status or "—"),
                         style=FontFace(
                             color=_PDF_STATUS_COLORS.get(status)))
                row.cell(_pdf_trunc(", ".join(dev.get("macs") or []), 48))
                row.cell(_pdf_trunc(name, 40))
                row.cell(_pdf_trunc(dev.get("os"), 36))
    # --- Тренд занятости подсетей (пункт 1.1) ---
    if subnet_trend:
        _pdf_subnet_trend_section(pdf, subnet_trend)
    # --- Изменения сети за период (пункт 1.2) ---
    if changes is not None:
        _pdf_changes_section(pdf, changes, total=changes_total)

    logger.debug("PDF-отчёт сформирован: устройств %d", len(devices))
    return bytes(pdf.output())


def write_pdf_report(snapshot, previous, filename, known_count):
    """Сохраняет PDF-отчёт в файл (зеркало write_json_report)."""
    logger.info("Формирование PDF-отчёта: %s", filename)
    body = build_pdf_report_bytes(snapshot, previous, known_count)
    try:
        with open(filename, "wb") as f:
            f.write(body)
    except Exception:
        logger.exception("Не удалось сохранить PDF-отчёт: %s", filename)
        raise
    logger.info("PDF-отчёт сохранён: %s (%d байт)", filename, len(body))


# ---------- HTML-дашборд ----------
def _svg_pie_chart(counts, size=220, max_items=12):
    """SVG-круговая диаграмма + легенда.
    counts — Counter или dict {label: count}.
    """
    if isinstance(counts, Counter):
        items = counts.most_common()
    elif isinstance(counts, dict):
        items = list(counts.items())
    else:
        items = list(counts)

    if len(items) > max_items:
        head = items[:max_items - 1]
        tail_sum = sum(v for _, v in items[max_items - 1:])
        items = head + [("прочие", tail_sum)]

    total = sum(v for _, v in items)
    if total == 0:
        logger.debug("Диаграмма: нет данных для построения")
        return '<div class="no-data">Нет данных</div>'

    palette = [
        "#4e79a7", "#f28e2b", "#e15759", "#76b7b2", "#59a14f",
        "#edc949", "#af7aa1", "#ff9da7", "#9c755f", "#bab0ab",
        "#86bcb6", "#d37295",
    ]

    cx = cy = size / 2
    r = size / 2 - 8
    parts = []
    start_angle = -90.0

    for i, (label, value) in enumerate(items):
        angle = 360.0 * value / total
        end_angle = start_angle + angle
        color = palette[i % len(palette)]

        if angle >= 359.99:
            path = (f"M {cx:.1f} {cy - r:.1f} "
                    f"A {r:.1f} {r:.1f} 0 1 1 {cx:.1f} {cy + r:.1f} "
                    f"A {r:.1f} {r:.1f} 0 1 1 {cx:.1f} {cy - r:.1f} Z")
        else:
            x1 = cx + r * math.cos(math.radians(start_angle))
            y1 = cy + r * math.sin(math.radians(start_angle))
            x2 = cx + r * math.cos(math.radians(end_angle))
            y2 = cy + r * math.sin(math.radians(end_angle))
            large_arc = 1 if angle > 180 else 0
            path = (f"M {cx:.1f} {cy:.1f} "
                    f"L {x1:.1f} {y1:.1f} "
                    f"A {r:.1f} {r:.1f} 0 {large_arc} 1 {x2:.1f} {y2:.1f} Z")

        parts.append(f'<path d="{path}" fill="{color}" '
                     f'style="stroke:var(--panel, #ffffff)" '
                     f'stroke-width="1.5"/>')
        start_angle = end_angle

    legend = []
    for i, (label, value) in enumerate(items):
        color = palette[i % len(palette)]
        pct = value * 100.0 / total
        label_html = html_escape(str(label))
        legend.append(
            f'<div class="legend-item">'
            f'<span class="legend-color" style="background:{color}"></span>'
            f'<span>{label_html} — {value} ({pct:.0f}%)</span>'
            f'</div>'
        )

    return (
        f'<div class="pie-wrapper">'
        f'<svg width="{size}" height="{size}">{"".join(parts)}</svg>'
        f'<div class="legend">{"".join(legend)}</div>'
        f'</div>'
    )


# ---------- Статический HTML-дашборд (этап 3.2: единый источник с живым UI) ----------
_DASHBOARD_TEMPLATE_PATH = (
    Path(__file__).resolve().parent / "web" / "dashboard.html"
)

# Маркер в шаблоне, куда подставляется payload. Живой сервер отдаёт файл
# как есть (маркер остаётся, NCHECK_EMBEDDED = null — данные из API), а
# write_html_dashboard заменяет маркер встроенными данными.
_EMBEDDED_MARKER = "/*__EMBEDDED_DATA__*/ null"

# Типы изменений compute_changes -> типы событий (вкладка «События/алерты»,
# уведомления, этап 3.3).
CHANGE_EVENT_TYPES = {
    "Новое устройство": "DEVICE_NEW",
    "Появилось в реестре": "DEVICE_NEW",
    "Ушло из сети": "DEVICE_OFFLINE",
    "Вернулось в сеть": "DEVICE_ONLINE",
    "Появился конфликт": "IP_CONFLICT",
}


def _script_safe_json(payload):
    """JSON для вставки внутрь <script>: экранируем <, >, &, U+2028/2029.

    Иначе подставленное из сети имя хоста может закрыть тег script (XSS).
    """
    return (json.dumps(payload, ensure_ascii=False)
            .replace("&", "\\u0026")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


def _device_to_dashboard_row(dev, row_id):
    """Устройство из снимка -> строка в формате items /api/devices."""
    return {
        "id": row_id,
        "ip": dev.get("ip", ""),
        "mac": ", ".join(dev.get("macs") or []),
        "hostname": dev.get("hostname", ""),
        "friendly_name": dev.get("friendly_name", ""),
        "manufacturer": dev.get("manufacturer", ""),
        "device_type": dev.get("device_type", ""),
        "model": dev.get("model", ""),
        "os": dev.get("os", ""),
        "confidence": dev.get("confidence"),
        "status": dev.get("status", ""),
        "first_seen": dev.get("first_seen", ""),
        "last_seen": dev.get("last_seen", ""),
        "inventory_number": None,
        "location": None,
        "responsible_person": None,
    }


def _top_name_counts(values, limit=8):
    """Топ значений: итерируемое -> [{"name", "count"}], пустое -> 'Неизвестно'."""
    counts = {}
    for value in values:
        name = str(value or "").strip() or "Неизвестно"
        counts[name] = counts.get(name, 0) + 1
    top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]
    return [{"name": name, "count": count} for name, count in top]


def _build_stats_payload(snapshot, scans, events):
    """Вкладка «Аналитика» статического снимка из текущих данных.

    Формат совпадает с живым /api/stats насколько возможно: timeline —
    сканы в хронологическом порядке, daily — события по дням.
    """
    devices = snapshot.get("devices", [])
    by_status = {}
    for dev in devices:
        status = str(dev.get("status") or "").strip() or "неизвестно"
        by_status[status] = by_status.get(status, 0) + 1

    daily_counts = {}
    type_counts = {}
    for event in events:
        day = str(event.get("created_at", ""))[:10]
        if day:
            daily_counts[day] = daily_counts.get(day, 0) + 1
        event_type = str(event.get("event_type") or "?")
        type_counts[event_type] = type_counts.get(event_type, 0) + 1

    return {
        "generated_at": snapshot.get("timestamp", ""),
        "timeline": [
            {
                "started_at": scan.get("started_at", ""),
                "total_hosts": scan.get("total_hosts", 0),
                "online_count": scan.get("online_count", 0),
                "offline_count": scan.get("offline_count", 0),
                "conflict_count": scan.get("conflict_count", 0),
            }
            for scan in scans
        ],
        "devices": {
            "by_status": by_status,
            "by_os": _top_name_counts(dev.get("os") for dev in devices),
            "by_manufacturer": _top_name_counts(
                dev.get("manufacturer") for dev in devices
            ),
            "by_type": _top_name_counts(
                dev.get("device_type") for dev in devices
            ),
        },
        "agents": {"by_os": []},
        "events": {
            "by_type": [
                {"type": event_type, "count": count, "open": count}
                for event_type, count in sorted(
                    type_counts.items(), key=lambda item: (-item[1], item[0])
                )
            ],
            "daily": [
                {"day": day, "count": count}
                for day, count in sorted(daily_counts.items())
            ],
            "open": len(events),
            "acked": 0,
            "resolved": 0,
        },
    }


def build_dashboard_payload(snapshot, history=None, known_count=0):
    """Payload дашборда (все 4 вкладки) из снимка сканирования.

    Формат совпадает с ответами живого API: overview + devices/agents/
    scans/events вида {items, total}. Используется статическим снимком
    (write_html_dashboard) и тестами. Аргумент history не изменяется.
    """
    history = list(history or [])
    timestamp = snapshot.get("timestamp", "")

    devices = [
        _device_to_dashboard_row(dev, row_id)
        for row_id, dev in enumerate(snapshot.get("devices", []), 1)
    ]

    # История сканов: снимки + текущий, если его ещё нет в истории.
    timeline = list(history)
    if not timeline or timeline[-1] != snapshot:
        timeline.append(snapshot)
    scans = []
    for scan_id, snap in enumerate(timeline, 1):
        scans.append({
            "id": scan_id,
            "started_at": snap.get("timestamp", ""),
            "finished_at": snap.get("timestamp", ""),
            "subnet": snap.get("subnet", ""),
            "mode": snap.get("mode", "scan"),
            "total_hosts": snap.get("total_hosts", 0),
            "online_count": snap.get("online_count", 0),
            "offline_count": snap.get("offline_count", 0),
            "conflict_count": sum(
                1 for d in snap.get("devices", []) if d.get("conflict")
            ),
            "duration_sec": snap.get("duration_sec"),
        })

    # События: изменения между предыдущим снимком истории и текущим.
    events = []
    if len(timeline) > 1:
        try:
            changes = compute_changes(timeline[-2], timeline[-1])
        except Exception as e:
            logger.warning("Дашборд: сравнение снимков не удалось: %s", e)
            changes = []
        for event_id, (ip, typ, old, new) in enumerate(changes, 1):
            events.append({
                "id": event_id,
                "created_at": timestamp,
                "event_type": CHANGE_EVENT_TYPES.get(typ, "CHANGE"),
                "device_id": None,
                "ip": ip,
                "details": f"{typ}: {old} → {new}",
                "hostname": "",
                "friendly_name": "",
            })

    devices_online = sum(
        1 for dev in snapshot.get("devices", [])
        if dev.get("status") in (STATUS_OCCUPIED, STATUS_CONFLICT)
    )
    devices_offline = sum(
        1 for dev in snapshot.get("devices", [])
        if dev.get("status") == STATUS_OFFLINE
    )
    conflicts = sum(
        1 for dev in snapshot.get("devices", []) if dev.get("conflict")
    )

    overview = {
        "time": timestamp,
        "version": __version__,
        "devices": {
            "total": len(snapshot.get("devices", [])),
            "online": devices_online,
            "offline": devices_offline,
            "conflict": conflicts,
            "known_in_registry": known_count,
        },
        "agents": {"total": 0, "online": 0, "offline": 0, "pending": 0},
        "scans": {
            "total": len(scans),
            "last": scans[-1] if scans else None,
        },
    }
    return {
        "time": timestamp,
        "version": __version__,
        "overview": overview,
        "devices": {"items": devices, "total": len(devices)},
        "agents": {"items": [], "total": 0},
        "scans": {"items": scans, "total": len(scans)},
        "events": {"items": events, "total": len(events)},
        "stats": _build_stats_payload(snapshot, scans, events),
    }


def build_html_report_bytes(snapshot, history=None, known_count=0):
    """Статический HTML-дашборд со встроенными данными как bytes.

    Единый набор компонентов/стилей (этап 3.2): снимок — тот же файл,
    что и живой дашборд, с встроенным payload build_dashboard_payload.
    JS шаблона видит window.NCHECK_EMBEDDED и рендерит без обращения
    к API (фильтры в статическом режиме выполняются на клиенте).
    Используют и запись в файл (write_html_dashboard), и API отчётов
    (/api/reports/download).
    """
    try:
        template_text = _DASHBOARD_TEMPLATE_PATH.read_text(
            encoding="utf-8")
    except Exception:
        logger.exception("Шаблон дашборда не читается: %s",
                         _DASHBOARD_TEMPLATE_PATH)
        raise
    if _EMBEDDED_MARKER not in template_text:
        logger.error("В шаблоне дашборда %s нет маркера встроенных данных",
                     _DASHBOARD_TEMPLATE_PATH)
        raise RuntimeError(
            f"В шаблоне дашборда {_DASHBOARD_TEMPLATE_PATH} нет маркера "
            f"{_EMBEDDED_MARKER!r}"
        )
    payload = build_dashboard_payload(snapshot, history, known_count)
    html = template_text.replace(
        _EMBEDDED_MARKER, _script_safe_json(payload), 1
    )
    return html.encode("utf-8")


def write_html_dashboard(snapshot, history, filename, known_count=0):
    """Сохраняет статический HTML-дашборд из живого шаблона в файл."""
    logger.info("Формирование HTML-дашборда: %s", filename)
    body = build_html_report_bytes(snapshot, history, known_count)
    try:
        with open(filename, "wb") as f:
            f.write(body)
    except Exception:
        logger.exception("Не удалось сохранить HTML-дашборд: %s", filename)
        raise
    logger.info("HTML-дашборд сохранён: %s (%d байт)", filename, len(body))

# ---------- Экспорт из API (этап 3.4) ----------
# Колонки выгрузки: (ключ строки, заголовок). Устройства несут в себе и
# активы (inventory_number/location/responsible_person — из JOIN с assets).
EXPORT_DEVICE_COLUMNS = (
    ("id", "ID"),
    ("ip", "IP-адрес"),
    ("mac", "MAC-адрес"),
    ("hostname", "Имя хоста"),
    ("friendly_name", "Понятное имя"),
    ("manufacturer", "Производитель"),
    ("device_type", "Тип устройства"),
    ("model", "Модель"),
    ("os", "ОС"),
    ("open_ports", "Открытые порты"),
    ("status", "Статус"),
    ("confidence", "Уверенность"),
    ("first_seen", "Первый раз"),
    ("last_seen", "Последний раз"),
    ("inventory_number", "Инвентарный номер"),
    ("location", "Расположение"),
    ("responsible_person", "Ответственный"),
)

EXPORT_EVENT_COLUMNS = (
    ("id", "ID"),
    ("created_at", "Время"),
    ("event_type", "Тип"),
    ("ip", "IP"),
    ("device_id", "ID устройства"),
    ("hostname", "Имя хоста"),
    ("friendly_name", "Понятное имя"),
    ("details", "Детали"),
)


# ---------- Выгрузка отчёта о свободных IP (/api/export/free-ips) ----------
# CSV — сводка занятости по подсетям (строка на подсеть); XLSX — листы
# «Сводка», «Свободные блоки», «Подозрительные»; JSON — полная структура
# /api/free-ips без потерь. Колонки сводки: (ключ строки, заголовок).
FREEIPS_SUMMARY_COLUMNS = (
    ("subnet", "Подсеть"),
    ("status", "Статус отчёта"),
    ("total", "Всего адресов"),
    ("occupied", "Занято"),
    ("suspect", "Подозрительных"),
    ("reserved", "Зарезервировано"),
    ("free", "Свободно"),
    ("busy_pct", "Занятость, %"),
    ("latest_scan", "Последний скан"),
)

_FREEIPS_STATUS_RU = {"ok": "Построен", "skipped": "Пропущен"}


def freeips_summary_rows(report):
    """Отчёт /api/free-ips -> плоские строки сводки (по подсети на строку).

    Подсети со статусом ``skipped`` (например IPv6) попадают в сводку с
    пометкой и текстом причины — отчёт не молчит о неполноте данных.
    """
    rows = []
    for sub in (report or {}).get("subnets", []):
        if sub.get("status") != "ok":
            rows.append({
                "subnet": sub.get("subnet", ""),
                "status": sub.get("status", ""),
                "total": None, "occupied": None, "suspect": None,
                "reserved": None, "free": None, "busy_pct": None,
                "latest_scan": sub.get("note", ""),
            })
            continue
        scan = sub.get("latest_scan") or {}
        rows.append({
            "subnet": sub.get("subnet", ""),
            "status": sub.get("status", ""),
            "total": sub.get("total"),
            "occupied": sub.get("occupied"),
            "suspect": sub.get("suspect"),
            "reserved": sub.get("reserved"),
            "free": sub.get("free"),
            "busy_pct": sub.get("busy_pct"),
            "latest_scan": (
                f"#{scan.get('id')} · {scan.get('started_at')}"
                if scan else "Сканов не было"
            ),
        })
    return rows


def build_freeips_csv_bytes(report):
    """CSV-выгрузка: сводка занятости по подсетям (UTF-8 с BOM)."""
    return rows_to_csv_bytes(
        freeips_summary_rows(report), FREEIPS_SUMMARY_COLUMNS
    )


def build_freeips_json_bytes(report):
    """JSON-выгрузка: полная структура отчёта без потерь."""
    return json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")


def _freeips_sheet(wb, title, headers, rows, empty_note):
    """Лист выгрузки: шапка с оформлением, рамки, закреплённая строка."""
    ws = wb.create_sheet(title)
    for col, heading in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=heading)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.alignment = CENTER
        cell.border = BORDER
    row = 2
    for values in rows:
        for col, value in enumerate(values, 1):
            cell = ws.cell(row=row, column=col, value=value)
            cell.border = BORDER
            cell.alignment = LEFT
        row += 1
    if not rows:
        ws.cell(row=2, column=1, value=empty_note).font = Font(italic=True)
    ws.freeze_panes = "A2"
    autosize(ws, max_width=45)
    return ws


def build_freeips_xlsx_bytes(report):
    """XLSX-выгрузка отчёта: «Сводка», «Свободные блоки», «Подозрительные»."""
    summary_rows = []
    block_rows = []
    suspect_rows = []
    for sub in (report or {}).get("subnets", []):
        if sub.get("status") != "ok":
            summary_rows.append([
                sub.get("subnet", ""),
                _FREEIPS_STATUS_RU.get(
                    sub.get("status"), sub.get("status", "")
                ),
                None, None, None, None, None, None,
                sub.get("note", ""),
            ])
            continue
        scan = sub.get("latest_scan") or {}
        summary_rows.append([
            sub.get("subnet", ""),
            _FREEIPS_STATUS_RU["ok"],
            sub.get("total"), sub.get("occupied"), sub.get("suspect"),
            sub.get("reserved"), sub.get("free"), sub.get("busy_pct"),
            (f"#{scan.get('id')} · {scan.get('started_at')}"
             if scan else "Сканов не было"),
        ])
        for block in sub.get("free_blocks") or []:
            block_rows.append([
                sub.get("subnet", ""), block.get("start", ""),
                block.get("end", ""), block.get("count"),
            ])
        for item in sub.get("suspect_addresses") or []:
            suspect_rows.append([
                sub.get("subnet", ""), item.get("ip", ""),
                item.get("device", ""),
            ])

    wb = Workbook()
    wb.remove(wb.active)
    _freeips_sheet(
        wb, "Сводка",
        [title for _, title in FREEIPS_SUMMARY_COLUMNS],
        summary_rows, "Отчёт пуст",
    )
    _freeips_sheet(
        wb, "Свободные блоки",
        ["Подсеть", "Начало", "Конец", "Адресов"],
        block_rows, "Свободных блоков нет",
    )
    _freeips_sheet(
        wb, "Подозрительные",
        ["Подсеть", "IP-адрес", "Устройство"],
        suspect_rows, "Подозрительных адресов нет",
    )
    buffer = io.BytesIO()
    wb.save(buffer)
    data = buffer.getvalue()
    logger.debug("Выгрузка free-ips XLSX: %d байт", len(data))
    return data


def _export_rows(rows, columns):
    return [[row.get(key) for key, _ in columns] for row in rows]


def rows_to_csv_bytes(rows, columns):
    """CSV в UTF-8 с BOM: Excel корректно открывает кириллицу."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([title for _, title in columns])
    writer.writerows(_export_rows(rows, columns))
    logger.debug("Выгрузка CSV: строк %d", len(rows))
    return buffer.getvalue().encode("utf-8-sig")


def rows_to_json_bytes(rows, columns):
    """JSON-выгрузка: заголовки колонок + items (ключи — заголовки)."""
    payload = {
        "columns": [title for _, title in columns],
        "total": len(rows),
        "items": [
            {title: row.get(key) for key, title in columns}
            for row in rows
        ],
    }
    logger.debug("Выгрузка JSON: строк %d", len(rows))
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def rows_to_xlsx_bytes(rows, columns, sheet_name="Экспорт"):
    """XLSX-выгрузка: шапка с оформлением, закреплённая строка, автоширина."""
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = sheet_name
    for col, (_, title) in enumerate(columns, 1):
        cell = sheet.cell(row=1, column=col, value=title)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.alignment = CENTER
        cell.border = BORDER
    row_index = 2
    for values in _export_rows(rows, columns):
        for col, value in enumerate(values, 1):
            sheet.cell(row=row_index, column=col, value=value)
        row_index += 1
    sheet.freeze_panes = "A2"
    autosize(sheet, max_width=45)
    buffer = io.BytesIO()
    workbook.save(buffer)
    data = buffer.getvalue()
    logger.debug("Выгрузка XLSX «%s»: строк %d, размер %d байт",
                 sheet_name, len(rows), len(data))
    return data


# ---------- Выгрузка сравнения сканов (/api/scans/compare/export) ----------
# CSV — плоская таблица со всеми группами; XLSX — листы «Сводка» и групп
# изменений; JSON — полная структура /api/scans/compare без потерь.
COMPARE_EXPORT_COLUMNS = (
    ("group", "Группа"),
    ("ip", "IP-адрес"),
    ("hostname", "Имя хоста"),
    ("macs", "MAC-адрес(а)"),
    ("status", "Статус"),
    ("changes", "Изменения"),
)

_COMPARE_GROUP_ADDED = "Новое в скане B"
_COMPARE_GROUP_REMOVED = "Исчезло из скана B"
_COMPARE_GROUP_CHANGED = "Изменилось"

_COMPARE_FIELD_NAMES = {
    "status": "Статус",
    "hostname": "Имя хоста",
    "macs": "MAC-адрес(а)",
    "manufacturer": "Производитель",
    "model": "Модель",
    "os": "ОС",
    "device_type": "Тип устройства",
}


def _compare_status_ru(status):
    return STATUS_RU.get(str(status or ""), str(status or ""))


def _compare_changes_text(changes):
    """«Поле: было → стало; …» — свёртка списка изменений устройства."""
    parts = []
    for change in changes or []:
        field = str(change.get("field") or "")
        name = _COMPARE_FIELD_NAMES.get(field, field)
        old, new = change.get("from"), change.get("to")
        if isinstance(old, list):
            old = ", ".join(str(x) for x in old)
        if isinstance(new, list):
            new = ", ".join(str(x) for x in new)
        parts.append(f"{name}: {old or '—'} → {new or '—'}")
    return "; ".join(parts)


def compare_flat_rows(result):
    """Плоские строки сравнения: группа + устройство + свёртка изменений."""
    rows = []
    groups = (
        (_COMPARE_GROUP_ADDED, result.get("added")),
        (_COMPARE_GROUP_REMOVED, result.get("removed")),
        (_COMPARE_GROUP_CHANGED, result.get("changed")),
    )
    for group, devices in groups:
        for dev in devices or []:
            rows.append({
                "group": group,
                "ip": dev.get("ip") or "",
                "hostname": dev.get("hostname") or "",
                "macs": ", ".join(dev.get("macs") or []),
                "status": _compare_status_ru(dev.get("status")),
                "changes": _compare_changes_text(dev.get("changes")),
            })
    return rows


def build_compare_csv_bytes(result):
    """CSV-выгрузка сравнения: все три группы одной таблицей."""
    return rows_to_csv_bytes(compare_flat_rows(result),
                             COMPARE_EXPORT_COLUMNS)


def build_compare_json_bytes(result):
    """JSON-выгрузка сравнения: полная структура /api/scans/compare."""
    return json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8")


def _compare_devices_sheet(wb, title, devices, with_changes):
    ws = wb.create_sheet(title)
    headers = ["IP-адрес", "Имя хоста", "MAC-адрес(а)", "Статус"]
    if with_changes:
        headers.append("Изменения")
    for col, heading in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=heading)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.alignment = CENTER
        cell.border = BORDER
    row = 2
    for dev in devices or []:
        values = [
            dev.get("ip") or "",
            dev.get("hostname") or "",
            ", ".join(dev.get("macs") or []),
            _compare_status_ru(dev.get("status")),
        ]
        if with_changes:
            values.append(_compare_changes_text(dev.get("changes")))
        for col, value in enumerate(values, 1):
            cell = ws.cell(row=row, column=col, value=value)
            cell.border = BORDER
            cell.alignment = LEFT
        row += 1
    if not (devices or []):
        ws.cell(row=2, column=1, value="Нет записей").font = Font(italic=True)
    ws.freeze_panes = "A2"
    autosize(ws, max_width=60)
    return ws


def build_compare_xlsx_bytes(result):
    """XLSX-выгрузка сравнения: «Сводка» + по листу на группу изменений."""
    run_a = result.get("run_a") or {}
    run_b = result.get("run_b") or {}
    wb = Workbook()
    wb.remove(wb.active)
    ws = wb.create_sheet("Сводка")
    ws["A1"] = "Сравнение сканов"
    ws["A1"].font = Font(bold=True, size=14)

    def scan_label(run):
        return (f"#{run.get('id', '?')} · {run.get('started_at', '?')}"
                f" · {run.get('subnet', '—')}")

    def counts_label(run):
        return (f"онлайн {run.get('online_count', 0)},"
                f" офлайн {run.get('offline_count', 0)},"
                f" конфликты {run.get('conflict_count', 0)}")

    info = [
        ("Скан A (старее)", scan_label(run_a)),
        ("Скан B (новее)", scan_label(run_b)),
        ("Скан A: статистика", counts_label(run_a)),
        ("Скан B: статистика", counts_label(run_b)),
        ("Новых в скане B", len(result.get("added") or [])),
        ("Исчезло из скана B", len(result.get("removed") or [])),
        ("Изменилось", len(result.get("changed") or [])),
    ]
    for i, (label, value) in enumerate(info, start=3):
        ws.cell(row=i, column=1, value=label).font = Font(bold=True)
        ws.cell(row=i, column=2, value=value)
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 52
    _compare_devices_sheet(wb, "Новые в B", result.get("added"), False)
    _compare_devices_sheet(wb, "Исчезли из B", result.get("removed"), False)
    _compare_devices_sheet(wb, "Изменились", result.get("changed"), True)
    buffer = io.BytesIO()
    wb.save(buffer)
    data = buffer.getvalue()
    logger.debug("Выгрузка сравнения XLSX: %d байт", len(data))
    return data


# ---------- Excel: лист инспекции IP ----------
def write_inspect_sheet(wb, results):
    """Лист «Инспекция IP» — для режима `--ip` (несколько IP в строках)."""
    ws = wb.create_sheet("Инспекция IP")
    headers = [
        "IP-адрес", "Статус", "MAC-адрес(а)",
        "Производитель", "Тип устройства", "Модель", "ОС",
        "Имя хоста", "Friendly name", "Уверенность",
        "Открытые порты",
        "В трафике", "В подсети",
        "Сканов с этим IP", "Первое появление", "Последнее появление",
        "Все MAC в истории", "Все имена в истории", "Сканов с конфликтом",
    ]
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = Font(bold=True)
        cell.fill = FILL_HEADER
        cell.alignment = CENTER
        cell.border = BORDER

    logger.debug("Лист «Инспекция IP»: записей %d", len(results))
    row = 2
    for r in results:
        if "error" in r:
            logger.debug("Инспекция %s: ошибка %s", r["ip"], r["error"])
            ws.cell(row=row, column=1, value=r["ip"])
            ws.cell(row=row, column=2, value="ошибка")
            ws.cell(row=row, column=3, value=r["error"])
            row += 1
            continue
        profile = r["profile"]
        stats   = r["history_stats"]
        if r["conflict"]:
            status, fill = STATUS_CONFLICT, FILL_CONFLICT
        elif r["online"] or r["passive_seen"]:
            status, fill = STATUS_OCCUPIED, FILL_OCCUPIED
        elif r["known_entry"]:
            status, fill = STATUS_OFFLINE, FILL_OFFLINE
        else:
            status, fill = STATUS_FREE, FILL_FREE

        values = [
            r["ip"], status, ", ".join(r["macs"]) or "—",
            profile.get("manufacturer")  or "—",
            profile.get("device_type")   or "—",
            profile.get("model")         or "—",
            profile.get("os")            or "—",
            profile.get("hostname")      or "—",
            profile.get("friendly_name") or "—",
            _confidence_str(profile.get("confidence")),
            format_ports(r["open_ports"]),
            "да" if r["passive_seen"] else "нет",
            "да" if r["in_subnet"]    else "нет",
            stats["appeared"],
            stats["first_seen"] or "—",
            stats["last_seen"]  or "—",
            ", ".join(stats["macs_seen"]) or "—",
            ", ".join(stats["hostnames_seen"]) or "—",
            stats["conflict_count"],
        ]
        for col, v in enumerate(values, 1):
            cell = ws.cell(row=row, column=col, value=v)
            cell.fill = fill
            cell.border = BORDER
            cell.alignment = (LEFT if col in (3, 4, 5, 6, 7, 8, 9, 11, 17, 18)
                              else CENTER)
        row += 1

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:S{row - 1}"
    autosize(ws, max_width=55)
    logger.debug("Лист «Инспекция IP» готов: строк %d", row - 2)


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    import os
    import tempfile

    # Минимальный «снимок» — без сети
    fake_snapshot = {
        "timestamp":     "2026-12-16T10:00:00",
        "subnet":        "192.168.12.0/24",
        "total_hosts":   254,
        "online_count":  1,
        "offline_count": 1,
        "passive_count": 0,
        "devices": [
            {
                "ip":            "192.168.12.1",
                "status":        STATUS_OCCUPIED,
                "macs":          ["AA:BB:CC:DD:EE:01"],
                "manufacturer":  "Zyxel",
                "device_type":   "network_device",
                "model":         "",
                "os":            "",
                "hostname":      "router",
                "friendly_name": "",
                "confidence":    0.7,
                "open_ports":    [{"port": 80, "service": "http"}],
                "banners":       {},
                "snmp":          {},
                "smb":           None,
                "conflict":      False,
                "online":        True,
                "passive_only":  False,
                "last_seen":     "2026-12-16T10:00:00",
            },
            {
                "ip":            "192.168.12.50",
                "status":        STATUS_OFFLINE,
                "macs":          ["AA:BB:CC:DD:EE:50"],
                "manufacturer":  "",
                "device_type":   "",
                "model":         "",
                "os":            "",
                "hostname":      "",
                "friendly_name": "",
                "confidence":    None,
                "open_ports":    [],
                "banners":       {},
                "snmp":          {},
                "smb":           None,
                "conflict":      False,
                "online":        False,
                "passive_only":  False,
                "last_seen":     "2026-12-15T10:00:00",
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp:
        xlsx = os.path.join(tmp, "report.xlsx")
        jsn  = os.path.join(tmp, "report.json")
        html = os.path.join(tmp, "dashboard.html")

        write_excel_report(fake_snapshot, None, xlsx, known_count=2)
        assert os.path.exists(xlsx) and os.path.getsize(xlsx) > 1000
        print(f"[✓] Excel: {os.path.getsize(xlsx)} байт")

        write_json_report(fake_snapshot, None, jsn, known_count=2)
        with open(jsn, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["summary"]["online"] == 1
        assert data["summary"]["offline"] == 1
        print("[✓] JSON: summary.online=1, offline=1")

        write_html_dashboard(fake_snapshot, [fake_snapshot], html, known_count=2)
        with open(html, "r", encoding="utf-8") as f:
            html_text = f.read()
        assert "192.168.12.1" in html_text
        assert "Zyxel" in html_text
        assert "192.168.12.0/24" in html_text
        # Статический снимок — тот же шаблон, что и живой дашборд (3.2).
        assert "NCHECK_EMBEDDED = {" in html_text
        assert "/*__EMBEDDED_DATA__*/ null" not in html_text
        print(f"[✓] HTML: {os.path.getsize(html)} байт, payload встроен в шаблон")

        # Сравнение двух снимков
        changes = compute_changes(fake_snapshot, fake_snapshot)
        assert changes == []
        print("[✓] compute_changes(одинаковые снимки) → 0 изменений")

        # Изменим снимок — должно появиться изменение
        modified = {
            **fake_snapshot,
            "devices": [fake_snapshot["devices"][0]],  # убрали offline
        }
        changes = compute_changes(fake_snapshot, modified)
        assert any("Забыто" in c[1] for c in changes)
        print("[✓] compute_changes(устройство пропало) → «Забыто»")

        print("\nВсе проверки reports.py пройдены.")
