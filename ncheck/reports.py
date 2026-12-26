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
  • _svg_pie_chart           — SVG круговая диаграмма
  • write_html_dashboard     — автономный HTML-дашборд
  • write_inspect_sheet      — лист «Инспекция IP» (для режима --ip)
"""

import json
import math
from collections import Counter
from html import escape as html_escape
from ipaddress import IPv4Network, IPv4Address
from string import Template

from openpyxl import Workbook
from openpyxl.styles import Font
from openpyxl.utils import get_column_letter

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


# ---------- Excel: утилиты ----------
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
    total   = snapshot["total_hosts"]
    free    = total - online - offline
    info = [
        ("Подсеть",                              snapshot["subnet"]),
        ("Дата и время",                         snapshot["timestamp"]),
        ("Всего адресов",                        total),
        ("В сети сейчас (занято)",               online),
        ("Из них только в трафике (ARP молчит)", snapshot.get("passive_count", 0)),
        ("Из них конфликтов IP",                 sum(1 for d in snapshot["devices"]
                                                     if d.get("conflict"))),
        ("Не в сети (известны, но молчат)",      offline),
        ("Свободно (никогда не видели)",         free),
        ("Всего устройств в реестре",            known_count),
    ]
    for i, (k, v) in enumerate(info, start=3):
        ws.cell(row=i, column=1, value=k).font = Font(bold=True)
        ws.cell(row=i, column=2, value=v)
    ws.column_dimensions["A"].width = 40
    ws.column_dimensions["B"].width = 32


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
    network = IPv4Network(snapshot["subnet"], strict=False)
    row = 2
    for ip in network.hosts():
        ip_str = str(ip)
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
    for ip in sorted(set(prev_map) | set(curr_map), key=IPv4Address):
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


def write_excel_report(snapshot, previous, filename, known_count):
    """Главный сборщик Excel-файла: Сводка + Все IP + [Сравнение] + Статистика."""
    wb = Workbook()
    wb.remove(wb.active)
    write_summary_sheet(wb, snapshot, known_count)
    write_current_sheet(wb, snapshot)
    if previous:
        write_comparison_sheet(wb, previous, snapshot)
    write_stats_sheet(wb, snapshot)
    wb.save(filename)


def write_json_report(snapshot, previous, filename, known_count):
    """Экспорт в JSON: summary + devices + changes."""
    data = {
        "timestamp": snapshot["timestamp"],
        "subnet": snapshot["subnet"],
        "summary": {
            "total_hosts":      snapshot["total_hosts"],
            "online":           snapshot["online_count"],
            "offline":          snapshot["offline_count"],
            "passive_only":     snapshot.get("passive_count", 0),
            "free":             snapshot["total_hosts"]
                                - snapshot["online_count"]
                                - snapshot["offline_count"],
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
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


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
                     f'stroke="white" stroke-width="1.5"/>')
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


def write_html_dashboard(snapshot, history, filename, known_count=0):
    """Автономный HTML-дашборд: KPI-карточки, 3 диаграммы, таблица с фильтрами."""
    devices = snapshot["devices"]
    online  = [d for d in devices
               if d["status"] in (STATUS_OCCUPIED, STATUS_CONFLICT)]
    offline = [d for d in devices if d["status"] == STATUS_OFFLINE]
    conflicts = [d for d in devices if d.get("conflict")]
    total_hosts = snapshot["total_hosts"]
    free_count = total_hosts - len(online) - len(offline)

    type_counts = Counter(d.get("device_type") or "(не определён)" for d in online)
    mfr_counts  = Counter(d.get("manufacturer") or "(не определён)" for d in online)

    port_counts = Counter()
    for d in online:
        for p in d.get("open_ports", []):
            if isinstance(p, dict) and "port" in p:
                svc = p.get("service") or ""
                label = f"{p['port']}" + (f" ({svc})" if svc else "")
                port_counts[label] += 1
    top_ports = dict(port_counts.most_common(15))

    type_pie = _svg_pie_chart(type_counts, max_items=10)
    mfr_pie  = _svg_pie_chart(mfr_counts,  max_items=12)
    port_pie = _svg_pie_chart(top_ports,   max_items=15)

    js_devices = []
    for d in devices:
        js_devices.append({
            "ip":            d.get("ip", ""),
            "status":        d.get("status", ""),
            "macs":          d.get("macs", []),
            "manufacturer":  d.get("manufacturer", ""),
            "device_type":   d.get("device_type", ""),
            "hostname":      d.get("hostname", ""),
            "friendly_name": d.get("friendly_name", ""),
            "os":            d.get("os", ""),
            "open_ports":    [
                {"port": p["port"], "service": p.get("service", "")}
                for p in d.get("open_ports", []) if isinstance(p, dict)
            ],
            "last_seen":     d.get("last_seen", ""),
            "conflict":      bool(d.get("conflict")),
        })
    # JSON вставляется внутрь <script>: '<' и '&' экранируем, иначе
    # подставленное из сети имя хоста может закрыть тег script (XSS).
    data_json = (json.dumps(js_devices, ensure_ascii=False)
                 .replace("&", "\\u0026")
                 .replace("<", "\\u003c")
                 .replace(">", "\\u003e")
                 .replace("\u2028", "\\u2028")
                 .replace("\u2029", "\\u2029"))

    timeline_html = ""
    timeline_history = list(history or [])
    if not timeline_history or timeline_history[-1] != snapshot:
        timeline_history.append(snapshot)
    if len(timeline_history) > 1:
        rows = []
        # Последние 10 переходов, включая переход к текущему снимку.
        for i in range(max(0, len(timeline_history) - 11),
                       len(timeline_history) - 1):
            try:
                ch = compute_changes(timeline_history[i],
                                     timeline_history[i + 1])
                ts = html_escape(
                    str(timeline_history[i + 1].get("timestamp", ""))
                )
                if ch:
                    rows.append(
                        f"<tr><td>{ts}</td><td>{len(ch)}</td>"
                        f"<td>{html_escape(str(ch[0][1]))}</td></tr>"
                    )
            except Exception:
                continue
        if rows:
            timeline_html = (
                '<details><summary>Последние изменения</summary>'
                '<table style="margin-top:8px">'
                '<thead><tr><th>Время</th><th>Изменений</th>'
                '<th>Первое</th></tr></thead>'
                f'<tbody>{"".join(rows)}</tbody></table></details>'
            )

    html_template = Template(r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>Network Dashboard — $subnet</title>
<style>
  :root { --bg:#f5f7fa; --card:#fff; --border:#e1e4e8; --text:#24292e; --muted:#6a737d; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--text); margin: 0; padding: 20px; }
  h1 { margin: 0; font-size: 24px; }
  .subtitle { color: var(--muted); margin-top: 4px; font-size: 14px; }
  .kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
             gap: 12px; margin: 20px 0; }
  .kpi { background: var(--card); border-radius: 8px; padding: 16px;
         border: 1px solid var(--border); }
  .kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase;
               letter-spacing: 0.5px; }
  .kpi-value { font-size: 30px; font-weight: 700; margin-top: 4px; }
  .kpi.ok    { border-left: 4px solid #28a745; }
  .kpi.warn  { border-left: 4px solid #ffc107; }
  .kpi.danger { border-left: 4px solid #dc3545; }
  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
            gap: 20px; margin: 20px 0; }
  .chart-card { background: var(--card); border-radius: 8px; padding: 16px;
                border: 1px solid var(--border); }
  .chart-title { font-weight: 700; margin-bottom: 12px; font-size: 14px;
                 text-transform: uppercase; color: var(--muted); }
  .pie-wrapper { display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
  .legend { font-size: 13px; flex: 1; min-width: 180px; }
  .legend-item { display: flex; align-items: center; gap: 6px; margin: 3px 0; }
  .legend-color { width: 12px; height: 12px; border-radius: 3px; display: inline-block; }
  .filters { background: var(--card); padding: 12px; border-radius: 8px;
             margin: 20px 0; border: 1px solid var(--border);
             display: flex; gap: 12px; flex-wrap: wrap; }
  .filters input, .filters select {
    padding: 6px 10px; border: 1px solid var(--border); border-radius: 4px;
    font-size: 14px; font-family: inherit;
  }
  .filters input { flex: 1; min-width: 200px; }
  .counter { align-self: center; color: var(--muted); font-size: 13px; }
  table { width: 100%; border-collapse: collapse; background: var(--card);
          border-radius: 8px; overflow: hidden; }
  th { background: var(--bg); text-align: left; padding: 10px 12px; font-size: 11px;
       text-transform: uppercase; color: var(--muted); border-bottom: 1px solid var(--border);
       letter-spacing: 0.5px; position: sticky; top: 0; }
  td { padding: 8px 12px; border-bottom: 1px solid var(--border); font-size: 13px;
       vertical-align: top; }
  tr.occupied { background: #fff; }
  tr.conflict { background: #fff5f5; }
  tr.offline  { background: #fffbea; }
  tr.free     { background: #f0fff4; color: var(--muted); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px;
           font-size: 11px; font-weight: 700; white-space: nowrap; }
  .badge-occupied { background: #e1e4e8; }
  .badge-conflict { background: #dc3545; color: white; }
  .badge-offline  { background: #ffc107; }
  .badge-free     { background: #d4edda; color: #155724; }
  .no-data { color: var(--muted); font-style: italic; }
  details { margin-top: 20px; background: var(--card); padding: 12px;
            border-radius: 8px; border: 1px solid var(--border); }
  summary { cursor: pointer; font-weight: 700; }
  .footnote { color: var(--muted); font-size: 12px; margin-top: 20px;
              text-align: center; }
</style>
</head>
<body>
  <header>
    <h1>Сеть $subnet</h1>
    <div class="subtitle">Скан от $timestamp · $total_hosts адресов ·
     реестр: $known_count устройств</div>
  </header>

  <div class="kpi-row">
    <div class="kpi ok">
      <div class="kpi-label">В сети</div>
      <div class="kpi-value">$online_count</div>
    </div>
    <div class="kpi warn">
      <div class="kpi-label">Не в сети</div>
      <div class="kpi-value">$offline_count</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Свободно</div>
      <div class="kpi-value">$free_count</div>
    </div>
    <div class="kpi danger">
      <div class="kpi-label">Конфликты</div>
      <div class="kpi-value">$conflict_count</div>
    </div>
  </div>

  <div class="charts">
    <div class="chart-card">
      <div class="chart-title">Типы устройств</div>
      $type_pie
    </div>
    <div class="chart-card">
      <div class="chart-title">Производители</div>
      $mfr_pie
    </div>
    <div class="chart-card">
      <div class="chart-title">Топ-15 открытых портов</div>
      $port_pie
    </div>
  </div>

  <div class="filters">
    <input id="search" placeholder="Поиск: IP, MAC, имя, производитель, ОС...">
    <select id="status">
      <option value="">Все статусы</option>
      <option value="occupied">Занят</option>
      <option value="conflict">Конфликт</option>
      <option value="offline">Не в сети</option>
      <option value="free">Свободен</option>
    </select>
    <select id="dtype"><option value="">Все типы</option></select>
    <select id="vendor"><option value="">Все производители</option></select>
    <span class="counter" id="counter"></span>
  </div>

  <table id="devices-table">
    <thead>
      <tr>
        <th>IP</th>
        <th>Статус</th>
        <th>MAC</th>
        <th>Производитель</th>
        <th>Тип</th>
        <th>Имя</th>
        <th>Порты</th>
        <th>Последний раз</th>
      </tr>
    </thead>
    <tbody></tbody>
  </table>

  $timeline_html

  <div class="footnote">
    Сгенерировано NetworkCheck · $timestamp
  </div>

<script>
const DEVICES = $data_json;

const types   = [...new Set(DEVICES.map(d => d.device_type || '(не определён)'))].sort();
const vendors = [...new Set(DEVICES.map(d => d.manufacturer || '(не определён)'))].sort();

const dtypeSel  = document.getElementById('dtype');
const vendorSel = document.getElementById('vendor');
types.forEach(t => { const o = document.createElement('option');
                     o.value = t; o.textContent = t; dtypeSel.appendChild(o); });
vendors.forEach(v => { const o = document.createElement('option');
                       o.value = v; o.textContent = v; vendorSel.appendChild(o); });

function statusClass(status) {
  if (status === 'occupied')     return 'occupied';
  if (status === 'conflict')     return 'conflict';
  if (status === 'offline')      return 'offline';
  return 'free';
}
function statusBadge(status) {
  return '<span class="badge badge-' + statusClass(status) + '">' + esc(status) + '</span>';
}
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function render() {
  const q       = document.getElementById('search').value.toLowerCase().trim();
  const stF     = document.getElementById('status').value;
  const typeF   = document.getElementById('dtype').value;
  const vendorF = document.getElementById('vendor').value;

  const tbody = document.querySelector('#devices-table tbody');
  tbody.innerHTML = '';
  let shown = 0;

  DEVICES.forEach(d => {
    if (stF && d.status !== stF) return;
    if (typeF && (d.device_type || '(не определён)') !== typeF) return;
    if (vendorF && (d.manufacturer || '(не определён)') !== vendorF) return;

    if (q) {
      const hay = [
        d.ip, (d.macs || []).join(' '), d.hostname, d.friendly_name,
        d.manufacturer, d.device_type, d.os
      ].filter(Boolean).join(' ').toLowerCase();
      if (!hay.includes(q)) return;
    }

    shown++;
    const tr = document.createElement('tr');
    tr.className = statusClass(d.status);

    const macs = (d.macs || []).map(m => esc(m)).join('<br>') || '—';
    const ports = (d.open_ports || [])
      .map(p => p.service ? (p.port + '(' + p.service + ')') : p.port)
      .join(', ') || '—';
    const name = d.friendly_name || d.hostname || '—';

    tr.innerHTML =
      '<td><strong>' + esc(d.ip) + '</strong></td>' +
      '<td>' + statusBadge(d.status) + '</td>' +
      '<td>' + macs + '</td>' +
      '<td>' + esc(d.manufacturer || '—') + '</td>' +
      '<td>' + esc(d.device_type || '—') + '</td>' +
      '<td>' + esc(name) + '</td>' +
      '<td>' + esc(ports) + '</td>' +
      '<td>' + esc(d.last_seen || '—') + '</td>';
    tbody.appendChild(tr);
  });

  document.getElementById('counter').textContent = shown + ' из ' + DEVICES.length;
}

['search', 'status', 'dtype', 'vendor'].forEach(id => {
  document.getElementById(id).addEventListener('input', render);
});
render();
</script>
</body>
</html>""")

    html = html_template.substitute(
        subnet=html_escape(str(snapshot["subnet"])),
        timestamp=html_escape(str(snapshot["timestamp"])),
        total_hosts=total_hosts,
        known_count=known_count,
        online_count=len(online),
        offline_count=len(offline),
        free_count=free_count,
        conflict_count=len(conflicts),
        type_pie=type_pie,
        mfr_pie=mfr_pie,
        port_pie=port_pie,
        data_json=data_json,
        timeline_html=timeline_html,
    )
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)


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

    row = 2
    for r in results:
        if "error" in r:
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
        assert "Сеть 192.168.12.0/24" in html_text
        print(f"[✓] HTML: {os.path.getsize(html)} байт, содержит IP и производителя")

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
