#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — интерфейс командной строки.

Переносит `main()` из старого `run.py`: парсинг аргументов, диагностика,
предупреждения, режим инспекции, полный скан, формирование отчётов.

Точки входа:
  • из run.py:             from ncheck.cli import main; main()
  • как модуль:            python -m ncheck ...
  • как скрипт (после setup): ncheck ...
"""

import json
import argparse
import os
import sys
from datetime import datetime

from ncheck import __version__, settings
from ncheck.utils import (
    Tee,
    _install_signal_handler,
    is_wsl,
    check_subnet_matches,
)
from ncheck.state import (
    load_known_devices,
    save_known_devices,
    cleanup_known_devices,
    update_known_devices,
    load_previous_snapshot,
    load_full_history,
    save_snapshot,
)
from ncheck.reports import (
    write_excel_report,
    write_json_report,
    write_html_dashboard,
    compute_changes,
)
from ncheck.scanner import build_snapshot
from ncheck.inspect import run_inspect_mode
from ncheck.diagnose import diagnose_environment
from ncheck.discovery import HAS_NMAP
from ncheck.enrichment import (
    HAS_HOSTLENS,
    HAS_MAC_VENDOR,
    HAS_SNMPGET,
    HAS_IMPACKET,
)


def _build_parser():
    """Собирает argparse. Вынесено отдельно — удобно тестировать/документировать."""
    parser = argparse.ArgumentParser(
        prog="ncheck",
        description="Сканер сети: ARP + пассивное обнаружение + порты + профили "
                    "устройств, Excel/JSON/HTML-отчёт, сравнение с прошлым "
                    "запуском, режим инспекции IP."
    )
    parser.add_argument("ip_positional", nargs="?", default=None,
                        help="IP для инспекции (эквивалент --ip)")
    parser.add_argument("-s", "--subnet",       default=settings.get("scan.subnet"))
    parser.add_argument("-f", "--history-file",
                        default=settings.get("storage.history_file"))
    parser.add_argument("-k", "--known-file",
                        default=settings.get("storage.known_devices_file"))
    parser.add_argument("-o", "--output",
                        default=settings.get("reports.default_excel"))

    parser.add_argument("--enrich-mode", choices=["fast", "normal", "deep"],
                        default=settings.get("scan.enrich_mode"))
    parser.add_argument("--passive-timeout", type=int,
                        default=settings.get("scan.passive_timeout"))
    parser.add_argument("--iface", default=None)
    parser.add_argument("--enable-ports", action="store_true")
    parser.add_argument("--ports", default=settings.get("scan.ports"))
    parser.add_argument("--nmap-args", default=settings.get("scan.nmap_args"))
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--ip", default=None,
                        help="Инспекция конкретного IP (можно несколько через запятую)")

    parser.add_argument("--check", action="store_true",
                        help="Только диагностика окружения и выход")
    parser.add_argument("--json", default=None, metavar="FILE",
                        help="Дополнительно сохранить отчёт в JSON")
    parser.add_argument("--html", default=None, metavar="FILE",
                        help="Дополнительно сохранить HTML-дашборд (например, dashboard.html)")
    parser.add_argument("--log", default=None, metavar="FILE",
                        help="Дублировать вывод в файл. Если имя без пути — "
                             f"сохраняется в {settings.get('storage.logs_dir')}/. "
                             "Пример: --log scan.log → "
                             f"{settings.get('storage.logs_dir')}/scan.log")
    parser.add_argument("--show-config", action="store_true",
                        help="Показать активную конфигурацию и выйти")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}",
                        help="Показать версию и выйти")

    return parser


def _setup_logging(log_arg):
    """Открывает лог-файл и вешает Tee на stdout/stderr.
    Имя без пути → кладём в logs/. Путь явный → создаём родительские директории.
    """
    try:
        log_path = log_arg
        if os.path.dirname(log_path) == "":
            logs_dir = settings.get("storage.logs_dir")
            os.makedirs(logs_dir, exist_ok=True)
            log_path = os.path.join(logs_dir, log_path)
        else:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)

        log_f = open(log_path, "w", encoding="utf-8")
        sys.stdout = Tee(sys.stdout, log_f)
        sys.stderr = Tee(sys.stderr, log_f)
        print(f"[i] Логирование в файл: {log_path}")
    except Exception as e:
        print(f"[!] Не удалось открыть лог-файл {log_arg}: {e}", file=sys.stderr)


def _downgrade_syn_scan_for_non_root(args):
    """Заменяет SYN-скан (-sS) на TCP-connect (-sT) без прав root.

    Возвращает True, если аргументы nmap были изменены.
    """
    if os.name == "nt" or not hasattr(os, "geteuid"):
        return False
    if os.geteuid() == 0:
        return False
    nmap_args = getattr(args, "nmap_args", "") or ""
    if "-sS" not in nmap_args:
        return False
    args.nmap_args = nmap_args.replace("-sS", "-sT")
    return True


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)

    # ---------- Новые административные команды ----------
    if argv and argv[0] == "migrate":
        argv = ["db", "migrate"] + argv[1:]

    if argv and argv[0] in {"db", "assets"}:
        from ncheck.admin_cli import main as admin_main
        sys.exit(admin_main(argv))

    # ---------- Старый режим сканирования ----------
    parser = _build_parser()
    args = parser.parse_args(argv)

    # ---------- Показ конфигурации ----------
    if args.show_config:
        print(f"Файл конфигурации: {settings.config_path() or 'встроенные значения'}")
        print(json.dumps(settings.as_dict(), ensure_ascii=False, indent=2))
        sys.exit(0)

    _install_signal_handler()

    # ---------- Логирование ----------
    if args.log:
        _setup_logging(args.log)

    # ---------- Объединение --ip и позиционного IP ----------
    ip_parts = []
    if args.ip:
        ip_parts.append(args.ip)
    if args.ip_positional:
        ip_parts.append(args.ip_positional)
    if ip_parts:
        args.ip = ",".join(ip_parts)

    # ---------- Диагностика окружения ----------
    if args.check:
        ok = diagnose_environment(args.subnet, args.iface)
        sys.exit(0 if ok else 1)

    if ((args.ip or args.enable_ports)
            and _downgrade_syn_scan_for_non_root(args)):
        print("[i] Без root SYN-скан (-sS) недоступен — "
              "используется TCP-connect скан (-sT).")

    # ---------- Предупреждения ----------
    if os.name != "nt" and os.geteuid() != 0:
        print("[!] Для ARP-сканирования и SYN-сканирования портов "
              "нужны права root (sudo).")
    if not HAS_HOSTLENS:
        print("[i] hostlens не найден — профиль будет ограничен MAC, "
              "hostname и OUI.")
    if not HAS_MAC_VENDOR:
        print("[i] mac-vendor-lookup не установлен — "
              "производитель по MAC не определяется.")
        print("    Установите: .venv/bin/pip install mac-vendor-lookup")

    # ---------- Проверка соответствия подсети интерфейсу ----------
    matching = check_subnet_matches(args.subnet)
    if not matching:
        print(f"[!] Подсеть {args.subnet} не совпадает ни с одним "
              f"локальным интерфейсом.")
        if is_wsl():
            print("[!] Похоже, WSL2 работает в режиме NAT — "
                  "ARP-скан реального LAN не сработает.")
            print("[!] Запустите: python run.py --check   — "
                  "там подробная инструкция.")
        print("[i] Скан продолжится, но результаты могут быть пустыми.")
        print()

    # ---------- Реестр известных устройств ----------
    known = load_known_devices(args.known_file)

    # ================================================================
    # РЕЖИМ ИНСПЕКЦИИ ОДНОГО/НЕСКОЛЬКИХ IP
    # ================================================================
    if args.ip:
        ips = [x.strip() for x in args.ip.split(",") if x.strip()]
        if not ips:
            print("[!] Не указан ни один IP", file=sys.stderr)
            sys.exit(1)

        # В режиме инспекции: полный диапазон портов + deep-обогащение
        if args.ports == settings.get("scan.ports"):
            args.ports = settings.get("scan.inspect_ports")
        if args.enrich_mode == "fast":
            print("[i] В режиме инспекции используется deep-обогащение.")
            args.enrich_mode = "deep"

        history = load_full_history(args.history_file)
        run_inspect_mode(ips, args, known, history)
        return

    # ================================================================
    # ПОЛНЫЙ СКАН ПОДСЕТИ
    # ================================================================
    if args.enable_ports and not HAS_NMAP:
        print("[i] python-nmap не установлен — сканирование портов "
              "будет пропущено.")

    print(f"[*] Старт сканирования: {args.subnet}")
    print(f"    Время: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    if not args.no_save:
        known = cleanup_known_devices(known)
    print(f"[i] Устройств в реестре: {len(known)}")

    # ---------- Снимок ----------
    try:
        current, online_devices = build_snapshot(
            args.subnet, known,
            enrich_mode=args.enrich_mode,
            passive_timeout=args.passive_timeout,
            interface=args.iface,
            enable_ports=args.enable_ports,
            ports_range=args.ports,
            nmap_args=args.nmap_args,
        )
    except Exception as e:
        print(f"\n[!] Ошибка сканирования: {e}", file=sys.stderr)
        sys.exit(1)

    previous = load_previous_snapshot(args.history_file)
    if not args.no_save:
        known = update_known_devices(known, online_devices,
                                     current["timestamp"])
        save_known_devices(known, args.known_file)
        # ---------- Сохранение в SQLite ----------
        try:
            from ncheck.db import save_snapshot_to_db

            save_snapshot_to_db(current, mode="scan")
            print("[+] База данных обновлена: "
                  f"{settings.get('storage.database')}")
        except Exception as e:
            print(f"[!] Ошибка записи в базу данных: {e}", file=sys.stderr)

    # ---------- Отчёты ----------
    print("[*] Фаза 4/4: Формирование отчёта")
    try:
        write_excel_report(current, previous, args.output, len(known))
        print(f"[+] Excel сохранён: {args.output}")
    except Exception as e:
        print(f"[!] Ошибка записи Excel: {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        try:
            write_json_report(current, previous, args.json, len(known))
            print(f"[+] JSON сохранён: {args.json}")
        except Exception as e:
            print(f"[!] Ошибка записи JSON: {e}", file=sys.stderr)

    if args.html:
        try:
            history_for_timeline = load_full_history(args.history_file)
            write_html_dashboard(current, history_for_timeline,
                                 args.html, len(known))
            print(f"[+] HTML-дашборд сохранён: {args.html}")
        except Exception as e:
            print(f"[!] Ошибка записи HTML: {e}", file=sys.stderr)

    # ---------- Итог ----------
    total     = current["total_hosts"]
    online    = current["online_count"]
    offline   = current["offline_count"]
    passive   = current.get("passive_count", 0)
    conflicts = [d for d in current["devices"] if d.get("conflict")]

    print("\n" + "-" * 50)
    print(f"Всего адресов                : {total}")
    print(f"В сети сейчас                : {online}")
    print(f"   из них только в трафике   : {passive}")
    print(f"Не в сети (известны, молчат) : {offline}")
    print(f"Свободно (никогда не видели) : {total - online - offline}")
    print(f"Конфликтов                   : {len(conflicts)}")
    for c in conflicts:
        print(f"   [!] {c['ip']} -> {', '.join(c['macs'])}")

    if previous:
        print(f"Изменений с прошлого раза    : "
              f"{len(compute_changes(previous, current))}")
    else:
        print("Предыдущий снимок не найден — сравнение не выполнялось.")

    if args.no_save:
        print("[i] --no-save: реестр и история не обновляются")
    else:
        save_snapshot(current, args.history_file)
        print(f"[+] Реестр обновлён: {args.known_file}  "
              f"(устройств: {len(known)})")
        print(f"[+] История обновлена: {args.history_file}")


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    parser = _build_parser()
    # Проверим, что все аргументы парсятся без ошибок
    test_cases = [
        [],
        ["--check"],
        ["--subnet", "10.0.0.0/24"],
        ["--ip", "192.168.12.1"],
        ["192.168.12.85"],  # позиционный
        ["--enable-ports", "--ports", "1-1000",
         "--nmap-args=-sT -T4"],
        ["--json", "out.json", "--html", "dash.html",
         "--log", "scan.log"],
        ["--no-save"],
        ["--ip", "192.168.12.1,192.168.12.2"],
    ]
    for tc in test_cases:
        try:
            ns = parser.parse_args(tc)
            ok = True
        except SystemExit:
            ok = False
        assert ok, f"Failed to parse: {tc}"
    print(f"[✓] argparse: {len(test_cases)} тестовых наборов разобраны")
    print(f"HAS_HOSTLENS  = {HAS_HOSTLENS}")
    print(f"HAS_MAC_VENDOR= {HAS_MAC_VENDOR}")
    print(f"HAS_SNMPGET   = {HAS_SNMPGET}")
    print(f"HAS_IMPACKET  = {HAS_IMPACKET}")
    print(f"HAS_NMAP      = {HAS_NMAP}")
    print("\nCLI готов к запуску. Используйте `run.py` или `python -m ncheck`.")