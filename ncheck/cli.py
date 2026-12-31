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
import logging
import os
import sys
from datetime import datetime

from ncheck import __version__, settings
from ncheck.logging_config import configure_logging
from ncheck.utils import (
    _install_signal_handler,
    is_wsl,
    check_subnet_matches,
)
from ncheck.state import (
    cleanup_known_devices,
    update_known_devices,
)
from ncheck.db import (
    load_history_from_db,
    load_known_devices_from_db,
    load_previous_snapshot_from_db,
    save_snapshot_to_db,
)
from ncheck.reports import (
    write_excel_report,
    write_json_report,
    write_html_dashboard,
    write_pdf_report,
    compute_changes,
)
from ncheck.scanner import build_snapshot
from ncheck.inspect import run_inspect_mode
from ncheck.diagnose import diagnose_environment
from ncheck.discovery import (HAS_NMAP, has_raw_capability,
                                prepare_nmap_args)
from ncheck.enrichment import (
    HAS_HOSTLENS,
    HAS_MAC_VENDOR,
    HAS_SNMPGET,
    HAS_IMPACKET,
)

logger = logging.getLogger(__name__)


def _build_parser():
    """Собирает argparse. Вынесено отдельно — удобно тестировать/документировать."""
    parser = argparse.ArgumentParser(
        prog="ncheck",
        description="Сканер сети: ARP + пассивное обнаружение + порты + профили "
                    "устройств, Excel/JSON/HTML/PDF-отчёт, сравнение с прошлым "
                    "запуском, режим инспекции IP."
    )
    parser.add_argument("ip_positional", nargs="?", default=None,
                        help="IP для инспекции (эквивалент --ip)")
    parser.add_argument("-s", "--subnet",       default=settings.get("scan.subnet"))
    parser.add_argument("-f", "--history-file",
                        default=settings.get("storage.history_file"),
                        help="Устаревший путь к JSON-истории: история сканов "
                             "хранится в SQLite (storage.database)")
    parser.add_argument("-k", "--known-file",
                        default=settings.get("storage.known_devices_file"),
                        help="Устаревший путь к JSON-реестру: реестр устройств "
                             "хранится в SQLite (storage.database)")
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
    parser.add_argument("--pdf", default=None, metavar="FILE",
                        help="Дополнительно сохранить PDF-отчёт по скану")
    parser.add_argument("--log", default=None, metavar="FILE",
                        help="Дополнительно писать лог в файл. Если имя без пути — "
                             f"сохраняется в {settings.get('storage.logs_dir')}/. "
                             "Пример: --log scan.log → "
                             f"{settings.get('storage.logs_dir')}/scan.log")
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument("-v", "--verbose", action="count", default=0,
                           help="Подробный вывод: отладочные сообщения (DEBUG) в stderr")
    verbosity.add_argument("-q", "--quiet", action="store_true",
                           help="Тихий режим: только предупреждения и ошибки (WARNING)")
    parser.add_argument("--show-config", action="store_true",
                         help="Показать активную конфигурацию и выйти")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}",
                        help="Показать версию и выйти")

    return parser


def _resolve_log_level(args):
    """-v/--verbose → DEBUG, -q/--quiet → WARNING.

    Без флагов — уровень из переменной окружения NCHECK_LOG_LEVEL
    (settings.env_log_level), по умолчанию INFO.
    """
    if getattr(args, "quiet", False):
        return logging.WARNING
    if getattr(args, "verbose", 0):
        return logging.DEBUG
    return settings.env_log_level(logging.INFO)


def _resolve_log_path(log_arg):
    """Имя без пути → logs/. Явный путь → создаём родительские директории."""
    if os.path.dirname(log_arg) == "":
        logs_dir = settings.get("storage.logs_dir")
        os.makedirs(logs_dir, exist_ok=True)
        return os.path.join(logs_dir, log_arg)
    os.makedirs(os.path.dirname(log_arg), exist_ok=True)
    return log_arg


def _setup_logging(log_arg, level=logging.INFO):
    """Настраивает логирование: консоль (stderr) + файл при log_arg.

    sys.stdout/sys.stderr не подменяются (Tee удалён). Возвращает путь
    к лог-файлу или None, если файл не задан/не открылся.
    """
    log_path = None
    try:
        if log_arg:
            log_path = _resolve_log_path(log_arg)
        configure_logging(level=level, log_file=log_path)
    except OSError as e:
        configure_logging(level=level)
        logger.warning("Не удалось открыть лог-файл %s: %s", log_arg, e)
        return None
    if log_path:
        logger.info("Логирование в файл: %s (уровень %s)",
                    log_path, logging.getLevelName(level))
    else:
        logger.debug("Логирование в консоль, уровень %s",
                     logging.getLevelName(level))
    return log_path


def _downgrade_syn_scan_for_non_root(args):
    """Подстройка nmap-аргументов под уровень привилегий (делегат).

    Центральная логика — ncheck.discovery.prepare_nmap_args: добавляет
    --privileged при наличии CAP_NET_RAW либо заменяет -sS на -sT без
    привилегий. Возвращает True, если аргументы были изменены.
    """
    if os.name == "nt" or not hasattr(os, "geteuid"):
        return False
    euid = os.geteuid()
    new_args, changed = prepare_nmap_args(
        getattr(args, "nmap_args", None), euid=euid)
    if changed:
        args.nmap_args = new_args
    return changed


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    logger.debug("Аргументы CLI: %s", " ".join(argv))

    # ---------- Новые административные команды ----------
    if argv and argv[0] == "migrate":
        argv = ["db", "migrate"] + argv[1:]

    if argv and argv[0] in {"db", "assets", "topology"}:
        from ncheck.admin_cli import main as admin_main
        sys.exit(admin_main(argv))

    if argv and argv[0] == "free-ips":
        from ncheck.freeips import cli_main
        sys.exit(cli_main(argv))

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
    _setup_logging(args.log, level=_resolve_log_level(args))
    logger.info("Файл конфигурации: %s",
                settings.config_path() or "встроенные значения")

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
        if not ok:
            logger.error("Диагностика окружения выявила проблемы")
        sys.exit(0 if ok else 1)

    if args.ip or args.enable_ports:
        _downgrade_syn_scan_for_non_root(args)

    # ---------- Предупреждения ----------
    if os.name != "nt" and os.geteuid() != 0 and not has_raw_capability():
        logger.warning("Не-root и нет CAP_NET_RAW: ARP/SYN-скан ограничен "
                       "(connect-режим). Выдайте CAP_NET_RAW или root — "
                       "см. docs/deployment.md.")
    if not HAS_HOSTLENS:
        logger.info("hostlens не найден — профиль будет ограничен MAC, "
                    "hostname и OUI.")
    if not HAS_MAC_VENDOR:
        logger.info("mac-vendor-lookup не установлен — производитель по MAC "
                    "не определяется. Установите: .venv/bin/pip install "
                    "mac-vendor-lookup")

    # ---------- Проверка соответствия подсети интерфейсу ----------
    matching = check_subnet_matches(args.subnet)
    if not matching:
        logger.warning("Подсеть %s не совпадает ни с одним локальным интерфейсом.",
                       args.subnet)
        if is_wsl():
            logger.warning("Похоже, WSL2 работает в режиме NAT — ARP-скан "
                           "реального LAN не сработает. Запустите: "
                           "ncheck --check — там подробная инструкция.")
        logger.info("Скан продолжится, но результаты могут быть пустыми.")

    # ---------- Реестр известных устройств ----------
    known = load_known_devices_from_db()

    # ================================================================
    # РЕЖИМ ИНСПЕКЦИИ ОДНОГО/НЕСКОЛЬКИХ IP
    # ================================================================
    if args.ip:
        ips = [x.strip() for x in args.ip.split(",") if x.strip()]
        if not ips:
            logger.error("Не указан ни один IP")
            sys.exit(1)

        logger.info("Режим инспекции: IP %s", ", ".join(ips))

        # В режиме инспекции: полный диапазон портов + deep-обогащение
        if args.ports == settings.get("scan.ports"):
            args.ports = settings.get("scan.inspect_ports")
        if args.enrich_mode == "fast":
            logger.info("В режиме инспекции используется deep-обогащение.")
            args.enrich_mode = "deep"

        history = load_history_from_db()
        run_inspect_mode(ips, args, known, history)
        return

    # ================================================================
    # ПОЛНЫЙ СКАН ПОДСЕТИ
    # ================================================================
    if args.enable_ports and not HAS_NMAP:
        logger.info("python-nmap не установлен — сканирование портов "
                    "будет пропущено.")

    logger.info("Старт сканирования: %s", args.subnet)
    logger.info("Время: %s", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    if not args.no_save:
        known = cleanup_known_devices(known)
    logger.info("Устройств в реестре: %d", len(known))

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
        logger.error("Ошибка сканирования: %s", e)
        sys.exit(1)

    previous = load_previous_snapshot_from_db()
    if not args.no_save:
        known = update_known_devices(known, online_devices,
                                     current["timestamp"])
        # ---------- Сохранение в SQLite (единый источник истины) ----------
        try:
            save_snapshot_to_db(current, mode="scan")
            logger.info("База данных обновлена: %s",
                        settings.get("storage.database"))
        except Exception as e:
            logger.error("Ошибка записи в базу данных: %s", e)

    # ---------- Отчёты ----------
    logger.info("Фаза 4/4: Формирование отчёта")
    try:
        write_excel_report(current, previous, args.output, len(known))
        logger.info("Excel сохранён: %s", args.output)
    except Exception as e:
        logger.error("Ошибка записи Excel: %s", e)
        sys.exit(1)

    if args.json:
        try:
            write_json_report(current, previous, args.json, len(known))
            logger.info("JSON сохранён: %s", args.json)
        except Exception as e:
            logger.error("Ошибка записи JSON: %s", e)

    if args.html:
        try:
            history_for_timeline = load_history_from_db()
            write_html_dashboard(current, history_for_timeline,
                                 args.html, len(known))
            logger.info("HTML-дашборд сохранён: %s", args.html)
        except Exception as e:
            logger.error("Ошибка записи HTML: %s", e)

    if args.pdf:
        try:
            write_pdf_report(current, previous, args.pdf, len(known))
            logger.info("PDF сохранён: %s", args.pdf)
        except Exception as e:
            logger.error("Ошибка записи PDF: %s", e)

    # ---------- Итог ----------
    total     = current.get("total_hosts")
    online    = current["online_count"]
    offline   = current["offline_count"]
    passive   = current.get("passive_count", 0)
    conflicts = [d for d in current["devices"] if d.get("conflict")]

    logger.info(
        "Итог сканирования %s: в сети %d (пассивных %d), не в сети %d, "
        "конфликтов %d",
        args.subnet, online, passive, offline, len(conflicts),
    )

    # IPv6 (этап 3.6): total_hosts = None — «всего адресов» и «свободно»
    # не вычисляются.
    total_line = (
        f"Всего адресов                : {total}"
        if isinstance(total, int)
        else "Всего адресов                : не оценивается (IPv6)"
    )
    free_line = (
        f"Свободно (никогда не видели) : {total - online - offline}"
        if isinstance(total, int)
        else "Свободно (никогда не видели) : —"
    )

    print("\n" + "-" * 50)
    print(total_line)
    print(f"В сети сейчас                : {online}")
    print(f"   из них только в трафике   : {passive}")
    print(f"Не в сети (известны, молчат) : {offline}")
    print(free_line)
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
        # Единый источник истины — только SQLite. JSON-реестр/история не пишем.
        print(f"[+] База данных обновлена: {settings.get('storage.database')}")
        print(f"[+] Реестр устройств и история сканов — в SQLite "
              f"(записей в реестре: {len(known)})")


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
    print("\nCLI готов к запуску. Используйте `ncheck` или `python -m ncheck`.")
