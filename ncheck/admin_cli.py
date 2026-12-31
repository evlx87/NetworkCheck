#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — административные команды.

Команды:
    ncheck db init
    ncheck db upgrade
    ncheck db status
    ncheck db migrate
    ncheck db fix-time
    ncheck db backup [--dir DIR] [--keep N] [--list]
    ncheck db retention [--list | --rollup [--from-month YYYY-MM]
                        [--keep-months N] [--dry-run]

    ncheck assets list
    ncheck assets show <target>
    ncheck assets edit <target>
    ncheck assets export
    ncheck assets inventory

    ncheck topology poll [--switch IP]...
    ncheck topology list [--switch IP]
    ncheck topology show <target>

Административные операции (изменение схемы БД, правка активов, экспорт)
логируются: действие и цель — на INFO, сбои — на ERROR/WARNING. Значения
секретов (токены, пароли) в логи не пишутся; при необходимости они
маскируются (например, token[:4] + '…').
"""

import argparse
import csv
import json
import logging
import sys
from pathlib import Path

from ncheck import backup as backup_mod
from ncheck import db, settings
from ncheck import assets as assets_mod
from ncheck import retention as retention_mod
from ncheck import topology as topology_mod
from ncheck.server import store as server_store
from ncheck.state import load_known_devices

logger = logging.getLogger(__name__)


TABLE_COLUMNS = [
    "id",
    "ip",
    "hostname",
    "friendly_name",
    "device_type",
    "inventory_number",
    "location",
    "responsible_person",
    "usage_status",
    "last_seen",
]


def _cell(value):
    """Безопасное преобразование значения ячейки в строку."""
    if value is None:
        return ""
    return str(value)


def _print_table(rows, columns):
    """Простой табличный вывод."""
    data = [dict(row) for row in rows]

    if not data:
        print("Нет данных.")
        return

    widths = {}

    for col in columns:
        widths[col] = len(col)

        for row in data:
            widths[col] = max(widths[col], len(_cell(row.get(col))))

    header = " | ".join(col.ljust(widths[col]) for col in columns)
    separator = "-+-".join("-" * widths[col] for col in columns)

    print(header)
    print(separator)

    for row in data:
        print(" | ".join(_cell(row.get(col)).ljust(widths[col]) for col in columns))


# ---------- db ----------
def cmd_db_init(args):
    database = settings.get("storage.database")
    logger.info("Команда db init: инициализация базы данных %s", database)
    try:
        applied = db.init_db()
    except db.SchemaVersionError as exc:
        logger.error("db init: несовместимая версия схемы: %s", exc)
        print(f"[!] {exc}")
        return 1
    logger.info("База данных инициализирована: %s (схема v%s)",
                database, db.SCHEMA_VERSION)
    print("[+] База данных инициализирована: "
          f"{settings.get('storage.database')}")
    print(f"[+] Версия схемы: {db.SCHEMA_VERSION}")
    if applied:
        print("[+] Применены миграции: "
              + ", ".join(f"v{version}" for version in applied))
    return 0


def cmd_db_upgrade(args):
    db_path = db.get_db_path()
    logger.info("Команда db upgrade: файл БД %s", db_path)

    print(f"Файл БД: {db_path}")

    if not db_path.exists():
        logger.info("db upgrade: база данных ещё не создана — пропуск")
        print("База данных ещё не создана.")
        print("Создайте командой: ncheck db init")
        return 0

    try:
        applied = db.init_db()
    except db.SchemaVersionError as exc:
        logger.error("db upgrade: несовместимая версия схемы: %s", exc)
        print(f"[!] {exc}")
        return 1

    if applied:
        logger.info("db upgrade: применены миграции: %s",
                    ", ".join(f"v{version}" for version in applied))
        print("[+] Применены миграции: "
              + ", ".join(f"v{version}" for version in applied))
        print("[i] Резервная копия прежней базы создана рядом с файлом "
              "(*.bak)")
    else:
        logger.debug("db upgrade: схема БД уже актуальна (v%s)",
                     db.SCHEMA_VERSION)
        print("[i] Схема уже актуальна.")

    print(f"[+] Версия схемы: {db.SCHEMA_VERSION}")
    return 0


def cmd_db_status(args):
    db_path = db.get_db_path()
    logger.debug("Команда db status: файл БД %s", db_path)

    print(f"Файл БД: {db_path}")

    if not db_path.exists():
        logger.info("db status: база данных ещё не создана")
        print("База данных ещё не создана.")
        print("Создайте командой: ncheck db init")
        return 0

    conn = db.get_connection()

    try:
        version = db.current_schema_version(conn)
        print(f"\nВерсия схемы: {version} (актуальная: {db.SCHEMA_VERSION})")

        if version < db.SCHEMA_VERSION:
            logger.warning(
                "Схема БД устарела: %s < %s — требуется db upgrade",
                version, db.SCHEMA_VERSION,
            )
            print("Требуется обновление: ncheck db upgrade")
        elif version > db.SCHEMA_VERSION:
            logger.warning(
                "Схема БД новее программы: %s > %s — обновите NetworkCheck",
                version, db.SCHEMA_VERSION,
            )
            print("Схема новее программы — обновите NetworkCheck.")

        server_version = server_store.server_schema_version(conn)

        if server_version:
            print(f"Версия схемы сервера: {server_version} "
                  f"(актуальная: {server_store.SERVER_SCHEMA_VERSION})")

        tables = [
            "devices",
            "mac_addresses",
            "assets",
            "labels",
            "events",
            "scan_runs",
            "scan_devices",
            "topology_switches",
            "switch_ports",
            "device_uplinks",
        ]

        counts = db.table_counts(conn, tables)

        print("\nТаблицы:")

        for table, count in counts.items():
            print(f"  {table:<15} : {count}")

        logger.debug("db status: подсчёт таблиц завершён (%d таблиц)",
                     len(counts))

    finally:
        conn.close()

    return 0


def cmd_db_migrate(args):
    logger.info("Команда db migrate: источник %s", args.known_file)
    known = load_known_devices(args.known_file)

    if not known:
        logger.info("db migrate: в файле %s нет устройств — пропуск",
                    args.known_file)
        print(f"[i] В файле {args.known_file} нет устройств.")
        return 0

    count = db.migrate_known_devices_to_db(known)
    logger.info("db migrate: перенесено устройств: %d (БД %s)",
                count, settings.get("storage.database"))

    print("[+] Миграция завершена.")
    print(f"[+] Устройств перенесено: {count}")
    print(f"[+] База данных: {settings.get('storage.database')}")

    return 0


def cmd_db_fix_time(args):
    db_path = db.get_db_path()
    logger.info("Команда db fix-time: файл БД %s", db_path)

    print(f"Файл БД: {db_path}")

    if not db_path.exists():
        logger.info("db fix-time: база данных ещё не создана — пропуск")
        print("База данных ещё не создана.")
        print("Создайте командой: ncheck db init")
        return 0

    counts = db.migrate_timestamps_to_utc(db_path)
    logger.info("db fix-time: метки времени приведены к UTC, "
                "обновлено значений: %d", counts["total"])

    print("[+] Миграция времени завершена.")
    print(f"[+] Обновлено значений: {counts['total']}")

    for table in ("devices", "mac_addresses", "assets", "scan_runs", "events"):
        print(f"  {table:<15} : {counts.get(table, 0)}")

    return 0


def cmd_db_backup(args):
    """Создать резервную копию БД или показать список копий (п. 3.3)."""
    backup_dir = args.dir or None
    if args.list:
        backups = backup_mod.list_backups(backup_dir=backup_dir)
        if not backups:
            print("[i] Резервных копий нет.")
            return 0
        print(f"[+] Резервные копии ({len(backups)}):")
        for path in backups:
            size = path.stat().st_size
            print(f"  {path.name}  ({size} байт)")
        return 0

    logger.info("Команда db backup: каталог %s", backup_dir or "по умолчанию")
    target = backup_mod.make_backup(
        backup_dir=backup_dir,
        keep=args.keep if args.keep is not None else None,
    )
    if target is None:
        print("[!] Резервная копия не создана (см. сообщения выше).")
        return 1
    print(f"[+] Резервная копия создана: {target}")
    return 0


def cmd_db_retention(args):
    """Месячные агрегаты и сжатие scan_devices (п. 3.4).

    ``--list`` — показать агрегаты monthly_stats; ``--rollup`` — только
    пересчитать агрегаты (идемпотентно); иначе — применить политику
    ``[retention]`` (роллап + сжатие по ``scan_devices_keep_months``).
    ``--keep-months`` переопределяет срок хранения, ``--dry-run`` —
    только отчёт, без записи в БД.
    """
    if args.list:
        conn = db.get_connection()
        try:
            items, total = retention_mod.list_monthly_stats(conn)
        finally:
            conn.close()
        if not items:
            print("[i] Месячных агрегатов пока нет.")
            print("    Рассчитать: ncheck db retention --rollup")
            return 0
        print(f"[+] Месячные агрегаты ({total}):")
        _print_table(
            items,
            ["month", "scans_total", "devices_seen", "online_pct",
             "events_total", "computed_at"],
        )
        return 0

    if args.rollup:
        conn = db.get_connection()
        try:
            result = retention_mod.rollup_monthly(
                conn, from_month=args.from_month)
        except ValueError as exc:
            print(f"[!] {exc}")
            return 1
        finally:
            conn.close()
        span = (f" (с {result['from']} по {result['to']})"
                if result["months"] else "")
        print(f"[+] Агрегаты пересчитаны: месяцев {result['months']}{span}")
        return 0

    summary = retention_mod.apply_retention(
        dry_run=args.dry_run, keep_months=args.keep_months)
    if summary.get("skipped"):
        print(f"[i] {summary['skipped']}.")
        print("    Ручной запуск: ncheck db retention --rollup (агрегаты)")
        print("    или --keep-months N (сжатие scan_devices).")
        return 0
    if args.dry_run:
        print("[+] Просмотр (dry-run): данные не изменялись.")
    print(f"[+] Агрегаты пересчитаны: месяцев {summary['rollup_months']}")
    if summary["keep_months"] > 0:
        print(f"[+] Сжатие scan_devices: хранение "
              f"{summary['keep_months']} мес. "
              f"(граница {summary['cutoff_month']}): "
              f"удалено строк {summary['deleted']} "
              f"(старых сканов: {summary['runs']})")
    else:
        print("[i] Сжатие scan_devices выключено "
              "(retention.scan_devices_keep_months = 0).")
    return 0


# ---------- assets ----------
def cmd_assets_list(args):
    db.ensure_db()
    conn = db.get_connection()

    try:
        rows = assets_mod.list_assets(
            conn,
            search=args.search,
            status=args.status,
            location=args.location,
            responsible=args.responsible,
            category=args.category,
            unregistered=args.unregistered,
        )
        logger.debug("assets list: найдено записей: %d", len(rows))

        if args.format == "json":
            print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
        else:
            _print_table(rows, TABLE_COLUMNS)

    finally:
        conn.close()

    return 0


def cmd_assets_show(args):
    db.ensure_db()
    conn = db.get_connection()

    try:
        device = assets_mod.find_device(conn, args.target)

        if not device:
            logger.warning("assets show: устройство не найдено: %s",
                           args.target)
            print(f"[!] Устройство не найдено: {args.target}")
            return 1

        asset = assets_mod.get_asset(conn, device["id"])
        logger.debug("assets show: актив устройства %s найден", args.target)

        print(json.dumps(dict(asset), ensure_ascii=False, indent=2))

    finally:
        conn.close()

    return 0


def cmd_assets_edit(args):
    db.ensure_db()
    conn = db.get_connection()

    try:
        device = assets_mod.find_device(conn, args.target)

        if not device:
            logger.warning("assets edit: устройство не найдено: %s",
                           args.target)
            print(f"[!] Устройство не найдено: {args.target}")
            return 1

        fields = {}

        for field in assets_mod.ASSET_FIELDS:
            value = getattr(args, field, None)

            if value is not None:
                fields[field] = value

        if not fields:
            logger.warning("assets edit: для устройства %s не указано "
                           "ни одного поля", args.target)
            print("[i] Не указано ни одного поля для обновления.")
            print("Используйте --help для списка доступных параметров.")
            return 1

        try:
            assets_mod.set_asset(conn, device["id"], fields)
        except ValueError as exc:
            logger.warning("assets edit: отклонены значения: %s", exc)
            print(f"[!] {exc}")
            return 1
        # Логируем только имена полей — значения могут содержать
        # персональные данные и секреты.
        logger.info("assets edit: актив обновлён, устройство %s (id %s), "
                    "поля: %s",
                    device["current_ip"], device["id"],
                    ", ".join(sorted(fields)))

        asset = assets_mod.get_asset(conn, device["id"])

        print(f"[+] Актив обновлён для устройства: {device['current_ip']}")
        print(json.dumps(dict(asset), ensure_ascii=False, indent=2))

    finally:
        conn.close()

    return 0


def cmd_assets_export(args):
    db.ensure_db()
    conn = db.get_connection()

    try:
        rows = assets_mod.list_assets(
            conn,
            search=args.search,
            status=args.status,
            location=args.location,
            responsible=args.responsible,
            category=args.category,
            unregistered=args.unregistered,
        )

        output = args.output

        if not output:
            output = "assets.json" if args.format == "json" else "assets.csv"

        output_path = Path(output)

        if output_path.parent and not output_path.parent.exists():
            output_path.parent.mkdir(parents=True, exist_ok=True)

        if args.format == "json":
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(
                    [dict(r) for r in rows],
                    f,
                    ensure_ascii=False,
                    indent=2,
                )
        else:
            with open(output_path, "w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=assets_mod.LIST_FIELDS,
                    extrasaction="ignore",
                )

                writer.writeheader()

                for row in rows:
                    writer.writerow(dict(row))

        logger.info("assets export: выгружено записей: %d в %s (формат %s)",
                    len(rows), output_path, args.format)

        print(f"[+] Экспорт завершён: {output_path}")

    finally:
        conn.close()

    return 0


# Колонки табличного вывода инвентаризационного отчёта (пункт 5.4).
INVENTORY_TABLE_COLUMNS = [
    "id", "ip", "hostname", "inventory_number", "department",
    "responsible_person", "purchase_date", "purchase_price",
    "warranty_until", "writeoff_date", "decommission_reason",
]


def cmd_assets_inventory(args):
    """Инвентаризационный отчёт: купленные/списанные за период."""
    db.ensure_db()
    conn = db.get_connection()

    try:
        try:
            items, total = assets_mod.inventory_report(
                conn,
                kind=args.kind,
                date_from=args.date_from,
                date_to=args.date_to,
            )
        except ValueError as exc:
            logger.warning("assets inventory: %s", exc)
            print(f"[!] {exc}")
            return 1

        if args.format == "json":
            print(json.dumps({"items": items, "total": total},
                             ensure_ascii=False, indent=2))
        else:
            _print_table(items, INVENTORY_TABLE_COLUMNS)
            print(f"Всего за период: {total}")

    finally:
        conn.close()

    return 0


# ---------- topology ----------
# Колонки табличного вывода привязок (пункт 5.3).
UPLINK_TABLE_COLUMNS = [
    "ip", "hostname", "friendly_name", "mac",
    "switch_ip", "if_index", "port_name", "last_seen",
]


def _topology_switches(args):
    """Коммутаторы для опроса: --switch или topology.switches."""
    switches = [str(item).strip() for item in (args.switch or [])
                if str(item).strip()]
    if not switches:
        switches = [
            str(item).strip()
            for item in (settings.get("topology.switches") or [])
            if str(item).strip()
        ]
    return switches


def cmd_topology_poll(args):
    """SNMP-опрос коммутаторов: порты и привязки устройств (п. 5.3)."""
    switches = _topology_switches(args)
    if not switches:
        logger.warning("topology poll: список коммутаторов пуст")
        print("[!] Коммутаторы не заданы: укажите --switch IP или")
        print("    секцию [topology] switches в конфигурации.")
        return 1

    db.ensure_db()
    conn = db.get_connection()
    try:
        summary = topology_mod.poll_topology(conn, switches=switches)
    finally:
        conn.close()

    if args.format == "json":
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    for switch_ip, reason in summary["errors"].items():
        print(f"[!] {switch_ip}: {reason}")
    print(f"[+] Опрошено коммутаторов: {summary['switches_polled']}"
          f"/{len(switches)}")
    print(f"[+] Портов: {summary['ports_total']},"
          f" привязок: {summary['bindings']},"
          f" изменений привязок: {len(summary['changed'])}")
    for change in summary["changed"]:
        who = change["ip"] or f"device {change['device_id']}"
        print(f"    {who} ({change['mac']}): {change['old'] or '—'}"
              f" → {change['new']}")
    return 0


def cmd_topology_list(args):
    """Список привязок устройств к портам коммутаторов."""
    db.ensure_db()
    conn = db.get_connection()
    try:
        items, total = topology_mod.list_uplinks(conn, switch_ip=args.switch)
        if args.format == "json":
            print(json.dumps({"items": items, "total": total},
                             ensure_ascii=False, indent=2))
        else:
            _print_table(items, UPLINK_TABLE_COLUMNS)
            print(f"Всего привязок: {total}")
    finally:
        conn.close()
    return 0


def cmd_topology_show(args):
    """Привязка устройства к порту коммутатора."""
    db.ensure_db()
    conn = db.get_connection()
    try:
        device = assets_mod.find_device(conn, args.target)
        if not device:
            logger.warning("topology show: устройство не найдено: %s",
                           args.target)
            print(f"[!] Устройство не найдено: {args.target}")
            return 1
        uplink = topology_mod.get_uplink(conn, device["id"])
        if not uplink:
            print("[i] Привязка к коммутатору не найдена."
                  " Выполните ncheck topology poll.")
            return 0
        print(json.dumps(uplink, ensure_ascii=False, indent=2))
    finally:
        conn.close()
    return 0


# ---------- parser ----------
def add_asset_filters(parser):
    """Общие фильтры для list/export."""
    parser.add_argument("--search", help="Поиск по любым полям")
    parser.add_argument("--status", help="Статус устройства")
    parser.add_argument("--location", help="Расположение")
    parser.add_argument("--responsible", help="Ответственный")
    parser.add_argument("--category", help="Категория устройства")
    parser.add_argument(
        "--unregistered",
        action="store_true",
        help="Только устройства без инвентарного номера",
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ncheck",
        description="Административные команды NetworkCheck: база данных и активы.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # ---------- db ----------
    db_parser = sub.add_parser("db", help="Работа с базой данных")
    db_sub = db_parser.add_subparsers(dest="db_command", required=True)

    db_sub.add_parser("init", help="Создать схему базы данных")
    db_sub.add_parser(
        "upgrade",
        help="Применить недостающие миграции схемы",
    )
    db_sub.add_parser("status", help="Показать состояние базы данных")

    db_migrate = db_sub.add_parser(
        "migrate",
        help="Миграция known_devices.json в SQLite",
    )
    db_migrate.add_argument(
        "--known-file",
        default=settings.get("storage.known_devices_file"),
        help="Путь к known_devices.json",
    )

    db_sub.add_parser(
        "fix-time",
        help="Перевести сохранённые метки времени в UTC",
    )

    db_backup = db_sub.add_parser(
        "backup",
        help="Резервная копия базы данных (целостность + ротация)",
    )
    db_backup.add_argument(
        "--dir",
        default=None,
        help="Каталог копий (по умолчанию backup.dir или <каталог БД>/backups)",
    )
    db_backup.add_argument(
        "--keep",
        type=int,
        default=None,
        help="Сколько последних копий хранить (по умолчанию backup.keep)",
    )
    db_backup.add_argument(
        "--list",
        action="store_true",
        help="Показать список существующих копий и выйти",
    )

    db_retention = db_sub.add_parser(
        "retention",
        help="Месячные агрегаты (monthly_stats) и сжатие scan_devices "
             "(п. 3.4)",
    )
    db_retention.add_argument(
        "--list",
        action="store_true",
        help="Показать месячные агрегаты и выйти",
    )
    db_retention.add_argument(
        "--rollup",
        action="store_true",
        help="Только пересчитать месячные агрегаты (идемпотентно)",
    )
    db_retention.add_argument(
        "--from-month",
        dest="from_month",
        default=None,
        help="Месяц начала пересчёта YYYY-MM (для --rollup)",
    )
    db_retention.add_argument(
        "--keep-months",
        dest="keep_months",
        type=int,
        default=None,
        help="Переопределить retention.scan_devices_keep_months "
             "(срок хранения строк scan_devices в месяцах)",
    )
    db_retention.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Показать, что будет удалено, ничего не удаляя",
    )

    # ---------- assets ----------
    assets_parser = sub.add_parser("assets", help="Работа с активами")
    assets_sub = assets_parser.add_subparsers(dest="assets_command", required=True)

    # assets list
    assets_list = assets_sub.add_parser("list", help="Список активов")
    add_asset_filters(assets_list)
    assets_list.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Формат вывода",
    )

    # assets show
    assets_show = assets_sub.add_parser("show", help="Показать актив")
    assets_show.add_argument(
        "target",
        help="ID, IP или MAC устройства",
    )

    # assets edit
    assets_edit = assets_sub.add_parser("edit", help="Редактировать актив")
    assets_edit.add_argument(
        "target",
        help="ID, IP или MAC устройства",
    )

    assets_edit.add_argument("--inventory-number", dest="inventory_number")
    assets_edit.add_argument("--location", dest="location")
    assets_edit.add_argument("--building", dest="building")
    assets_edit.add_argument("--rack", dest="rack")
    assets_edit.add_argument("--room", dest="room")
    assets_edit.add_argument("--department", dest="department")
    assets_edit.add_argument("--responsible", dest="responsible_person")
    assets_edit.add_argument("--category", dest="device_category")
    assets_edit.add_argument("--usage-status", dest="usage_status")
    assets_edit.add_argument("--purchase-date", dest="purchase_date")
    assets_edit.add_argument("--purchase-price", dest="purchase_price")
    assets_edit.add_argument("--warranty-until", dest="warranty_until")
    assets_edit.add_argument("--writeoff-date", dest="writeoff_date")
    assets_edit.add_argument("--decommission-reason",
                             dest="decommission_reason")
    assets_edit.add_argument("--notes", dest="notes")

    # assets export
    assets_export = assets_sub.add_parser("export", help="Экспорт активов")
    add_asset_filters(assets_export)
    assets_export.add_argument(
        "--format",
        choices=["csv", "json"],
        default="csv",
        help="Формат экспорта",
    )
    assets_export.add_argument(
        "--output",
        help="Имя выходного файла",
    )

    # assets inventory
    assets_inventory = assets_sub.add_parser(
        "inventory",
        help="Инвентаризационный отчёт: купленные/списанные за период",
    )
    assets_inventory.add_argument(
        "--kind",
        choices=["purchased", "decommissioned"],
        default="purchased",
        help="purchased — по дате закупки; decommissioned — по дате"
             " списания",
    )
    assets_inventory.add_argument(
        "--from",
        dest="date_from",
        help="Начало периода включительно (ISO-дата YYYY-MM-DD)",
    )
    assets_inventory.add_argument(
        "--to",
        dest="date_to",
        help="Конец периода включительно (ISO-дата YYYY-MM-DD)",
    )
    assets_inventory.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Формат вывода",
    )

    # ---------- topology ----------
    topology_parser = sub.add_parser(
        "topology",
        help="Топология сети: порты коммутаторов и привязки устройств"
             " (пункт 5.3)",
    )
    topology_sub = topology_parser.add_subparsers(
        dest="topology_command", required=True,
    )

    topology_poll = topology_sub.add_parser(
        "poll",
        help="SNMP-опрос коммутаторов (ifTable + FDB-таблица)",
    )
    topology_poll.add_argument(
        "--switch",
        action="append",
        default=None,
        metavar="IP",
        help="IP коммутатора (можно несколько); по умолчанию —"
             " topology.switches из конфигурации",
    )
    topology_poll.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Формат вывода сводки",
    )

    topology_list = topology_sub.add_parser(
        "list",
        help="Привязки устройств к портам коммутаторов",
    )
    topology_list.add_argument(
        "--switch",
        default=None,
        metavar="IP",
        help="Фильтр по IP коммутатора",
    )
    topology_list.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Формат вывода",
    )

    topology_show = topology_sub.add_parser(
        "show",
        help="Привязка устройства к порту коммутатора",
    )
    topology_show.add_argument(
        "target",
        help="ID, IP, MAC или имя устройства",
    )

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    logger.debug("Административная команда: %s", " ".join(argv or []))

    if args.command == "db":
        if args.db_command == "init":
            return cmd_db_init(args)

        if args.db_command == "upgrade":
            return cmd_db_upgrade(args)

        if args.db_command == "status":
            return cmd_db_status(args)

        if args.db_command == "migrate":
            return cmd_db_migrate(args)

        if args.db_command == "fix-time":
            return cmd_db_fix_time(args)

        if args.db_command == "backup":
            return cmd_db_backup(args)

        if args.db_command == "retention":
            return cmd_db_retention(args)

    if args.command == "assets":
        if args.assets_command == "list":
            return cmd_assets_list(args)

        if args.assets_command == "show":
            return cmd_assets_show(args)

        if args.assets_command == "edit":
            return cmd_assets_edit(args)

        if args.assets_command == "export":
            return cmd_assets_export(args)

        if args.assets_command == "inventory":
            return cmd_assets_inventory(args)

    if args.command == "topology":
        if args.topology_command == "poll":
            return cmd_topology_poll(args)

        if args.topology_command == "list":
            return cmd_topology_list(args)

        if args.topology_command == "show":
            return cmd_topology_show(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
