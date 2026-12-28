#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Отчёт о свободных IP-адресах (направление 1 плана развития, v2.2.0).

Честная модель статусов адреса в подсети:

* ``occupied`` — подтверждён последним сканом этой подсети (устройство
  ответило со статусом occupied или conflict);
* ``suspect`` — есть в реестре устройств (последний известный IP), но не
  подтверждён последним сканом: возможен статический адрес или выключенное
  устройство;
* ``reserved`` — из списка ``free_ips.reserved`` (шлюзы, DHCP-пулы,
  серверное оборудование);
* ``free`` — никогда не встречался ни в сканах, ни в реестре: кандидат на
  назначение. Это *кандидат*, а не гарантия: адрес мог быть занят
  статикой, которую сканер не видел.

Источники данных — клиентская база SQLite (таблицы ``devices``,
``scan_runs``, ``scan_devices``). Отчёт строится по последнему скану каждой
подсети; если сканов ещё не было, все реестровые адреса попадают в
``suspect``.

Ограничения (честно): только IPv4 — активный перебор IPv6 /64 невыполним,
такие подсети помечаются «данные неполные»; подсети крупнее /16 не
обрабатываются (отчёт нереалистично тяжёл).

Запуск:
    ncheck free-ips                         # все подсети из конфигурации
    ncheck free-ips -s 10.0.0.0/24          # конкретная подсеть (можно несколько)
    ncheck free-ips --json free.json        # машинный формат в файл
    ncheck free-ips --reserved 10.0.0.0/28  # добавка к reserved из конфига
"""

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from ncheck import db, settings
from ncheck.config import STATUS_CONFLICT, STATUS_OCCUPIED
from ncheck.timeutil import now_iso

# Статусы адреса в отчёте ( occupied берётся из смыслов сканера, но здесь
# собственный словарь — отчёт живёт отдельно от кодов статусов устройств).
STATUS_SUSPECT = "suspect"
STATUS_RESERVED = "reserved"
STATUS_FREE = "free"

# Подсети крупнее этого числа адресов не обрабатываем: /16 — уже ~65 тыс.
# адресов, разумный предел для отчёта.
MAX_REPORT_ADDRESSES = 65536

# Ограничения табличного вывода (в JSON списки всегда полные).
_MAX_BLOCKS_SHOWN = 40
_MAX_SUSPECTS_SHOWN = 20


class FreeIpError(ValueError):
    """Ошибка построения отчёта (нет подсетей, БД пуста, подсеть огромна)."""


class ReservedRanges:
    """Зарезервированные адреса как набор включительных целых интервалов.

    Одиночный адрес, CIDR и диапазон «начало-конец» однородно приводятся к
    интервалам [start, end] целочисленных значений — проверка вхождения
    сводится к сравнению, а перекрывающиеся резервации не учитываются
    дважды (каждый адрес проверяется один раз при классификации).
    """

    __slots__ = ("_ranges",)

    def __init__(self, ranges=()):
        self._ranges = sorted((int(a), int(b)) for a, b in ranges)

    @classmethod
    def parse(cls, specs):
        """Список спецификаторов -> ``ReservedRanges``.

        Форматы каждого элемента:
        * одиночный адрес: ``10.0.0.1``;
        * CIDR: ``10.0.0.0/28``;
        * диапазон: ``10.0.0.10-10.0.0.20`` (границы одного семейства
          адресов, порядок «начало-конец» обязателен).

        Пустые элементы игнорируются; некорректный спецификатор вызывает
        ``ValueError`` с человеческим сообщением и именем проблемы.
        """
        ranges = []
        for raw in specs or []:
            spec = str(raw).strip()
            if not spec:
                continue
            try:
                if "/" in spec:
                    network = ipaddress.ip_network(spec, strict=False)
                    ranges.append(
                        (network.network_address, network.broadcast_address)
                    )
                elif "-" in spec:
                    left, _, right = spec.partition("-")
                    start = ipaddress.ip_address(left.strip())
                    end = ipaddress.ip_address(right.strip())
                    if start.version != end.version:
                        raise ValueError(
                            "границы диапазона относятся к разным семействам адресов"
                        )
                    if int(start) > int(end):
                        raise ValueError("начало диапазона больше его конца")
                    ranges.append((start, end))
                else:
                    address = ipaddress.ip_address(spec)
                    ranges.append((address, address))
            except ValueError as exc:
                raise ValueError(
                    f"Некорректный спецификатор free_ips.reserved {spec!r}: {exc}"
                ) from exc
        return cls(ranges)

    def contains_int(self, value):
        """Попадает ли целочисленное значение адреса в reservations."""
        return any(start <= value <= end for start, end in self._ranges)

    def contains(self, ip):
        return self.contains_int(int(ipaddress.ip_address(ip)))

    def __bool__(self):
        return bool(self._ranges)


def _to_blocks(values):
    """Отсортированный список целых адресов -> список связных блоков."""
    blocks = []
    for value in values:
        if blocks and value == blocks[-1][1] + 1:
            blocks[-1][1] = value
        else:
            blocks.append([value, value])
    return [
        {
            "start": str(ipaddress.ip_address(start)),
            "end": str(ipaddress.ip_address(end)),
            "count": end - start + 1,
        }
        for start, end in blocks
    ]


def _latest_run(conn, subnet):
    """Последний скан указанной подсети (по обоим формам имени CIDR)."""
    row = conn.execute(
        "SELECT id, started_at FROM scan_runs WHERE subnet IN (?, ?)"
        " ORDER BY id DESC LIMIT 1",
        (str(subnet), str(ipaddress.ip_network(subnet, strict=False))),
    ).fetchone()
    return row


def _confirmed_ips(conn, run_id):
    """IP, подтверждённые данным сканом (status occupied/conflict)."""
    rows = conn.execute(
        "SELECT DISTINCT ip FROM scan_devices"
        " WHERE run_id = ? AND status IN (?, ?)"
        " AND ip IS NOT NULL AND ip <> ''",
        (run_id, STATUS_OCCUPIED, STATUS_CONFLICT),
    ).fetchall()
    result = set()
    for row in rows:
        try:
            result.add(int(ipaddress.ip_address(row["ip"])))
        except ValueError:
            continue  # мусор в БД не должен ронять отчёт
    return result


def _registry_devices(conn):
    """{целочисленный IP: имя устройства} из реестра (current_ip)."""
    rows = conn.execute(
        "SELECT current_ip,"
        " COALESCE(NULLIF(hostname, ''), NULLIF(friendly_name, ''), '') AS name"
        " FROM devices"
        " WHERE current_ip IS NOT NULL AND current_ip <> ''"
    ).fetchall()
    result = {}
    for row in rows:
        try:
            value = int(ipaddress.ip_address(row["current_ip"]))
        except ValueError:
            continue
        result.setdefault(value, row["name"])
    return result


def build_subnet_report(subnet, conn, reserved):
    """Отчёт по одной подсети; ``reserved`` — ReservedRanges."""
    network = ipaddress.ip_network(subnet, strict=False)
    if network.version != 4:
        return {
            "subnet": str(network),
            "status": "skipped",
            "note": (
                "IPv6: активный перебор /64 невыполним — отчёт недоступен;"
                " обнаружение IPv6 остаётся пассивным"
            ),
        }
    if network.num_addresses > MAX_REPORT_ADDRESSES:
        raise FreeIpError(
            f"Подсеть {subnet} крупнее /16 ({network.num_addresses} адресов)"
            " — отчёт не строится"
        )

    run = _latest_run(conn, network)
    confirmed = _confirmed_ips(conn, run["id"]) if run else set()
    registry = _registry_devices(conn)

    counts = {"occupied": 0, STATUS_SUSPECT: 0, STATUS_RESERVED: 0, STATUS_FREE: 0}
    free_values = []
    suspects = []
    total = 0
    for host in network.hosts():
        total += 1
        value = int(host)
        if reserved.contains_int(value):
            status = STATUS_RESERVED
        elif value in confirmed:
            status = "occupied"
        elif value in registry:
            status = STATUS_SUSPECT
            suspects.append({"ip": str(host), "device": registry[value]})
        else:
            status = STATUS_FREE
            free_values.append(value)
        counts[status] += 1

    return {
        "subnet": str(network),
        "status": "ok",
        "total": total,
        "occupied": counts["occupied"],
        STATUS_SUSPECT: counts[STATUS_SUSPECT],
        STATUS_RESERVED: counts[STATUS_RESERVED],
        STATUS_FREE: counts[STATUS_FREE],
        "busy_pct": (
            round((total - counts[STATUS_FREE]) * 100.0 / total, 1)
            if total else 0.0
        ),
        "latest_scan": (
            {"id": run["id"], "started_at": run["started_at"]} if run else None
        ),
        "free_blocks": _to_blocks(free_values),
        "suspect_addresses": suspects,
    }


def build_report(subnets=None, db_path=None, reserved=None):
    """Полный отчёт: generated_at + список отчётов по подсетям.

    :param subnets: список CIDR; по умолчанию — из конфигурации
        (``scan.subnets``/``scan.subnet``).
    :param db_path: путь к БД; по умолчанию — ``storage.database``.
    :param reserved: ``ReservedRanges`` или список спецификаторов;
        по умолчанию — ``free_ips.reserved`` из конфигурации.
    """
    if isinstance(reserved, ReservedRanges):
        reserved_ranges = reserved
    else:
        reserved_ranges = ReservedRanges.parse(
            reserved if reserved is not None
            else settings.get("free_ips.reserved") or []
        )
    subnets = list(subnets) if subnets else settings.get_scan_subnets()
    if not subnets:
        raise FreeIpError(
            "Не заданы подсети: укажите --subnet или заполните"
            " scan.subnets/scan.subnet в конфигурации"
        )

    conn = db.get_connection(db_path)
    try:
        if not db.has_tables(conn):
            raise FreeIpError(
                "База данных пуста или не инициализирована — выполните"
                " ncheck db init или запустите скан"
            )
        results = [
            build_subnet_report(subnet, conn, reserved_ranges)
            for subnet in subnets
        ]
    finally:
        conn.close()
    return {"generated_at": now_iso(), "subnets": results}


# ----------------------------------------------------------------------
# CLI: ncheck free-ips
# ----------------------------------------------------------------------

def _build_parser():
    parser = argparse.ArgumentParser(
        prog="ncheck free-ips",
        description=(
            "Отчёт о свободных IP-адресах: занятые (подтверждены сканом),"
            " подозрительные (в реестре, не подтверждены), зарезервированные"
            " и свободные-кандидаты."
        ),
    )
    parser.add_argument(
        "-s", "--subnet", action="append", default=None, metavar="CIDR",
        help="Подсеть отчёта (можно несколько; по умолчанию — из конфигурации)",
    )
    parser.add_argument(
        "--reserved", action="append", default=None, metavar="SPEC",
        help=(
            "Дополнительный зарезервированный адрес/CIDR/диапазон (добавляется"
            " к free_ips.reserved из конфигурации)"
        ),
    )
    parser.add_argument(
        "--json", default=None, metavar="FILE",
        help="Записать отчёт в JSON-файл вместо табличного вывода",
    )
    return parser


def _print_report(report):
    print("Отчёт о свободных IP-адресах")
    print(f"Обновлено: {report['generated_at']}")
    for item in report["subnets"]:
        print()
        if item.get("status") == "skipped":
            print(f"{item['subnet']}: {item['note']}")
            continue
        print(f"── {item['subnet']} " + "─" * max(3, 58 - len(item["subnet"])))
        print(
            f"Всего адресов: {item['total']}"
            f" · Занято (подтверждено сканом): {item['occupied']}"
            f" · В реестре без подтверждения: {item[STATUS_SUSPECT]}"
        )
        free_share = 100.0 - item["busy_pct"]
        print(
            f"Зарезервировано: {item[STATUS_RESERVED]}"
            f" · Свободно: {item[STATUS_FREE]} ({free_share:.1f}%)"
            f" · Занятость: {item['busy_pct']:.1f}%"
        )
        scan = item["latest_scan"]
        if scan:
            print(f"Последний скан: #{scan['id']}, {scan['started_at']}")
        else:
            print("Последний скан: отсутствует (весь реестр — suspect)")
        blocks = item["free_blocks"]
        if not blocks:
            print("Свободные блоки: нет")
        else:
            shown = blocks[:_MAX_BLOCKS_SHOWN]
            print(f"Свободные блоки ({len(blocks)}):")
            for block in shown:
                span = (
                    block["start"] if block["start"] == block["end"]
                    else f"{block['start']} – {block['end']}"
                )
                print(f"  {span:<45} ({block['count']})")
            if len(blocks) > len(shown):
                print(f"  … и ещё {len(blocks) - len(shown)} блок(ов)"
                      " (полный список — --json)")
        suspects = item["suspect_addresses"]
        if suspects:
            shown_suspects = suspects[:_MAX_SUSPECTS_SHOWN]
            print(f"Адреса в реестре без подтверждения ({len(suspects)}):")
            for entry in shown_suspects:
                suffix = f" [{entry['device']}]" if entry["device"] else ""
                print(f"  {entry['ip']}{suffix}")
            if len(suspects) > len(shown_suspects):
                print(f"  … и ещё {len(suspects) - len(shown_suspects)}"
                      " (полный список — --json)")


def cli_main(argv):
    """Точка входа ``ncheck free-ips``; возвращает код выхода."""
    args = _build_parser().parse_args(list(argv)[1:])
    try:
        reserved_specs = list(settings.get("free_ips.reserved") or [])
        reserved_specs.extend(args.reserved or [])
        report = build_report(
            subnets=args.subnet,
            reserved=ReservedRanges.parse(reserved_specs),
        )
    except (FreeIpError, ValueError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    if args.json:
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"Отчёт записан: {target}")
        return 0
    _print_report(report)
    return 0
