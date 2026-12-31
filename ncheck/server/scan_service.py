#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Фоновый сетевой скан, сохраняющий результат в общую базу и историю."""

import logging
import time
from pathlib import Path

from ncheck import db, metrics, settings
from ncheck import topology as topology_mod
from ncheck.db import (
    load_known_devices_from_db,
    load_previous_snapshot_from_db,
    save_snapshot_to_db,
)
from ncheck.reports import write_excel_report
from ncheck.scanner import build_snapshot
from ncheck.state import (
    cleanup_known_devices,
    update_known_devices,
)

logger = logging.getLogger(__name__)


def run_network_scan(
    subnet=None,
    db_path=None,
    known_file=None,
    history_file=None,
    enrich_mode=None,
    passive_timeout=None,
    interface=None,
    enable_ports=False,
    ports_range=None,
    nmap_args=None,
    report_path=None,
):
    """Выполняет полный скан и измеряет его метриками (пункт 3.2).

    Длительность и результат (успех/ошибка) записываются в
    ``ncheck_scan_duration_seconds`` / ``ncheck_scans_total``;
    исключения пробрасываются вызывающему коду как прежде.
    """
    started = time.monotonic()
    try:
        snapshot = _run_network_scan(
            subnet=subnet,
            db_path=db_path,
            known_file=known_file,
            history_file=history_file,
            enrich_mode=enrich_mode,
            passive_timeout=passive_timeout,
            interface=interface,
            enable_ports=enable_ports,
            ports_range=ports_range,
            nmap_args=nmap_args,
            report_path=report_path,
        )
    except BaseException:
        metrics.SCAN_DURATION.observe(
            time.monotonic() - started, result="error")
        metrics.SCANS_TOTAL.inc(result="error")
        raise
    metrics.SCAN_DURATION.observe(
        time.monotonic() - started, result="success")
    metrics.SCANS_TOTAL.inc(result="success")
    return snapshot


def _run_network_scan(
    subnet=None,
    db_path=None,
    known_file=None,
    history_file=None,
    enrich_mode=None,
    passive_timeout=None,
    interface=None,
    enable_ports=False,
    ports_range=None,
    nmap_args=None,
    report_path=None,
):
    """Выполняет полный скан и закрепляет его результаты в SQLite.

    Реестр известных устройств и предыдущий снимок читаются из базы (R3:
    единый источник истины); параметры known_file/history_file устарели
    и не используются. Возвращает snapshot. Исключения сканирования/записи
    пробрасываются вызывающему коду — планировщик сам регистрирует их в логе.
    """
    if subnet is None:
        subnet = settings.get("scan.subnet")
    if enrich_mode is None:
        enrich_mode = settings.get("scan.enrich_mode")
    if passive_timeout is None:
        passive_timeout = settings.get("scan.passive_timeout")
    if ports_range is None:
        ports_range = settings.get("scan.ports")
    if nmap_args is None:
        nmap_args = settings.get("scan.nmap_args")

    logger.debug(
        "Сетевой скан начат: подсеть=%s, режим обогащения=%s",
        subnet, enrich_mode,
    )
    known = load_known_devices_from_db(db_path)
    known = cleanup_known_devices(known)
    previous = load_previous_snapshot_from_db(db_path)

    snapshot, online_devices = build_snapshot(
        subnet,
        known,
        enrich_mode=enrich_mode,
        passive_timeout=passive_timeout,
        interface=interface,
        enable_ports=enable_ports,
        ports_range=ports_range,
        nmap_args=nmap_args,
    )

    known = update_known_devices(known, online_devices, snapshot["timestamp"])
    # Единый источник истины — только SQLite (R3). Миграция данных из JSON
    # выполняется при init_db (db.migrate_data_to_db). При ошибке БД данные
    # не трогаем.
    save_snapshot_to_db(snapshot, db_path=db_path, mode="server_scan")
    logger.info(
        "Результаты скана сохранены: подсеть=%s, онлайн=%s, оффлайн=%s",
        subnet, snapshot.get("online_count"), snapshot.get("offline_count"),
    )

    # Топология (пункт 5.3 плана развития): SNMP-опрос управляемых
    # коммутаторов после скана. По умолчанию выключено
    # (topology.enabled); ошибки опроса не роняют скан.
    try:
        if settings.get("topology.enabled"):
            if not topology_mod.HAS_SNMPWALK:
                logger.warning(
                    "topology.enabled = true, но snmpwalk не найден —"
                    " опрос коммутаторов пропущен"
                )
            else:
                try:
                    conn = db.get_connection(db_path)
                    try:
                        summary = topology_mod.poll_topology(conn)
                    finally:
                        conn.close()
                    logger.info(
                        "Топология: опрошено коммутаторов %d/%d, портов %d,"
                        " привязок %d, изменений %d",
                        summary["switches_polled"],
                        len(summary["switches"]),
                        summary["ports_total"], summary["bindings"],
                        len(summary["changed"]),
                    )
                except Exception:
                    logger.exception(
                        "Не удалось опросить коммутаторы (топология)"
                    )
    except Exception:
        logger.exception("Не удалось опросить коммутаторы (топология)")

    # Предупреждение об истечении API-ключей (пункт 4.4): события
    # API_KEY_EXPIRING фиксируются до доставки; дедупликация окна
    # notifications.dedup_window_hours не даёт спамить чаще одного
    # уведомления на ключ в сутки. Ошибка не роняет скан.
    try:
        from ncheck.server import auth
        auth.record_expiring_api_key_events(db_path=db_path)
    except Exception:
        logger.exception("Не удалось проверить срок действия API-ключей")

    # Уведомления по событиям (этап 3.3, R24): ошибки доставки не должны
    # ронять скан — notify_pending_events их глотает и логирует.
    try:
        from ncheck.server import notifications
        result = notifications.notify_pending_events(db_path)
        if result["delivered"] or result["failed"]:
            logger.info(
                "Уведомления по событиям: обработано %d, доставлено %d, "
                "ошибок %d",
                result["events"], result["delivered"], result["failed"],
            )
    except Exception:
        logger.exception("Не удалось разослать уведомления по событиям")

    if report_path:
        write_excel_report(snapshot, previous, report_path, len(known))

    return snapshot


def report_path_for_subnet(report_path, subnet):
    """Имя отчёта для одной подсети при мультиподсетевом скане (этап 3.5).

    ``report.xlsx`` + подсеть ``10.0.0.0/24`` -> ``report_10-0-0-0_24.xlsx``.
    Пустой ``report_path`` -> None.
    """
    if not report_path:
        return None
    path = Path(report_path)
    slug = (
        str(subnet)
        .replace("/", "_")
        .replace(":", "_")
        .replace(".", "-")
    )
    return str(path.with_name(f"{path.stem}_{slug}{path.suffix}"))


def run_network_scans(subnets=None, db_path=None, **kwargs):
    """Последовательный скан всех подсетей (этап 3.5, мультиподсети).

    По умолчанию список берётся из ``settings.get_scan_subnets()``
    (``scan.subnets``, иначе ``scan.subnet``). Каждая подсеть — отдельный
    запуск ``run_network_scan``: собственный ``scan_runs``/``scan_devices``
    с колонкой ``subnet``, поэтому данные разных подсетей не смешиваются.
    Таблица ``devices`` общая: идентификация сначала по MAC, затем по IP —
    пересекающиеся подсети не создают дублей устройств.

    Возвращает список снимков (по одному на подсеть).
    """
    if subnets is None:
        subnets = settings.get_scan_subnets()
    snapshots = []
    for subnet in subnets:
        logger.info("Скан подсети %s", subnet)
        snapshots.append(
            run_network_scan(subnet=subnet, db_path=db_path, **kwargs)
        )
    return snapshots
