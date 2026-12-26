#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Фоновый сетевой скан, сохраняющий результат в общую базу и историю."""

import logging

from ncheck import settings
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
