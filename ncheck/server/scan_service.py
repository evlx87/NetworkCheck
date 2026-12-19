#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Фоновый сетевой скан, сохраняющий результат в общую базу и историю."""

from ncheck.config import (
    DEFAULT_ENRICH_MODE,
    DEFAULT_NMAP_ARGS,
    DEFAULT_PASSIVE_TIMEOUT,
    DEFAULT_PORT_RANGE,
    DEFAULT_SUBNET,
    HISTORY_FILE,
    KNOWN_DEVICES_FILE,
)
from ncheck.db import save_snapshot_to_db
from ncheck.reports import write_excel_report
from ncheck.scanner import build_snapshot
from ncheck.state import (
    cleanup_known_devices,
    load_known_devices,
    load_previous_snapshot,
    save_known_devices,
    save_snapshot,
    update_known_devices,
)


def run_network_scan(
    subnet=DEFAULT_SUBNET,
    db_path=None,
    known_file=KNOWN_DEVICES_FILE,
    history_file=HISTORY_FILE,
    enrich_mode=DEFAULT_ENRICH_MODE,
    passive_timeout=DEFAULT_PASSIVE_TIMEOUT,
    interface=None,
    enable_ports=False,
    ports_range=DEFAULT_PORT_RANGE,
    nmap_args=DEFAULT_NMAP_ARGS,
    report_path=None,
):
    """Выполняет полный скан и атомарно закрепляет его результаты в состоянии.

    Возвращает snapshot. Исключения сканирования/записи пробрасываются
    вызывающему коду — планировщик сам регистрирует их в логе.
    """
    known = load_known_devices(known_file)
    known = cleanup_known_devices(known)
    previous = load_previous_snapshot(history_file)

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
    save_known_devices(known, known_file)
    save_snapshot_to_db(snapshot, db_path=db_path, mode="server_scan")
    save_snapshot(snapshot, history_file=history_file)

    if report_path:
        write_excel_report(snapshot, previous, report_path, len(known))

    return snapshot
