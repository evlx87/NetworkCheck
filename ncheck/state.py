#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — управление состоянием.

Файлы (legacy): единый источник истины — SQLite (ncheck/db.py).
  • known_devices.json — реестр устройств; читается только миграцией
    db.migrate_data_to_db и утилитами; скан-путь его не пишет и не читает
  • scan_history.json  — история сканирований; не пишется с этапа 1.6,
    история сканов хранится в таблицах scan_runs/scan_devices

Содержит:
  • load_known_devices / save_known_devices
  • cleanup_known_devices       — удаление устаревших записей по ретенции
  • update_known_devices        — обновление реестра после скана
  • load_previous_snapshot      — последний снимок (для сравнения)
  • load_full_history           — вся история
  • save_snapshot               — добавить снимок в историю
  • ip_history_stats            — статистика по одному IP из истории
"""

import json
import logging
import os
from datetime import datetime, timedelta

from ncheck import settings
from ncheck.config import STATUS_CONFLICT, STATUS_OFFLINE
from ncheck.timeutil import parse_time

logger = logging.getLogger(__name__)


# ---------- Реестр известных устройств ----------
def load_known_devices(path=None):
    """Загружает реестр известных устройств из JSON (legacy).

    Используется миграцией db.migrate_data_to_db и утилитами; скан-путь
    читает реестр из SQLite (db.load_known_devices_from_db).
    Возвращает dict {ip: entry}. Пустой dict — если файла нет или ошибка.
    """
    if path is None:
        path = settings.get("storage.known_devices_file")
    if not os.path.exists(path):
        logger.debug("Реестр не найден: %s", path)
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            logger.warning("Не удалось прочитать реестр: ожидался JSON-объект {ip: запись}")
            return {}
        loaded = {ip: entry for ip, entry in data.items()
                  if isinstance(entry, dict)}
        logger.debug("Реестр загружен: %s — записей %d", path, len(loaded))
        return loaded
    except Exception as e:
        logger.warning("Не удалось прочитать реестр: %s", e)
        return {}


def save_known_devices(known, path=None):
    """Сохраняет реестр известных устройств в JSON (indent=2, utf-8).

    Устаревшая: скан-путь пишет только в SQLite. Оставлено для миграции
    и обратной совместимости.
    """
    if path is None:
        path = settings.get("storage.known_devices_file")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(known, f, ensure_ascii=False, indent=2)
    except Exception:
        logger.exception("Не удалось сохранить реестр устройств: %s", path)
        raise
    logger.debug("Реестр устройств сохранён: %s (%d записей)",
                 path, len(known))


def cleanup_known_devices(known, retention_days=None):
    """Удаляет из реестра записи, не появлявшиеся дольше retention_days.

    Запись считается устаревшей, если её `last_seen` старше cutoff.
    Записи с нечитаемым `last_seen` не трогаем (консервативно).
    Время без пояса считается локальным (так писали старые версии
    сканера); строки с Z или смещением сравниваются как aware.
    Удалённые записи перечисляются в логе (INFO).
    """
    if retention_days is None:
        retention_days = settings.get("retention.known_retention_days")
    now = datetime.now().astimezone()
    cutoff = now - timedelta(days=retention_days)
    removed = []
    for ip in list(known.keys()):
        entry = known[ip]
        if not isinstance(entry, dict):
            continue
        last = entry.get("last_seen", "")
        try:
            # Старые naive-записи реестра — локальное время.
            dt = parse_time(last, naive="local")
        except (TypeError, ValueError):
            continue
        if dt < cutoff:
            removed.append((ip, entry.get("hostname") or "", last))
            del known[ip]
    if removed:
        logger.info("Из реестра удалено устаревших записей: %d", len(removed))
        for ip, host, last in removed:
            logger.info("  - %-15s %-25s последний раз: %s",
                        ip, host or "(без имени)", last)
    return known


def update_known_devices(known, online_devices, timestamp):
    """Обновляет реестр данными из последнего скана.

    Для каждого online-устройства сохраняет ВСЕ поля, которые могут быть
    в `online_devices` (banners, snmp, smb тоже — если они собраны в Фазе 3b/3c).
    Поле `first_seen` устанавливается один раз и потом не перезаписывается.
    """
    for dev in online_devices:
        ip = dev["ip"]
        entry = known.get(ip, {})
        entry["macs"]          = dev.get("macs", [])
        entry["hostname"]      = dev.get("hostname", "")
        entry["friendly_name"] = dev.get("friendly_name", "")
        entry["manufacturer"]  = dev.get("manufacturer", "")
        entry["device_type"]   = dev.get("device_type", "")
        entry["model"]         = dev.get("model", "")
        entry["os"]            = dev.get("os", "")
        entry["confidence"]    = dev.get("confidence")
        entry["open_ports"]    = dev.get("open_ports", [])
        entry["banners"]       = dev.get("banners", {})
        entry["snmp"]          = dev.get("snmp", {})
        entry["smb"]           = dev.get("smb")
        entry["last_seen"]     = timestamp
        entry.setdefault("first_seen", timestamp)
        known[ip] = entry
    logger.debug("Реестр обновлён данными скана: устройств %d",
                 len(online_devices))
    return known


# ---------- История сканирований ----------
def load_previous_snapshot(history_file=None):
    """Загружает последний снимок из JSON-истории (legacy).

    Скан-путь берёт снимок из SQLite (db.load_previous_snapshot_from_db).
    Возвращает dict или None, если истории нет / файл битый.
    """
    if history_file is None:
        history_file = settings.get("storage.history_file")
    if not os.path.exists(history_file):
        logger.debug("История сканирований не найдена: %s", history_file)
        return None
    try:
        with open(history_file, "r", encoding="utf-8") as f:
            history = json.load(f)
        logger.debug("История сканирований загружена: %s", history_file)
        if isinstance(history, list) and history:
            return history[-1]
        if isinstance(history, dict):
            # На случай старого формата (один снимок вместо списка)
            return history
    except Exception as e:
        logger.warning("Не удалось прочитать историю: %s", e)
    return None


def load_full_history(history_file=None):
    """Загружает всю JSON-историю сканирований (список снимков, legacy).

    Используется миграцией db.migrate_data_to_db; скан-путь читает историю
    из SQLite (db.load_history_from_db). Возвращает [] при отсутствии
    файла / ошибке.
    """
    if history_file is None:
        history_file = settings.get("storage.history_file")
    if not os.path.exists(history_file):
        logger.debug("Полная история не найдена: %s", history_file)
        return []
    try:
        with open(history_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        logger.debug("Полная история загружена: %s", history_file)
        return data if isinstance(data, list) else [data]
    except Exception as e:
        logger.warning("Не удалось прочитать полную историю %s: %s",
                       history_file, e)
        return []


def save_snapshot(snapshot, history_file=None, max_entries=100):
    """Добавляет снимок в JSON-историю (список) и сохраняет.

    Устаревшая: история сканов хранится в SQLite (scan_runs/scan_devices);
    скан-путь не пишет scan_history.json. Оставлено для совместимости.
    Ограничивает историю последними max_entries записями.
    """
    if max_entries < 0:
        raise ValueError("max_entries не может быть отрицательным")
    if history_file is None:
        history_file = settings.get("storage.history_file")

    history = []
    if os.path.exists(history_file):
        try:
            with open(history_file, "r", encoding="utf-8") as f:
                history = json.load(f)
            if not isinstance(history, list):
                history = [history]
        except Exception as e:
            logger.warning("Историю %s не удалось прочитать, начинаю с пустой: %s", history_file, e)
            history = []
    history.append(snapshot)
    history = history[-max_entries:] if max_entries else []
    try:
        with open(history_file, "w", encoding="utf-8") as f:
            json.dump(history, f, ensure_ascii=False, indent=2)
    except Exception:
        logger.exception("Не удалось сохранить историю: %s", history_file)
        raise
    logger.debug("История сканирований сохранена: %s (снимков %d)",
                 history_file, len(history))


def ip_history_stats(ip, history):
    """Статистика по одному IP из всей истории сканирований.

    Учитываются только снимки, где IP был online (не STATUS_OFFLINE).
    Возвращает словарь:
        {
          "appeared":         число сканов, где IP был online,
          "first_seen":       ISO-таймштамп первого появления (или None),
          "last_seen":        ISO-таймштамп последнего появления (или None),
          "macs_seen":        отсортированный список всех MAC,
          "hostnames_seen":   отсортированный список всех имён,
          "conflict_count":   число сканов с конфликтом MAC,
        }
    """
    appeared = 0
    first_seen = None
    last_seen = None
    macs_seen = set()
    hostnames_seen = set()
    conflict_count = 0
    for snap in history:
        for dev in snap.get("devices", []):
            if dev.get("ip") != ip:
                continue
            if dev.get("status") == STATUS_OFFLINE:
                continue
            appeared += 1
            if first_seen is None:
                first_seen = snap.get("timestamp", "")
            last_seen = snap.get("timestamp", "")
            for m in dev.get("macs", []):
                macs_seen.add(m)
            # Это разные поля: если у устройства есть friendly_name,
            # системное имя хоста тоже должно попасть в статистику.
            for h in (dev.get("friendly_name"), dev.get("hostname")):
                if h:
                    hostnames_seen.add(h)
            if (dev.get("conflict")
                    or dev.get("status") == STATUS_CONFLICT):
                conflict_count += 1
    return {
        "appeared":       appeared,
        "first_seen":     first_seen,
        "last_seen":      last_seen,
        "macs_seen":      sorted(macs_seen),
        "hostnames_seen": sorted(hostnames_seen),
        "conflict_count": conflict_count,
    }


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        kpath = os.path.join(tmp, "known.json")
        hpath = os.path.join(tmp, "history.json")

        # --- Реестр ---
        known = {}
        known = update_known_devices(known, [{
            "ip":           "192.168.12.1",
            "macs":         ["AA:BB:CC:DD:EE:FF"],
            "hostname":     "router",
            "device_type":  "network_device",
            "confidence":   0.7,
            "open_ports":   [{"port": 80, "service": "http"}],
            "banners":      {"http": {"80": {"server": "Test"}}},
            "snmp":         {"sysDescr": "Test Router"},
            "smb":          None,
        }], "2026-12-16T10:00:00")
        save_known_devices(known, kpath)
        reloaded = load_known_devices(kpath)
        assert reloaded["192.168.12.1"]["hostname"] == "router"
        assert reloaded["192.168.12.1"]["snmp"]["sysDescr"] == "Test Router"
        assert reloaded["192.168.12.1"]["banners"]["http"]["80"]["server"] == "Test"
        print("[✓] Реестр: load/save/update (с banners/snmp/smb) — OK")

        # --- История ---
        # Запись из реестра (known_devices) не содержит поля `ip`.
        # В снимке истории устройство — это полноценный dict с ip и status.
        fake_device = dict(reloaded["192.168.12.1"])
        fake_device["ip"] = "192.168.12.1"
        fake_device["status"] = "occupied"

        save_snapshot({"timestamp": "2026-12-16T10:00:00",
                       "devices": [fake_device]}, hpath)
        save_snapshot({"timestamp": "2026-12-16T11:00:00",
                       "devices": [fake_device]}, hpath)
        prev = load_previous_snapshot(hpath)
        full = load_full_history(hpath)
        assert prev["timestamp"] == "2026-12-16T11:00:00"
        assert len(full) == 2
        print("[✓] История: save/load — OK")

        # --- Статистика ---
        stats = ip_history_stats("192.168.12.1", full)
        assert stats["appeared"] == 2
        assert stats["hostnames_seen"] == ["router"]
        print(f"[✓] История IP: appeared={stats['appeared']} "
              f"names={stats['hostnames_seen']}")

        # --- Cleanup (создаём «старое» устройство) ---
        known["192.168.12.99"] = {
            "hostname":  "old_device",
            "last_seen": "2020-01-01T00:00:00",
        }
        known = cleanup_known_devices(known)
        assert "192.168.12.99" not in known
        print("[✓] Cleanup устаревших — OK")

        print("\nВсе проверки state.py пройдены.")
