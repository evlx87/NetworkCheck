#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Предложения дедупликации записей реестра устройств (план, п. 2.8).

Чистый модуль без обращения к БД: на вход — записи реестра устройств
(hostname, MAC, IP, открытые порты, SSH host keys), на выход — группы
записей, которые «возможно, одно устройство», с признаками пересечения
и оценкой уверенности (high/medium).

Признаки пересечения (сигналы):
• ``ssh_key_match`` — совпадение SSH host key (отпечатка): устойчивый
  отпечаток устройства, самый надёжный признак;
• ``mac_match`` — совпадение MAC-адреса (в том числе любого из
  наблюдавшихся, не только primary);
• ``hostname_match`` — совпадение hostname (нормализуется: регистр,
  точка в конце);
• ``port_overlap`` — пересечение открытых портов (минимум два порта:
  один общий порт — слишком частый случай для двух разных веб-серверов,
  ложных срабатываний не даём).

Учёт DHCP и общих IP: IP не является сигналом — один и тот же хост может
получать разные IP (DHCP), а один IP может соответствовать разным
записям реестра; совпадение IP само по себе предложение не создаёт.

Уверенность группы:
• ``high`` — совпал SSH host key или MAC, либо hostname вместе с
  пересечением портов (два независимых признака в одной паре);
• ``medium`` — только hostname или только значимое пересечение портов.

Пары с сигналами объединяются в группы транзитивно (A–B по ssh-key,
B–C по hostname — одна группа {A,B,C}); уверенность группы —
максимальная из уверенностей пар, сигналы — объединение.
"""

import re

# Уровень уверенности предложения дедупликации.
CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"

# Порядок сортировки: high раньше medium.
_CONFIDENCE_ORDER = {CONFIDENCE_HIGH: 0, CONFIDENCE_MEDIUM: 1}

# Имена сигналов пересечения (стабильный контракт API).
SIGNAL_SSH_KEY = "ssh_key_match"
SIGNAL_MAC = "mac_match"
SIGNAL_HOSTNAME = "hostname_match"
SIGNAL_PORTS = "port_overlap"

# Сигналы в фиксированном порядке — для детерминированного ответа API.
_SIGNAL_ORDER = (SIGNAL_SSH_KEY, SIGNAL_MAC, SIGNAL_HOSTNAME, SIGNAL_PORTS)

# Минимум общих портов для сигнала пересечения: один общий порт
# (например, только 80 у двух записей) — типичное ложное срабатывание.
_MIN_OVERLAP_PORTS = 2

_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")


def _norm_hostname(value):
    """Hostname к сравнимому виду: регистр и завершающая точка."""
    return str(value or "").strip().lower().rstrip(".")


def _norm_mac(value):
    """MAC к сравнимому виду: верхний регистр, без разделителей."""
    return _NON_ALNUM.sub("", str(value or "")).upper()


def _raw_macs(value):
    """MAC-адреса записи как есть (список строк) — для краткой сводки."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(item) for item in value if str(item or "").strip()]


def _record_ports(value):
    """Список портов записи -> множество номеров (int).

    Принимаются числа, строки и dict ``{"port": ...}``; мусор игнорируется.
    """
    numbers = set()
    if not isinstance(value, (list, tuple, set)):
        return numbers
    for item in value:
        if isinstance(item, dict):
            item = item.get("port")
        try:
            number = int(item)
        except (TypeError, ValueError):
            continue
        if 0 < number <= 65535:
            numbers.add(number)
    return numbers


def _record_macs(value):
    """MAC-адреса записи -> множество нормализованных MAC."""
    return {mac for mac in (_norm_mac(item) for item in _raw_macs(value))
            if mac}


def _record_fingerprints(value):
    """SSH host keys записи -> множество отпечатков (без мусора).

    Принимаются отпечатки (str) или строки таблицы ``device_ssh_keys``
    (dict ``{"fingerprint": ...}``).
    """
    if not isinstance(value, (list, tuple, set)):
        return set()
    result = set()
    for item in value:
        if isinstance(item, dict):
            item = item.get("fingerprint")
        text = str(item or "").strip()
        if text:
            result.add(text)
    return result


def _prepare(record):
    """Одна запись реестра -> нормализованный вид для сравнения."""
    record = record if isinstance(record, dict) else {}
    raw_macs = _raw_macs(record.get("macs")) or _raw_macs(record.get("mac"))
    return {
        "id": record.get("id"),
        "hostname": _norm_hostname(record.get("hostname")),
        "hostname_raw": str(record.get("hostname") or "").strip(),
        "ip": str(record.get("ip") or "").strip(),
        "macs": _record_macs(raw_macs),
        "macs_raw": raw_macs,
        "ports": _record_ports(
            record.get("ports") or record.get("open_ports")
        ),
        "fingerprints": _record_fingerprints(record.get("ssh_keys")),
    }


def _pair_signals(left, right):
    """Сигналы пересечения пары записей: {имя сигнала: данные}.

    Пустой словарь — записи не похожи на одно устройство.
    """
    signals = {}
    shared_keys = sorted(left["fingerprints"] & right["fingerprints"])
    if shared_keys:
        signals[SIGNAL_SSH_KEY] = {"fingerprints": shared_keys}
    shared_macs = sorted(left["macs"] & right["macs"])
    if shared_macs:
        signals[SIGNAL_MAC] = {"macs": shared_macs}
    if left["hostname"] and left["hostname"] == right["hostname"]:
        signals[SIGNAL_HOSTNAME] = {
            "hostname": right["hostname_raw"] or right["hostname"]
        }
    overlap = sorted(left["ports"] & right["ports"])
    if len(overlap) >= _MIN_OVERLAP_PORTS:
        signals[SIGNAL_PORTS] = {"ports": overlap}
    return signals


def _pair_confidence(signals):
    """Уверенность пары по её сигналам; None — сигналов нет."""
    if not signals:
        return None
    if (SIGNAL_SSH_KEY in signals or SIGNAL_MAC in signals
            or (SIGNAL_HOSTNAME in signals and SIGNAL_PORTS in signals)):
        return CONFIDENCE_HIGH
    return CONFIDENCE_MEDIUM


def _signal_reason(signal, data):
    """Человекочитаемая причина пересечения (для дашборда/CLI)."""
    if signal == SIGNAL_SSH_KEY:
        return ("совпадает SSH host key (отпечаток "
                + data["fingerprints"][0] + ")")
    if signal == SIGNAL_MAC:
        return "совпадает MAC-адрес " + data["macs"][0]
    if signal == SIGNAL_HOSTNAME:
        return f"совпадает hostname «{data['hostname']}»"
    ports = ", ".join(str(port) for port in data["ports"])
    return f"пересекаются открытые порты: {ports}"


class _UnionFind:
    """Система непересекающихся множеств: пары -> группы записей."""

    def __init__(self):
        self._parent = {}

    def add(self, key):
        self._parent.setdefault(key, key)

    def find(self, key):
        self.add(key)
        root = key
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[key] != root:
            self._parent[key], key = root, self._parent[key]
        return root

    def union(self, left, right):
        self.find(left)
        self.find(right)
        root_left, root_right = self.find(left), self.find(right)
        if root_left != root_right:
            # Меньший id — корень: детерминированный порядок групп.
            if root_right < root_left:
                root_left, root_right = root_right, root_left
            self._parent[root_right] = root_left


def _brief(device):
    """Краткое представление записи реестра для ответа API."""
    macs = device["macs_raw"]
    return {
        "id": device["id"],
        "hostname": device["hostname_raw"],
        "ip": device["ip"],
        "mac": macs[0] if macs else "",
    }


def find_dedup_suggestions(devices):
    """Предложения дедупликации записей реестра (план, п. 2.8).

    ``devices`` — список записей реестра (dict): ``id``, ``hostname``,
    ``macs``/``mac``, ``ip``, ``ports``/``open_ports``, ``ssh_keys``.
    Мусор в полях молча игнорируется; записи без ``id`` отбрасываются.

    Возвращает список групп записей «возможно, одно устройство»
    (>= 2 участника), отсортированный по уверенности (high раньше
    medium), затем по минимальному id. Каждая группа:

    ``{device_ids, devices, signals, confidence, reasons}`` — id
    участников, краткие представления записей, сработавшие сигналы,
    уверенность high/medium и человекочитаемые причины.
    """
    prepared = [_prepare(record) for record in devices or []]
    prepared = [item for item in prepared if item["id"] is not None]

    # Сигналы всех пар (по исходным id) — для сборки групп и причин.
    pair_signals = {}
    for index, left in enumerate(prepared):
        for right in prepared[index + 1:]:
            signals = _pair_signals(left, right)
            if signals:
                pair_signals[tuple(sorted((left["id"], right["id"])))] = (
                    signals
                )

    union = _UnionFind()
    for device in prepared:
        union.add(device["id"])
    for left_id, right_id in pair_signals:
        union.union(left_id, right_id)

    members = {}
    for device in prepared:
        members.setdefault(union.find(device["id"]), []).append(device)

    suggestions = []
    for group in members.values():
        if len(group) < 2:
            continue
        group = sorted(group, key=lambda item: item["id"])
        signals = {}
        confidence = None
        for index, left in enumerate(group):
            for right in group[index + 1:]:
                pair = pair_signals.get(
                    tuple(sorted((left["id"], right["id"])))
                )
                if not pair:
                    continue
                for name, data in pair.items():
                    signals.setdefault(name, data)
                level = _pair_confidence(pair)
                if level and (confidence is None
                              or _CONFIDENCE_ORDER[level]
                              < _CONFIDENCE_ORDER[confidence]):
                    confidence = level
        suggestions.append({
            "device_ids": [item["id"] for item in group],
            "devices": [_brief(item) for item in group],
            "signals": [name for name in _SIGNAL_ORDER if name in signals],
            "confidence": confidence,
            "reasons": [
                _signal_reason(name, signals[name])
                for name in _SIGNAL_ORDER if name in signals
            ],
        })

    suggestions.sort(key=lambda item: (
        _CONFIDENCE_ORDER.get(item["confidence"], 99),
        min(item["device_ids"]),
    ))
    return suggestions
