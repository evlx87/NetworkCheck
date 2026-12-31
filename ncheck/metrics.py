#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Потокобезопасные метрики Prometheus в памяти (направление 3, п. 3.2).

Без внешних зависимостей: формат Prometheus text exposition 0.0.4
рендерится вручную (``# HELP``/``# TYPE`` + строки метрик). Все метрики —
агрегированные счётчики: ни IP, ни имён хостов, ни API-ключей в них нет,
поэтому эндпоинт ``/metrics`` может быть публичным (как ``/api/health``) —
решение задокументировано в ``docs/api.md`` и ``docs/deployment.md``.

Метрики:
* ``ncheck_scan_duration_seconds`` — гистограмма длительности скана;
* ``ncheck_scans_total`` — число сканов по результату (success/error);
* ``ncheck_enrichment_errors_total`` — ошибки обогащения по причине;
* ``ncheck_notification_delivery_total`` — доставки уведомлений по
  каналу и статусу (success/error);
* ``ncheck_agent_lease_events_total`` — события аренды планировщика
  (acquired/extended/skipped/released);
* ``ncheck_uptime_seconds`` — время работы процесса;
* ``ncheck_devices_total`` — число устройств в БД (устанавливает сервер).

Счётчики живут до перезапуска процесса: рестарт сервера обнуляет их —
Prometheus учитывает это через ``rate()``/сбросы. Инструментируются
реальные места: конец скана — ``server/scan_service.py``, ошибки
обогащения — ``enrichment.py``, доставка уведомлений —
``server/notifications.py``, lease-события — ``server/lease.py``.
"""

import threading
import time

# Content-Type для ``/metrics`` (text exposition format 0.0.4).
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

# Момент старта процесса по монотонным часам (не зависит от перевода
# системного времени): от него считается ``ncheck_uptime_seconds``.
_PROCESS_START = time.monotonic()

# Бакеты гистограммы длительности скана (секунды): от быстрого
# ping-скана до медленного nmap-прогона с обогащением.
DEFAULT_BUCKETS = (
    0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
    120.0, 300.0, 600.0,
)


def uptime_seconds():
    """Время работы процесса в секундах (монотонные часы)."""
    return time.monotonic() - _PROCESS_START


def _escape_label_value(value):
    """Экранирует значение метки по формату exposition 0.0.4."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
    )


def _escape_help(text):
    """Экранирует текст HELP (только ``\\`` и переводы строк)."""
    return str(text).replace("\\", "\\\\").replace("\n", "\\n")


def _format_value(value):
    """Число в виде, пригодном для exposition-текста."""
    value = float(value)
    if value.is_integer() and abs(value) < 2 ** 53:
        return str(int(value))
    return repr(value)


class Registry:
    """Набор метрик с рендером в text exposition 0.0.4."""

    def __init__(self):
        self._metrics = []
        self._lock = threading.Lock()

    def register(self, metric):
        with self._lock:
            self._metrics.append(metric)

    def render(self):
        """Полный текст метрик: ``# HELP``/``# TYPE`` + строки образцов."""
        with self._lock:
            metrics = list(self._metrics)
        lines = []
        for metric in metrics:
            lines.append(
                f"# HELP {metric.name} {_escape_help(metric.help_text)}"
            )
            lines.append(f"# TYPE {metric.name} {metric.type_name}")
            lines.extend(metric.render_lines())
        return "\n".join(lines) + "\n"


# Реестр по умолчанию: в него регистрируются модульные синглетоны ниже.
DEFAULT_REGISTRY = Registry()


class _Metric:
    """Базовый класс: имя, HELP, метки, блокировка образцов."""

    type_name = "untyped"

    def __init__(self, name, help_text, label_names=(), registry=None):
        self.name = name
        self.help_text = help_text
        self.label_names = tuple(label_names)
        self._lock = threading.Lock()
        # Ключ образцов — кортеж значений меток в порядке label_names.
        self._samples = {}
        (
            registry if registry is not None else DEFAULT_REGISTRY
        ).register(self)

    def _key(self, labels):
        """Ключ образцов по именованным меткам; проверяет полный набор."""
        if set(labels) != set(self.label_names):
            raise ValueError(
                f"{self.name}: ожидаются метки {self.label_names}, "
                f"получены {sorted(labels)}"
            )
        key = []
        for name in self.label_names:
            value = labels[name]
            if isinstance(value, bool) or not isinstance(
                    value, (str, int, float)):
                raise ValueError(
                    f"{self.name}: значение метки {name!r} должно быть "
                    "str/int/float"
                )
            key.append(value)
        return tuple(key)

    def _render_labels(self, key, extra_first=None):
        """``{name="value",...}``; ``extra_first`` — пара для le у бакетов."""
        parts = []
        if extra_first is not None:
            label, value = extra_first
            parts.append(f'{label}="{_escape_label_value(value)}"')
        parts.extend(
            f'{name}="{_escape_label_value(value)}"'
            for name, value in zip(self.label_names, key)
        )
        return "{" + ",".join(parts) + "}" if parts else ""

    def render_lines(self):  # pragma: no cover - overridden
        raise NotImplementedError


class Counter(_Metric):
    """Только растущий счётчик (``_total`` в exposition)."""

    type_name = "counter"

    def inc(self, value=1.0, **labels):
        """Прибавляет ``value`` к образцу с данными метками."""
        value = float(value)
        key = self._key(labels)
        with self._lock:
            self._samples[key] = self._samples.get(key, 0.0) + value

    def get(self, **labels):
        """Текущее значение образца (0.0, если образца ещё нет)."""
        key = self._key(labels)
        with self._lock:
            return self._samples.get(key, 0.0)

    def snapshot(self):
        """``[(метки, значение), ...]`` — копия всех образцов."""
        with self._lock:
            return [
                (dict(zip(self.label_names, key)), value)
                for key, value in self._samples.items()
            ]

    def render_lines(self):
        with self._lock:
            samples = list(self._samples.items())
        return [
            f"{self.name}{self._render_labels(key)} {_format_value(value)}"
            for key, value in samples
        ]


class Gauge(_Metric):
    """Метка, может расти и уменьшаться."""

    type_name = "gauge"

    def set(self, value, **labels):
        value = float(value)
        key = self._key(labels)
        with self._lock:
            self._samples[key] = value

    def get(self, **labels):
        key = self._key(labels)
        with self._lock:
            return self._samples.get(key, 0.0)

    def render_lines(self):
        with self._lock:
            samples = list(self._samples.items())
        return [
            f"{self.name}{self._render_labels(key)} {_format_value(value)}"
            for key, value in samples
        ]


class Histogram(_Metric):
    """Гистограмма: бакеты (накопительно), сумма и число наблюдений."""

    type_name = "histogram"

    def __init__(self, name, help_text, label_names=(),
                 buckets=DEFAULT_BUCKETS, registry=None):
        super().__init__(name, help_text, label_names, registry=registry)
        self.buckets = tuple(float(b) for b in buckets)
        if any(b <= 0 for b in self.buckets) or tuple(
                sorted(self.buckets)) != self.buckets:
            raise ValueError("бакеты гистограммы должны быть > 0 и по возрастанию")

    def observe(self, value, **labels):
        value = float(value)
        key = self._key(labels)
        with self._lock:
            entry = self._samples.get(key)
            if entry is None:
                entry = self._samples[key] = {
                    "counts": [0] * len(self.buckets),
                    "sum": 0.0,
                    "count": 0,
                }
            # Наблюдение попадает ровно в первый бакет, где value <= bound;
            # накопительность (cumulative) собирается при рендере.
            for index, bound in enumerate(self.buckets):
                if value <= bound:
                    entry["counts"][index] += 1
                    break
            entry["sum"] += value
            entry["count"] += 1

    def totals(self):
        """ ``(count, sum)`` по всем меткам — для сводки/дашборда. """
        with self._lock:
            count = sum(entry["count"] for entry in self._samples.values())
            total = sum(entry["sum"] for entry in self._samples.values())
        return count, total

    def render_lines(self):
        with self._lock:
            samples = list(self._samples.items())
        lines = []
        for key, entry in samples:
            cumulative = 0
            for bound, count in zip(self.buckets, entry["counts"]):
                cumulative += count
                lines.append(
                    f"{self.name}_bucket"
                    f"{self._render_labels(key, extra_first=('le', bound))}"
                    f" {cumulative}"
                )
            lines.append(
                f"{self.name}_bucket"
                f"{self._render_labels(key, extra_first=('le', '+Inf'))}"
                f" {entry['count']}"
            )
            lines.append(
                f"{self.name}_sum{self._render_labels(key)}"
                f" {_format_value(entry['sum'])}"
            )
            lines.append(
                f"{self.name}_count{self._render_labels(key)}"
                f" {entry['count']}"
            )
        return lines


# ---------------------------------------------------------------------------
# Синглетоны сервера (реестр по умолчанию).
# ---------------------------------------------------------------------------

SCANS_TOTAL = Counter(
    "ncheck_scans_total",
    "Число завершённых сетевых сканов по результату",
    ("result",),
)
SCAN_DURATION = Histogram(
    "ncheck_scan_duration_seconds",
    "Длительность сетевого скана в секундах",
    ("result",),
)
ENRICHMENT_ERRORS = Counter(
    "ncheck_enrichment_errors_total",
    "Ошибки обогащения карточек устройств по причине",
    ("reason",),
)
NOTIFICATION_DELIVERIES = Counter(
    "ncheck_notification_delivery_total",
    "Доставки уведомлений по каналу и статусу",
    ("channel", "status"),
)
LEASE_EVENTS = Counter(
    "ncheck_agent_lease_events_total",
    "События аренды планировщика: acquired/extended/skipped/released",
    ("event",),
)
UPTIME = Gauge(
    "ncheck_uptime_seconds",
    "Время работы процесса сервера в секундах",
)
DEVICES_TOTAL = Gauge(
    "ncheck_devices_total",
    "Число устройств в базе данных",
)


def render(registry=None):
    """Текст метрик; перед рендером обновляет ``ncheck_uptime_seconds``."""
    UPTIME.set(uptime_seconds())
    return (registry or DEFAULT_REGISTRY).render()


def snapshot(devices_total=None):
    """Плоский словарь метрик для виджета «Здоровье сервера» на дашборде.

    ``devices_total`` подставляет вызывающий код (сервер читает счётчик
    устройств из БД); без него поле равно None.
    """
    scans = SCANS_TOTAL.snapshot()
    scan_success = sum(
        value for labels, value in scans
        if labels.get("result") == "success"
    )
    scan_error = sum(
        value for labels, value in scans
        if labels.get("result") == "error"
    )
    duration_count, duration_sum = SCAN_DURATION.totals()
    enrichment = ENRICHMENT_ERRORS.snapshot()
    notifications = NOTIFICATION_DELIVERIES.snapshot()
    notify_success = sum(
        value for labels, value in notifications
        if labels.get("status") == "success"
    )
    notify_error = sum(
        value for labels, value in notifications
        if labels.get("status") == "error"
    )
    leases = LEASE_EVENTS.snapshot()
    return {
        "uptime_seconds": round(uptime_seconds(), 1),
        "scans": {
            "success": int(scan_success),
            "error": int(scan_error),
            "total": int(scan_success + scan_error),
        },
        "scan_duration_seconds": {
            "count": int(duration_count),
            "sum": round(duration_sum, 3),
            "avg": round(duration_sum / duration_count, 3)
            if duration_count else 0.0,
        },
        "enrichment_errors": {
            "total": int(sum(value for _, value in enrichment)),
            "by_reason": {
                labels.get("reason", "?"): int(value)
                for labels, value in sorted(
                    enrichment, key=lambda pair: str(pair[0].get("reason"))
                )
            },
        },
        "notifications": {
            "success": int(notify_success),
            "error": int(notify_error),
            "total": int(notify_success + notify_error),
        },
        "lease_events": {
            "total": int(sum(value for _, value in leases)),
            "by_event": {
                labels.get("event", "?"): int(value)
                for labels, value in sorted(
                    leases, key=lambda pair: str(pair[0].get("event"))
                )
            },
        },
        "devices_total": devices_total,
    }
