#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Пункт 3.2: метрики Prometheus — юнит-тесты модуля и интеграция.

Покрывает: потокобезопасные инкременты, рендер text exposition 0.0.4
(``# HELP``/``# TYPE``, бакеты, экранирование меток), эндпоинт
``/metrics`` (публичный, 200, text/plain), ``/api/health-stats``
(аутентификация как у /api/*), инструментирование скана, обогащения,
доставок уведомлений и lease-событий, виджет «Здоровье сервера»
в частях и артефакте дашборда.
"""

import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from ncheck import enrichment, metrics
from ncheck.server import lease, notifications, scan_service

ROOT = Path(__file__).resolve().parent.parent

TS = "2026-01-01T00:00:00+00:00"

SETTINGS_VALUES = {
    "scan.subnet": "10.10.0.0/24",
    "scan.enrich_mode": "auto",
    "scan.passive_timeout": 0,
    "scan.ports": "22,80",
    "scan.nmap_args": [],
}

ALL_METRIC_NAMES = (
    "ncheck_scans_total",
    "ncheck_scan_duration_seconds",
    "ncheck_enrichment_errors_total",
    "ncheck_notification_delivery_total",
    "ncheck_agent_lease_events_total",
    "ncheck_uptime_seconds",
    "ncheck_devices_total",
)


# ---------------------------------------------------------------------------
# Юнит-тесты: счётчики, гистограммы, рендер формата
# ---------------------------------------------------------------------------

def test_counter_increments_and_label_separation():
    registry = metrics.Registry()
    counter = metrics.Counter("test_total", "тестовый счётчик",
                              ("result",), registry=registry)
    counter.inc(result="success")
    counter.inc(2, result="success")
    counter.inc(result="error")
    assert counter.get(result="success") == 3
    assert counter.get(result="error") == 1
    assert counter.get(result="нет_такого") == 0
    text = registry.render()
    assert "# HELP test_total тестовый счётчик" in text
    assert "# TYPE test_total counter" in text
    assert 'test_total{result="success"} 3' in text
    assert 'test_total{result="error"} 1' in text


def test_counter_rejects_wrong_label_sets_and_types():
    registry = metrics.Registry()
    counter = metrics.Counter("t_total", "т", ("a",), registry=registry)
    with pytest.raises(ValueError):
        counter.inc()  # метка не передана
    with pytest.raises(ValueError):
        counter.inc(b="x")  # не та метка
    with pytest.raises(ValueError):
        counter.inc(a=True)  # bool не метка
    with pytest.raises(ValueError):
        counter.inc(a=None)


def test_gauge_set_and_render():
    registry = metrics.Registry()
    gauge = metrics.Gauge("test_gauge", "т", registry=registry)
    gauge.set(12.5)
    gauge.set(3)
    text = registry.render()
    assert "# TYPE test_gauge gauge" in text
    assert "test_gauge 3" in text


def test_histogram_buckets_are_cumulative():
    registry = metrics.Registry()
    hist = metrics.Histogram(
        "test_seconds", "т", (), buckets=(1.0, 5.0, 10.0),
        registry=registry,
    )
    hist.observe(0.5)
    hist.observe(3.0)
    hist.observe(20.0)
    text = registry.render()
    assert 'test_seconds_bucket{le="1.0"} 1' in text
    assert 'test_seconds_bucket{le="5.0"} 2' in text
    # 20.0 > 10.0 — в бакет le="10.0" не попадает, только в +Inf.
    assert 'test_seconds_bucket{le="10.0"} 2' in text
    assert 'test_seconds_bucket{le="+Inf"} 3' in text
    assert "test_seconds_sum 23.5" in text
    assert "test_seconds_count 3" in text
    assert hist.totals() == (3, 23.5)


def test_histogram_with_labels_and_bucket_order_validation():
    registry = metrics.Registry()
    hist = metrics.Histogram(
        "lab_seconds", "т", ("result",), buckets=(1.0, 2.0),
        registry=registry,
    )
    hist.observe(0.5, result="success")
    hist.observe(5.0, result="error")
    text = registry.render()
    assert ('lab_seconds_bucket{le="1.0",result="success"} 1' in text)
    assert ('lab_seconds_count{result="error"} 1' in text)
    with pytest.raises(ValueError):
        metrics.Histogram("bad", "т", (), buckets=(5.0, 1.0),
                          registry=metrics.Registry())
    with pytest.raises(ValueError):
        metrics.Histogram("bad2", "т", (), buckets=(0.0,),
                          registry=metrics.Registry())


def test_render_escapes_label_values():
    registry = metrics.Registry()
    counter = metrics.Counter("esc_total", "т", ("why",),
                              registry=registry)
    counter.inc(why='a"b\\c\nd')
    text = registry.render()
    # По формату 0.0.4: "\" -> \\, """ -> \", перевод строки -> \n.
    assert 'esc_total{why="a\\"b\\\\c\\nd"} 1' in text


def test_render_includes_help_and_type_for_every_metric():
    text = metrics.render()
    for name in ALL_METRIC_NAMES:
        assert f"# HELP {name} " in text, name
        assert f"# TYPE {name} " in text, name
    assert metrics.uptime_seconds() >= 0


def test_counter_thread_safe():
    registry = metrics.Registry()
    counter = metrics.Counter("thr_total", "т", (), registry=registry)

    def worker():
        for _ in range(500):
            counter.inc()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert counter.get() == 4000


def test_snapshot_shape():
    data = metrics.snapshot(devices_total=3)
    assert set(data) == {
        "uptime_seconds", "scans", "scan_duration_seconds",
        "enrichment_errors", "notifications", "lease_events",
        "devices_total",
    }
    assert data["devices_total"] == 3
    assert data["scans"]["total"] == (
        data["scans"]["success"] + data["scans"]["error"]
    )
    assert data["notifications"]["total"] == (
        data["notifications"]["success"] + data["notifications"]["error"]
    )


# ---------------------------------------------------------------------------
# Интеграция: /metrics и /api/health-stats
# ---------------------------------------------------------------------------

def test_metrics_endpoint_is_public_and_wellformed(anon_client):
    response = anon_client.get("/metrics")
    assert response.status_code == 200
    content_type = response.headers["Content-Type"]
    assert content_type.startswith("text/plain")
    assert "version=0.0.4" in content_type
    body = response.get_data(as_text=True)
    for name in ALL_METRIC_NAMES:
        assert f"# HELP {name} " in body, name
        assert f"# TYPE {name} " in body, name
    # Агрегированность: в выводе нет учётных данных и служебных полей.
    assert "api_key" not in body
    assert "token" not in body


def test_health_stats_requires_auth_and_returns_snapshot(anon_client,
                                                         api_client,
                                                         viewer_client):
    assert anon_client.get("/api/health-stats").status_code == 401
    for client in (api_client, viewer_client):
        response = client.get("/api/health-stats")
        assert response.status_code == 200
        data = response.get_json()
        assert data["devices_total"] == 0  # БД теста пуста
        assert data["uptime_seconds"] >= 0
        assert data["scans"]["total"] >= 0


# ---------------------------------------------------------------------------
# Инструментирование: скан
# ---------------------------------------------------------------------------

def _install_scan_fakes(monkeypatch, error=None):
    """Мокает зависимости run_network_scan (как test_scan_service_ext)."""
    values = dict(SETTINGS_VALUES)
    monkeypatch.setattr(
        scan_service, "settings",
        SimpleNamespace(
            get=lambda dotted, default=None: values[dotted],
            get_scan_subnets=lambda: [values["scan.subnet"]],
        ),
    )
    snapshot = {"timestamp": TS, "hosts": []}

    def fake_build(subnet, known, **kwargs):
        if error is not None:
            raise error
        return snapshot, [{"ip": "10.0.0.5"}]

    monkeypatch.setattr(scan_service, "build_snapshot", fake_build)
    monkeypatch.setattr(scan_service, "load_known_devices_from_db",
                        lambda path: [])
    monkeypatch.setattr(scan_service, "cleanup_known_devices",
                        lambda known: known)
    monkeypatch.setattr(scan_service, "load_previous_snapshot_from_db",
                        lambda path: None)
    monkeypatch.setattr(scan_service, "update_known_devices",
                        lambda known, online, ts: list(online))
    monkeypatch.setattr(scan_service, "save_snapshot_to_db",
                        lambda snap, db_path=None, mode=None: None)
    monkeypatch.setattr(
        notifications, "notify_pending_events",
        lambda db_path: {"events": 0, "delivered": 0, "failed": 0},
    )
    return snapshot


def test_scan_success_instruments_metrics(monkeypatch, tmp_path):
    _install_scan_fakes(monkeypatch)
    success_before = metrics.SCANS_TOTAL.get(result="success")
    duration_before, _ = metrics.SCAN_DURATION.totals()
    result = scan_service.run_network_scan(db_path=str(tmp_path / "s.db"))
    assert result["timestamp"] == TS
    assert metrics.SCANS_TOTAL.get(result="success") == success_before + 1
    duration_after, _ = metrics.SCAN_DURATION.totals()
    assert duration_after == duration_before + 1


def test_scan_error_instruments_metrics_and_reraises(monkeypatch, tmp_path):
    _install_scan_fakes(monkeypatch, error=RuntimeError("скан упал"))
    error_before = metrics.SCANS_TOTAL.get(result="error")
    duration_before, _ = metrics.SCAN_DURATION.totals()
    with pytest.raises(RuntimeError):
        scan_service.run_network_scan(db_path=str(tmp_path / "s.db"))
    assert metrics.SCANS_TOTAL.get(result="error") == error_before + 1
    duration_after, _ = metrics.SCAN_DURATION.totals()
    assert duration_after == duration_before + 1


# ---------------------------------------------------------------------------
# Инструментирование: обогащение, уведомления, аренды
# ---------------------------------------------------------------------------

def test_enrichment_hostlens_error_instruments_metric(monkeypatch):
    monkeypatch.setattr(enrichment, "HAS_HOSTLENS", True)
    monkeypatch.setattr(enrichment, "_apply_dns_fallback",
                        lambda profile, ip: None)
    monkeypatch.setattr(enrichment, "_apply_oui_fallback",
                        lambda profile, macs: None)

    def boom(ips, mode, max_concurrent):
        raise RuntimeError("hostlens упал")

    monkeypatch.setattr(enrichment, "_hl_identify_batch", boom)
    before = metrics.ENRICHMENT_ERRORS.get(reason="hostlens")
    profiles = enrichment.enrich_devices(["192.0.2.1"], max_concurrent=1)
    assert set(profiles) == {"192.0.2.1"}
    assert metrics.ENRICHMENT_ERRORS.get(reason="hostlens") == before + 1


def test_enrichment_oui_error_instruments_metric(monkeypatch):
    class BadLookup:
        @staticmethod
        def lookup(mac):
            raise RuntimeError("lookup недоступен")

    monkeypatch.setattr(enrichment, "HAS_MAC_VENDOR", True)
    monkeypatch.setattr(enrichment, "_mac_lookup", BadLookup)
    before = metrics.ENRICHMENT_ERRORS.get(reason="oui")
    profile = enrichment._empty_profile()
    enrichment._apply_oui_fallback(profile, ["aa:bb:cc:dd:ee:ff"])
    assert metrics.ENRICHMENT_ERRORS.get(reason="oui") == before + 1


class _FakeResult:
    def __init__(self, rows):
        self._rows = rows

    def __iter__(self):
        return iter(self._rows)


class _FakeConn:
    """SQLite-совместимая заглушка: SELECT -> строки, остальное — запись."""

    def __init__(self, rows=()):
        self._rows = list(rows)
        self.inserts = []

    def execute(self, sql, params=()):
        if sql.lstrip().upper().startswith("SELECT"):
            return _FakeResult(self._rows)
        self.inserts.append((sql, params))
        return _FakeResult([])

    def commit(self):
        pass

    def close(self):
        pass


def _fake_notify_cfg():
    return {"enabled": True, "event_types": {"DEVICE_NEW"}}


_EVENT = {
    "id": 1, "event_type": "DEVICE_NEW", "ip": "10.0.0.5",
    "created_at": TS, "details": "", "hostname": "", "friendly_name": "",
}


def test_notification_delivery_instruments_success_and_error(monkeypatch):
    monkeypatch.setattr(notifications, "fetch_unnotified_events",
                        lambda conn, channels, limit=200: [dict(_EVENT)])
    success_before = metrics.NOTIFICATION_DELIVERIES.get(
        channel="fake", status="success")
    error_before = metrics.NOTIFICATION_DELIVERIES.get(
        channel="fake", status="error")

    def ok_sender(event, subject, text):
        pass

    monkeypatch.setattr(
        notifications, "iter_channels",
        lambda cfg: [("fake", ok_sender)],
    )
    monkeypatch.setattr(
        notifications.db, "get_connection",
        lambda path: _FakeConn(),
    )
    stats = notifications.notify_pending_events("unused.db",
                                                cfg=_fake_notify_cfg())
    assert stats == {"events": 1, "delivered": 1, "failed": 0}
    assert metrics.NOTIFICATION_DELIVERIES.get(
        channel="fake", status="success") == success_before + 1
    assert metrics.NOTIFICATION_DELIVERIES.get(
        channel="fake", status="error") == error_before

    def bad_sender(event, subject, text):
        raise RuntimeError("канал упал")

    monkeypatch.setattr(
        notifications, "iter_channels",
        lambda cfg: [("fake", bad_sender)],
    )
    stats = notifications.notify_pending_events("unused.db",
                                                cfg=_fake_notify_cfg())
    assert stats == {"events": 1, "delivered": 0, "failed": 1}
    assert metrics.NOTIFICATION_DELIVERIES.get(
        channel="fake", status="error") == error_before + 1


def test_lease_events_instruments_all_transitions(tmp_db_path):
    acquired_before = metrics.LEASE_EVENTS.get(event="acquired")
    extended_before = metrics.LEASE_EVENTS.get(event="extended")
    skipped_before = metrics.LEASE_EVENTS.get(event="skipped")
    released_before = metrics.LEASE_EVENTS.get(event="released")

    assert lease.acquire(tmp_db_path, "owner-1", ttl_seconds=600) is True
    assert metrics.LEASE_EVENTS.get(event="acquired") == acquired_before + 1

    # Тот же владелец — продление, не повторный захват.
    assert lease.acquire(tmp_db_path, "owner-1", ttl_seconds=600) is True
    assert metrics.LEASE_EVENTS.get(event="extended") == extended_before + 1

    # Другой процесс при живой аренде — пропуск тика.
    assert lease.acquire(tmp_db_path, "owner-2", ttl_seconds=600) is False
    assert metrics.LEASE_EVENTS.get(event="skipped") == skipped_before + 1

    lease.release(tmp_db_path, "owner-1")
    assert metrics.LEASE_EVENTS.get(event="released") == released_before + 1

    # После освобождения другой владелец захватывает аренду.
    assert lease.acquire(tmp_db_path, "owner-2", ttl_seconds=600) is True
    assert metrics.LEASE_EVENTS.get(event="acquired") == acquired_before + 2


# ---------------------------------------------------------------------------
# Виджет «Здоровье сервера» в дашборде
# ---------------------------------------------------------------------------

def test_dashboard_health_widget_in_sources_and_artifact():
    skeleton = (ROOT / "web-src" / "dashboard.html").read_text(
        encoding="utf-8")
    script = (ROOT / "web-src" / "dashboard.js").read_text(encoding="utf-8")
    artifact = (ROOT / "ncheck" / "web" / "dashboard.html").read_text(
        encoding="utf-8")
    for text in (skeleton, artifact):
        assert "Здоровье сервера" in text
        assert 'id="kpi-health"' in text
        assert 'id="kpi-health-sub"' in text
    assert "renderHealthStats" in script
    assert "/api/health-stats" in script
    assert "formatUptime" in script
