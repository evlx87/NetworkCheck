#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты CLI сервера (``ncheck/server/cli.py``).

БД — настоящая SQLite во ``tmp_path`` (схему создаёт сам init-db);
уведомления, скан и запуск сервера изолированы моками. Тесты
детерминированы и кроссплатформенны: сеть не затрагивается, пути
берутся из ``tmp_path``, права файлов не проверяются.
"""

import os
import signal
import sqlite3
import sys
import types

import pytest

from ncheck.server import cli, lease, store


def _patch_settings(monkeypatch, tmp_path, **extra):
    """Подменяет settings.get: БД — во временный файл, остальное — дефолты."""
    db = str(tmp_path / "server.db")
    overrides = {
        "storage.database": db,
        "server.host": "127.0.0.1",
        "server.port": 8020,
        "server.agent_stale_after_seconds": 300,
        "server.auto_scan": False,
        "server.scan_interval_seconds": 3600,
        "server.report_history_limit": 50,
        "scan.enrich_mode": "fast",
        "scan.passive_timeout": 0,
        "scan.ports": "1-1024",
        "scan.nmap_args": "-T4",
    }
    overrides.update(extra)
    real_get = cli.settings.get

    def fake_get(dotted, default=None):
        if dotted in overrides:
            return overrides[dotted]
        return real_get(dotted, default)

    monkeypatch.setattr(cli.settings, "get", fake_get)
    return db


# ---------- init-db ----------
def test_init_db_creates_schema(monkeypatch, tmp_path, capsys):
    db = _patch_settings(monkeypatch, tmp_path)

    assert cli.main(["init-db"]) == 0

    out = capsys.readouterr().out
    assert "Схема БД готова" in out
    assert os.path.exists(db)


# ---------- key: create/list/revoke на реальной БД ----------
def test_key_lifecycle(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    assert cli.main(["init-db"]) == 0

    # create
    assert cli.main(["key", "create", "--role", "admin",
                     "--label", "(ci)", "--expires-days", "30"]) == 0
    out = capsys.readouterr().out
    assert "Выпущен API-ключ" in out
    assert "Роль: admin" in out
    assert "(ci)" in out
    # Срок жизни задан — «бессрочно» в выводе быть не должно.
    assert "Действует до:" in out
    assert "бессрочно" not in out

    # list показывает созданный ключ
    assert cli.main(["key", "list"]) == 0
    listing = capsys.readouterr().out
    assert "активен" in listing
    assert "роль=admin" in listing

    # revoke существующего и повторный revoke
    key_id = int(listing.split("[")[1].split("]")[0])
    assert cli.main(["key", "revoke", str(key_id)]) == 0
    assert "отозван" in capsys.readouterr().out

    assert cli.main(["key", "revoke", str(key_id)]) == 1
    assert "не найден или уже отозван" in capsys.readouterr().err


def test_key_list_empty_hint(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    assert cli.main(["key", "list"]) == 0

    out = capsys.readouterr().out
    assert "Ни одного API-ключа нет" in out
    assert "key create" in out


# ---------- token: create/list/revoke на реальной БД ----------
def test_token_lifecycle(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    assert cli.main(["token", "create", "--label", "stage",
                     "--expires-minutes", "15", "--max-uses", "3"]) == 0
    out = capsys.readouterr().out
    assert "Токен регистрации агента" in out
    assert "Лимит регистраций: 3" in out

    assert cli.main(["token", "list"]) == 0
    listing = capsys.readouterr().out
    assert "регистраций=0/3" in listing

    token_id = int(listing.split("[")[1].split("]")[0])
    assert cli.main(["token", "revoke", str(token_id)]) == 0
    assert "отозван" in capsys.readouterr().out

    assert cli.main(["token", "revoke", str(token_id)]) == 1
    assert "не найден или уже отозван" in capsys.readouterr().err


def test_token_list_empty_hint(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    assert cli.main(["token", "list"]) == 0

    assert "Токенов регистрации нет" in capsys.readouterr().out


# ---------- agent: list/rotate/revoke ----------
def test_agent_commands_on_empty_db(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    assert cli.main(["agent", "list"]) == 0
    assert "Агентов нет" in capsys.readouterr().out

    # Ротация и отзыв несуществующего агента — мягкая ошибка с кодом 1.
    assert cli.main(["agent", "rotate", "AG-нет"]) == 1
    err = capsys.readouterr().err
    assert err.strip() != ""

    assert cli.main(["agent", "revoke", "AG-нет"]) == 1
    assert "не найден или уже отозван" in capsys.readouterr().err


# ---------- notify-test ----------
def _patch_notifications(monkeypatch, problems=None, enabled=True,
                         channels=None):
    from ncheck.server import notifications

    monkeypatch.setattr(
        notifications, "validate_config",
        lambda: problems if problems is not None else [])
    monkeypatch.setattr(
        notifications, "get_settings",
        lambda: {"enabled": enabled})
    monkeypatch.setattr(
        notifications, "iter_channels",
        lambda cfg: channels if channels is not None else [])
    monkeypatch.setattr(
        notifications, "build_message", lambda event: ("Тема", "Текст"))


def test_notify_test_invalid_config(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    _patch_notifications(monkeypatch, problems=["webhook_url битый"])

    assert cli.main(["notify-test"]) == 1

    out = capsys.readouterr().out
    assert "webhook_url битый" in out
    assert "Конфигурация уведомлений некорректна" in out


def test_notify_test_disabled(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    _patch_notifications(monkeypatch, enabled=False)

    assert cli.main(["notify-test"]) == 0
    assert "Уведомления отключены" in capsys.readouterr().out


def test_notify_test_no_channels(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    _patch_notifications(monkeypatch, channels=[])

    assert cli.main(["notify-test"]) == 1
    assert "Не настроен ни один канал" in capsys.readouterr().out


def test_notify_test_delivers_and_reports_failures(monkeypatch, tmp_path,
                                                   capsys):
    _patch_settings(monkeypatch, tmp_path)
    delivered_calls = []

    def ok_sender(event, subject, text):
        delivered_calls.append(("ok", subject, text))

    def broken_sender(event, subject, text):
        raise RuntimeError("smtp недоступен")

    _patch_notifications(monkeypatch,
                         channels=[("webhook", ok_sender),
                                   ("smtp", broken_sender)])

    assert cli.main(["notify-test"]) == 0

    out = capsys.readouterr().out
    assert "smtp недоступен" in out          # ошибка канала показана
    assert "доставлено: webhook" in out      # успешный канал засчитан
    assert delivered_calls == [("ok", "Тема", "Текст")]


def test_notify_test_all_channels_fail(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    def broken_sender(event, subject, text):
        raise RuntimeError("упало")

    _patch_notifications(monkeypatch,
                         channels=[("telegram", broken_sender)])

    assert cli.main(["notify-test"]) == 1
    assert "Ни один канал не доставил событие" in capsys.readouterr().out


# ---------- scan-once ----------
class _FakeSnapshot:
    """Мини-снапшот, совместимый с печатью результатов."""

    def __getitem__(self, key):
        return {"online_count": 5, "offline_count": 2,
                "total_hosts": 7}[key]


def test_scan_once_single_subnet(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    seen = {}

    def fake_scan(**kwargs):
        seen.update(kwargs)
        return _FakeSnapshot()

    monkeypatch.setattr(cli, "run_network_scan", fake_scan)
    report = str(tmp_path / "manual.xlsx")

    assert cli.main(["scan-once", "-s", "10.0.0.0/24", "--report",
                     report]) == 0

    out = capsys.readouterr().out
    assert "10.0.0.0/24: online=5" in out
    assert "offline=2" in out and "всего адресов=7" in out
    assert "Просканировано подсетей" not in out
    assert seen["subnet"] == "10.0.0.0/24"
    assert seen["report_path"] == report
    assert seen["db_path"].endswith("server.db")


def test_scan_once_multiple_subnets(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    path_calls = []

    monkeypatch.setattr(
        cli.settings, "get_scan_subnets",
        lambda: ["10.0.0.0/24", "10.0.1.0/24"])
    monkeypatch.setattr(
        cli, "report_path_for_subnet",
        lambda report, subnet: path_calls.append((report, subnet))
        or f"{subnet.replace('/', '_')}.xlsx")
    monkeypatch.setattr(cli, "run_network_scan",
                        lambda **kwargs: _FakeSnapshot())

    assert cli.main(["scan-once", "--report", "base.xlsx"]) == 0

    out = capsys.readouterr().out
    assert "Просканировано подсетей: 2" in out
    assert path_calls == [("base.xlsx", "10.0.0.0/24"),
                          ("base.xlsx", "10.0.1.0/24")]


def test_scan_once_error_returns_one(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    def broken_scan(**kwargs):
        raise RuntimeError("ARP-сокет недоступен")

    monkeypatch.setattr(cli, "run_network_scan", broken_scan)

    assert cli.main(["scan-once", "-s", "10.0.0.0/24"]) == 1
    assert "Ошибка сканирования: ARP-сокет недоступен" in \
        capsys.readouterr().err


def test_scan_once_bad_subnets_parser_error(monkeypatch, tmp_path):
    _patch_settings(monkeypatch, tmp_path)

    def broken_subnets():
        raise ValueError("битая подсеть в scan.subnets")

    monkeypatch.setattr(cli.settings, "get_scan_subnets", broken_subnets)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan-once"])
    assert excinfo.value.code == 2


# ---------- serve ----------
class _FakeApp:
    def __init__(self, interrupt=True):
        self.run_kwargs = None
        self.interrupt = interrupt

    def run(self, **kwargs):
        self.run_kwargs = kwargs
        if self.interrupt:
            raise KeyboardInterrupt()


class _FakeScheduler:
    instances = []

    def __init__(self, interval_seconds=None, scan_func=None,
                 run_immediately=False, **kwargs):
        self.started = False
        self.stopped = False
        self.kwargs = kwargs
        _FakeScheduler.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True


def test_serve_requires_cert_and_key_together(monkeypatch, tmp_path):
    _patch_settings(monkeypatch, tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["serve", "--cert", "cert.pem"])
    assert excinfo.value.code == 2


def test_serve_http_without_scheduler(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)
    app = _FakeApp()
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail(
                            "планировщик не должен создаваться"))
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9001"]) == 0

    out = capsys.readouterr().out
    assert "http://127.0.0.1:9001/" in out
    assert "Фоновый сетевой скан отключён" in out
    assert app.run_kwargs["host"] == "127.0.0.1"
    assert app.run_kwargs["port"] == 9001
    assert app.run_kwargs["ssl_context"] is None


def test_serve_https_with_scheduler_and_waitress(monkeypatch, tmp_path,
                                                 capsys):
    db = _patch_settings(monkeypatch, tmp_path,
                         **{"server.auto_scan": True})
    _FakeScheduler.instances.clear()
    app = _FakeApp(interrupt=False)
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(cli, "NetworkScanScheduler", _FakeScheduler)
    monkeypatch.setattr(cli, "_use_waitress", lambda: True)

    served = []

    def fake_wsgi_serve(application, host=None, port=None):
        served.append((application, host, port))

    waitress_mod = types.ModuleType("waitress")
    waitress_mod.serve = fake_wsgi_serve
    monkeypatch.setitem(sys.modules, "waitress", waitress_mod)

    cert = str(tmp_path / "cert.pem")
    key = str(tmp_path / "key.pem")

    assert cli.main(["serve", "--cert", cert, "--key", key,
                     "--port", "9443"]) == 0

    out = capsys.readouterr().out
    assert "https://127.0.0.1:9443/" in out
    assert "Фоновый скан каждые" in out
    sched = _FakeScheduler.instances[0]
    assert sched.started and sched.stopped     # запущен и корректно остановлен
    # R12: серверный планировщик работает под арендой в той же БД.
    assert sched.kwargs["db_path"] == db
    assert served == [(app, "127.0.0.1", 9443)]


def test_serve_warns_about_notification_problems(monkeypatch, tmp_path,
                                                 capsys):
    _patch_settings(monkeypatch, tmp_path)
    from ncheck.server import notifications

    monkeypatch.setattr(
        notifications, "validate_config",
        lambda: ["webhook_url не задан при enabled=true"])
    app = _FakeApp()
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail("не нужен"))
    monkeypatch.setattr(cli, "_use_waitress", lambda: False)

    assert cli.main(["serve"]) == 0

    # configure_logging ставит propagate=False у логгера «ncheck»:
    # предупреждения приходят в stderr собственным обработчиком.
    err = capsys.readouterr().err
    assert "Конфигурация уведомлений" in err
    assert "webhook_url не задан при enabled=true" in err


# ================= РАУНД 4: ХВОСТЫ ПОКРЫТИЯ =================
# ===== ROUND-4 COV-TAILS =====
# 1) _use_waitress (строки 132–136): обе ветки импорта waitress.
# 2) key create с AuthError (строки 232–233): parser.error -> выход 2.
# 3) serve через waitress с Ctrl+C (строки 409–410).
# 4) запасная ветка main() (строки 422–423).


def test_use_waitress_true_when_available(monkeypatch):
    """waitress доступен — сервер выберет его вместо app.run."""
    monkeypatch.setitem(sys.modules, "waitress",
                        types.ModuleType("waitress"))

    assert cli._use_waitress() is True


def test_use_waitress_false_when_missing(monkeypatch):
    """None в sys.modules имитирует отсутствие пакета (ImportError)."""
    monkeypatch.setitem(sys.modules, "waitress", None)

    assert cli._use_waitress() is False


def test_key_create_bad_ttl_reaches_parser_error(monkeypatch, tmp_path,
                                                 capsys):
    """AuthError от create_api_key обрабатывается parser.error (код 2)."""
    _patch_settings(monkeypatch, tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["key", "create", "--expires-days", "0"])

    assert excinfo.value.code == 2
    assert "ttl_days должен быть больше нуля" in capsys.readouterr().err


def test_serve_waitress_keyboard_interrupt_is_clean(monkeypatch, tmp_path,
                                                    capsys):
    """Ctrl+C внутри waitress-сервера не ломает завершение (код 0)."""
    _patch_settings(monkeypatch, tmp_path)
    app = _FakeApp(interrupt=False)      # app.run не должен вызываться
    monkeypatch.setattr(cli, "create_app", lambda **kwargs: app)
    monkeypatch.setattr(cli, "NetworkScanScheduler",
                        lambda **kwargs: pytest.fail(
                            "планировщик не должен создаваться"))
    monkeypatch.setattr(cli, "_use_waitress", lambda: True)

    served = []

    def interrupting_serve(application, host=None, port=None):
        served.append((application, host, port))
        raise KeyboardInterrupt()

    waitress_mod = types.ModuleType("waitress")
    waitress_mod.serve = interrupting_serve
    monkeypatch.setitem(sys.modules, "waitress", waitress_mod)

    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9003",
                     "--no-scheduler"]) == 0

    out = capsys.readouterr().out
    assert "http://127.0.0.1:9003/" in out
    assert served == [(app, "127.0.0.1", 9003)]


class _StubParser:
    """Заглушка парсера: argparse не допускает неизвестные команды."""

    def __init__(self, command):
        self._command = command
        self.help_printed = False

    def parse_args(self, argv=None):
        return types.SimpleNamespace(command=self._command)

    def print_help(self):
        self.help_printed = True


def test_main_unknown_command_prints_help_and_returns_one(monkeypatch):
    """Команда вне известного списка — справка и код возврата 1."""
    stub = _StubParser("нет-такой")
    monkeypatch.setattr(cli, "build_parser", lambda: stub)

    assert cli.main(["что-то"]) == 1
    assert stub.help_printed


# ---------- scheduler: автономный планировщик (R12) ----------
def test_scheduler_once_runs_single_scan(monkeypatch, tmp_path):
    db = _patch_settings(monkeypatch, tmp_path,
                         **{"server.scan_interval_seconds": 120})
    seen = []
    monkeypatch.setattr(
        cli, "run_network_scans", lambda **kwargs: seen.append(kwargs))

    assert cli.main(["scheduler", "--once"]) == 0
    # enable_ports: ни флаг, ни server.auto_scan_ports — выключен.
    assert seen == [{"db_path": db, "enable_ports": False}]

    # После скана в базе осталась строка аренды владельца-процесса.
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute(
            "SELECT owner FROM scheduler_leases").fetchall()
    finally:
        conn.close()
    assert len(rows) == 1


def test_scheduler_once_reports_failure(monkeypatch, tmp_path):
    _patch_settings(monkeypatch, tmp_path)

    def broken(**kwargs):
        raise RuntimeError("скан упал")

    monkeypatch.setattr(cli, "run_network_scans", broken)
    assert cli.main(["scheduler", "--once"]) == 1


def test_scheduler_once_skips_when_lease_held(monkeypatch, tmp_path):
    db = _patch_settings(monkeypatch, tmp_path)
    store.init_server_db(db)
    lease.acquire(db, "another-process", ttl_seconds=3600)
    seen = []
    monkeypatch.setattr(
        cli, "run_network_scans", lambda **kwargs: seen.append(kwargs))

    # Аренду держит другой процесс: скан не запускается, код возврата 1.
    assert cli.main(["scheduler", "--once"]) == 1
    assert seen == []


def test_scheduler_loop_starts_and_stops(monkeypatch, tmp_path, capsys):
    _patch_settings(monkeypatch, tmp_path)

    class _LoopScheduler:
        instances = []

        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.started = False
            self.stopped = False
            self.ticks = 0
            self.joined = False
            _LoopScheduler.instances.append(self)

        def start(self):
            self.started = True

        def is_alive(self):
            self.ticks += 1
            if self.ticks == 1:
                return True  # первая проверка: поток жив — входим в цикл
            # Вторая проверка: «пользователь нажал Ctrl+C» — цикл
            # прерывается, finally останавливает планировщик.
            raise KeyboardInterrupt()

        def join(self, timeout=None):
            self.joined = True

        def stop(self):
            self.stopped = True

    monkeypatch.setattr(cli, "NetworkScanScheduler", _LoopScheduler)
    assert cli.main(["scheduler"]) == 0

    sched = _LoopScheduler.instances[0]
    assert sched.started and sched.stopped
    assert sched.joined              # join внутри цикла вызывался
    assert sched.kwargs["db_path"].endswith("server.db")
    assert sched.kwargs["run_immediately"] is True
    out = capsys.readouterr().out
    assert "автономный планировщик скана" in out


def test_scheduler_rejects_non_positive_interval(monkeypatch, tmp_path):
    _patch_settings(monkeypatch, tmp_path,
                    **{"server.scan_interval_seconds": 0})
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scheduler", "--once"])
    assert excinfo.value.code == 2


def test_scheduler_interval_override(monkeypatch, tmp_path):
    _patch_settings(monkeypatch, tmp_path,
                    **{"server.scan_interval_seconds": 999})
    seen = []

    class _CaptureScheduler:
        def __init__(self, **kwargs):
            seen.append(kwargs)

        def run_once(self):
            return True

    monkeypatch.setattr(cli, "NetworkScanScheduler", _CaptureScheduler)
    assert cli.main(["scheduler", "--once", "--interval", "45"]) == 0
    assert seen[0]["interval_seconds"] == 45


def test_scheduler_sigterm_handler_raises(monkeypatch, tmp_path):
    # SIGTERM (остановка systemd) подменяется на KeyboardInterrupt:
    # проверяем зарегистрированный обработчик без реального сигнала.
    _patch_settings(monkeypatch, tmp_path)
    registered = {}

    def fake_signal(sig, handler):
        registered[sig] = handler
        return None

    monkeypatch.setattr(cli.signal, "signal", fake_signal)

    class _InstantScheduler:
        def __init__(self, **kwargs):
            pass

        def start(self):
            pass

        def is_alive(self):
            return False

        def join(self, timeout=None):
            pass

        def stop(self):
            pass

    monkeypatch.setattr(cli, "NetworkScanScheduler", _InstantScheduler)
    assert cli.main(["scheduler"]) == 0

    handler = registered[signal.SIGTERM]
    with pytest.raises(KeyboardInterrupt):
        handler(signal.SIGTERM, None)
