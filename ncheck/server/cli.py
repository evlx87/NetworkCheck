#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI центрального сервера NetworkCheck."""

import argparse
import errno
import ipaddress
import logging
import os
import signal
import sys
import threading

from ncheck import __version__, audit_chain
from ncheck import settings
from ncheck.logging_config import configure_logging
from ncheck.server import auth, store
from ncheck.server.app import (
    AGENT_PATH_PREFIX,
    create_app,
    make_agents_only_app,
)
from ncheck.server.scheduler import (
    BackupScheduler,
    BuildSyncScheduler,
    NetworkScanScheduler,
    RetentionScheduler,
)
from ncheck.server.scan_service import (
    report_path_for_subnet,
    run_network_scan,
    run_network_scans,
)
from ncheck.server.tls import build_server_ssl_context


def _is_loopback_host(host):
    """True, если адрес однозначно указывает на локальную машину.

    Приватность по умолчанию: дашборд и API не должны слушать не-loopback
    адрес (0.0.0.0, LAN-IP) без явного подтверждения оператора — сетевой
    инвентарь относится к приватным данным.
    """
    if not host:
        return False
    text = str(host).strip().lower()
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        # Имя хоста без явного IP не считаем loopback (перестраховка).
        return False


def _check_port_free(host, port):
    """Свободен ли порт для привязки на указанном адресе.

    Возвращает None, если порт свободен либо занятость определить нельзя
    (например, нет прав привязаться к этому адресу); иначе — описание
    причины занятости. Это диагностика до старта: реальная привязка
    происходит позже, внутри запуска сервера.
    """
    import socket

    connect_host = str(host or "0.0.0.0")
    family = socket.AF_INET6 if ":" in connect_host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((connect_host, int(port)))
        return None
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            return str(exc.strerror or exc)
        return None
    finally:
        sock.close()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ncheck-server",
        description="Центральный сервер NetworkCheck: API агентов, "
                    "периодический сетевой скан и веб-дашборд.",
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Создать/обновить схему SQLite")
    sub.add_parser(
        "notify-test",
        help="Отправить тестовое событие по настроенным каналам уведомлений",
    )

    key = sub.add_parser(
        "key", help="Управление API-ключами аутентификации и RBAC (4.1)"
    )
    key_sub = key.add_subparsers(dest="key_command", required=True)

    key_create = key_sub.add_parser("create", help="Выпустить API-ключ")
    key_create.add_argument(
        "--role", choices=list(auth.ROLES), default="viewer",
        help="Роль ключа: viewer (чтение), operator (+экспорт), "
             "admin (+журнал аудита)",
    )
    key_create.add_argument("--label", default="",
                            help="Метка ключа (для журнала и списка)")
    key_create.add_argument("--expires-days", type=int, default=None,
                            help="Срок жизни в днях (по умолчанию — бессрочно)")

    key_sub.add_parser("list", help="Список API-ключей")

    key_revoke = key_sub.add_parser("revoke", help="Отозвать API-ключ")
    key_revoke.add_argument("key_id", type=int, help="Id ключа из key list")

    audit = sub.add_parser(
        "audit",
        help="Журнал аудита: проверка целостности хеш-цепочки",
    )
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    audit_sub.add_parser(
        "verify-chain",
        help="Проверить хеш-цепочку журнала аудита "
             "(exit code 1 при нарушениях)",
    )

    agent = sub.add_parser(
        "agent", help="Управление агентами: заявки на регистрацию "
                      "(одобрение на сервере), список, ротация и отзыв "
                      "постоянных токенов"
    )
    agent_sub = agent.add_subparsers(dest="agent_command", required=True)

    agent_sub.add_parser("list", help="Список агентов и их статусы")

    agent_sub.add_parser(
        "pending", help="Заявки на регистрацию, ожидающие одобрения"
    )

    agent_approve = agent_sub.add_parser(
        "approve", help="Одобрить заявку на регистрацию агента"
    )
    agent_approve.add_argument("request_id",
                               help="Id заявки из agent pending")
    agent_approve.add_argument("--label", default="",
                               help="Имя компьютера для агента "
                                    "(по умолчанию — из заявки)")

    agent_reject = agent_sub.add_parser(
        "reject", help="Отклонить заявку на регистрацию агента"
    )
    agent_reject.add_argument("request_id",
                              help="Id заявки из agent pending")

    agent_rotate = agent_sub.add_parser(
        "rotate", help="Ротация постоянного токена агента"
    )
    agent_rotate.add_argument("agent_id",
                              help="Id агента из agent list")

    agent_revoke = agent_sub.add_parser(
        "revoke", help="Отозвать агента (его токен перестанет приниматься)"
    )
    agent_revoke.add_argument("agent_id", help="Id агента из agent list")

    agent_config = agent_sub.add_parser(
        "config", help="Настройки агентов (server-driven конфигурация, "
                       "направление 6.2): интервал отчётов"
    )
    agent_config_sub = agent_config.add_subparsers(
        dest="agent_config_command", required=True
    )
    agent_config_show = agent_config_sub.add_parser(
        "show", help="Актуальная конфигурация (глобальная или агента)"
    )
    agent_config_show.add_argument(
        "--agent", default=None, help="Id агента из agent list"
    )
    agent_config_set = agent_config_sub.add_parser(
        "set", help="Задать настройку (глобально или для агента)"
    )
    agent_config_set.add_argument(
        "key", help="Ключ настройки, например report_interval_seconds"
    )
    agent_config_set.add_argument("value", help="Значение настройки")
    agent_config_set.add_argument(
        "--agent", default=None, help="Id агента из agent list"
    )
    agent_config_reset = agent_config_sub.add_parser(
        "reset", help="Сбросить настройку (глобальную или агентскую)"
    )
    agent_config_reset.add_argument("key", help="Ключ настройки")
    agent_config_reset.add_argument(
        "--agent", default=None, help="Id агента из agent list"
    )
    agent_config_list = agent_config_sub.add_parser(
        "list", help="Сохранённые настройки"
    )
    agent_config_list.add_argument(
        "--agent", default=None, help="Показать настройки агента"
    )

    agent_build = agent_sub.add_parser(
        "build", help="Сборки агентов для обновлений (направление 6.3): "
                      "загрузка zip, список, назначение целевой, удаление"
    )
    agent_build_sub = agent_build.add_subparsers(
        dest="agent_build_command", required=True
    )
    agent_build_upload = agent_build_sub.add_parser(
        "upload", help="Загрузить zip-сборку агента на сервер"
    )
    agent_build_upload.add_argument(
        "archive", help="Путь к zip-архиву сборки "
                        "(ncheck-agent-win64-<версия>.zip)"
    )
    agent_build_upload.add_argument(
        "--version", required=True,
        help="Версия агента в сборке, например 2.2.1"
    )
    agent_build_upload.add_argument(
        "--notes", default="", help="Заметка к сборке (до 512 символов)"
    )
    agent_build_sub.add_parser(
        "list", help="Список сборок (id, версия, размер, целевая)"
    )
    agent_build_promote = agent_build_sub.add_parser(
        "promote", help="Назначить сборку целевой — агенты с включённым "
                        "auto_update обновятся до неё"
    )
    agent_build_promote.add_argument(
        "build_id", type=int, help="Id сборки из agent build list"
    )
    agent_build_delete = agent_build_sub.add_parser(
        "delete", help="Удалить сборку (запись и файл; если это целевая — "
                       "автоматические обновления остановятся)"
    )
    agent_build_delete.add_argument(
        "build_id", type=int, help="Id сборки из agent build list"
    )
    agent_build_sub.add_parser(
        "current", help="Текущая целевая сборка или «не назначена»"
    )
    agent_build_sync = agent_build_sub.add_parser(
        "sync",
        help="Синхронизировать сборки из репозитория (GitHub Releases, "
             "секция [agent-updates]; п. 4.5 плана)"
    )
    agent_build_sync.add_argument(
        "--repo", default=None,
        help="Репозиторий owner/name (переопределяет "
             "agent-updates.source_repo)",
    )

    scan_dispatch = sub.add_parser(
        "scan-dispatch",
        help="Распределённое сканирование агентами (пункт 5.1 плана "
             "развития): назначение сегментов enrolled-агентам и "
             "история назначений",
    )
    scan_dispatch_sub = scan_dispatch.add_subparsers(
        dest="scan_dispatch_command", required=True
    )
    sd_assign = scan_dispatch_sub.add_parser(
        "assign", help="Назначить сегмент (CIDR) агенту"
    )
    sd_assign.add_argument(
        "subnet", help="Подсеть в CIDR-нотации, например 10.0.0.0/24"
    )
    sd_assign.add_argument(
        "--agent", required=True, help="Id агента из agent list"
    )
    sd_assign.add_argument(
        "--note", default="", help="Заметка к назначению (до 500 символов)"
    )
    sd_revoke = scan_dispatch_sub.add_parser(
        "revoke",
        help="Отозвать активное назначение: сегмент можно назначить "
             "другому агенту",
    )
    sd_revoke.add_argument(
        "assignment_id", type=int,
        help="Id назначения из scan-dispatch list",
    )
    sd_list = scan_dispatch_sub.add_parser(
        "list", help="История назначений (с фильтрами)"
    )
    sd_list.add_argument(
        "--status", default=None,
        help="Фильтр статуса: assigned|completed|failed|revoked",
    )
    sd_list.add_argument(
        "--agent", default=None, help="Фильтр по id агента"
    )

    serve = sub.add_parser("serve", help="Запустить API и веб-дашборд")
    serve.add_argument("--host", default=settings.get("server.host"))
    serve.add_argument("--port", type=int, default=settings.get("server.port"))
    serve.add_argument(
        "--agents-port", type=int, default=None,
        help="Второй порт только для эндпоинтов агентов "
             "(/api/v1/agents/*); 0 — выключено, один порт "
             "(настройка server.agents_port)",
    )
    serve.add_argument("--no-scheduler", action="store_true",
                       help="Не запускать фоновый сетевой скан")
    serve.add_argument("--enable-ports", action="store_true",
                       help="Сканировать открытые порты в фоновом скане "
                            "(переопределяет server.auto_scan_ports)")
    serve.add_argument("--cert", help="PEM-сертификат для встроенного HTTPS")
    serve.add_argument("--key", help="Приватный ключ для встроенного HTTPS")
    serve.add_argument(
        "--client-ca", default=None,
        help="PEM клиентского ЦС для проверки сертификатов агентов (mTLS, "
             "п. 4.2); по умолчанию server.ssl.client_ca_file",
    )
    serve.add_argument(
        "--require-client-cert", action="store_true",
        help="Требовать клиентский сертификат от агентов (строгий mTLS, "
             "CERT_REQUIRED); по умолчанию server.ssl.require_client_cert",
    )
    serve.add_argument(
        "--allow-remote", action="store_true",
        help="Разрешить привязку к не-loopback адресу (0.0.0.0/LAN). Без "
             "этого флага сервер откажется стартовать на внешнем адресе — "
             "приватность по умолчанию.",
    )
    serve.add_argument(
        "--no-dashboard", action="store_true",
        help="Не запускать веб-дашборд: только API (страница «/» отвечает "
             "404). То же самое даёт server.dashboard_enabled = false "
             "в конфигурации.",
    )

    scheduler = sub.add_parser(
        "scheduler",
        help="Автономный планировщик сетевого скана (R12): отдельный "
             "сервис или cron вместо фонового потока внутри сервера",
    )
    scheduler.add_argument(
        "--once", action="store_true",
        help="Выполнить один скан и выйти (режим для cron)")
    scheduler.add_argument(
        "--interval", type=int, default=None,
        help="Интервал сканирования в секундах (по умолчанию — "
             "server.scan_interval_seconds)")
    scheduler.add_argument(
        "--enable-ports", action="store_true",
        help="Сканировать открытые порты в сканах планировщика "
             "(переопределяет server.auto_scan_ports)")

    scan = sub.add_parser("scan-once", help="Выполнить один сетевой скан и выйти")
    scan.add_argument(
        "-s", "--subnet", default=None,
        help="Одна подсеть (CIDR). По умолчанию — все подсети из "
             "scan.subnets (или scan.subnet, если список пуст)",
    )
    scan.add_argument("--enrich-mode", choices=["fast", "normal", "deep"],
                      default=settings.get("scan.enrich_mode"))
    scan.add_argument("--passive-timeout", type=int,
                      default=settings.get("scan.passive_timeout"))
    scan.add_argument("--iface", default=None)
    scan.add_argument("--enable-ports", action="store_true")
    scan.add_argument("--ports", default=settings.get("scan.ports"))
    scan.add_argument("--nmap-args", default=settings.get("scan.nmap_args"))
    scan.add_argument("--report", default=None,
                      help="Дополнительно сохранить Excel-отчёт")

    return parser


def _use_waitress():
    """Возвращает True, если waitress доступен и считается предпочтительным."""
    try:
        import waitress  # noqa: F401
        return True
    except ImportError:
        return False


def _server_log_file():
    """Путь лог-файла сервера: storage.logs_dir/server.log.

    Секреты в лог не пишутся; при недоступности директории возвращает
    None — тогда работаем только с консолью.
    """
    logs_dir = settings.get("storage.logs_dir")
    os.makedirs(logs_dir, exist_ok=True)
    return os.path.join(logs_dir, "server.log")


def _run_build_command(args, conn, parser):
    """Команды ``ncheck-server agent build`` (направление 6.3)."""
    db_path = settings.get("storage.database")
    sub_cmd = args.agent_build_command
    if sub_cmd == "upload":
        try:
            build = store.add_agent_build(
                conn, db_path, args.archive, args.version,
                notes=args.notes, actor="cli",
            )
        except (ValueError, OSError) as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        print(f"[+] Сборка загружена: id={build['id']}, "
              f"версия={build['version']}, размер={build['size_bytes']} байт")
        print(f"    sha256={build['sha256']}")
        print("[i] Назначьте её целевой, чтобы агенты обновились: "
              f"ncheck-server agent build promote {build['id']}")
        return 0
    if sub_cmd == "list":
        rows = store.list_agent_builds(conn)
        if not rows:
            print("[i] Сборок нет. Загрузите: ncheck-server agent build "
                  "upload <zip> --version <версия>")
            return 0
        for row in rows:
            mark = "  ← целевая" if row["is_target"] else ""
            print(f"id={row['id']}; версия={row['version']}; "
                  f"размер={row['size_bytes']}; "
                  f"загружена={row['uploaded_at']}; "
                  f"заметка={row['notes'] or '—'}{mark}")
        return 0
    if sub_cmd == "promote":
        try:
            row = store.set_target_build(conn, args.build_id, actor="cli")
        except ValueError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        print(f"[+] Целевая сборка: {row['version']} (id={row['id']}). "
              "Агенты с включённым auto_update обновятся до неё.")
        return 0
    if sub_cmd == "delete":
        if store.delete_agent_build(conn, args.build_id, db_path=db_path,
                                    actor="cli"):
            print(f"[+] Сборка {args.build_id} удалена (запись и файл)")
            return 0
        print(f"[!] Сборка {args.build_id} не найдена", file=sys.stderr)
        return 1
    if sub_cmd == "current":
        row = store.get_target_build(conn)
        if row is None:
            print("[i] Целевая сборка не назначена: автоматические "
                  "обновления агентов не выполняются")
            return 0
        print(f"[i] Целевая сборка: id={row['id']}, версия={row['version']}, "
              f"sha256={row['sha256']}")
        return 0
    if sub_cmd == "sync":
        from ncheck.server import build_sync
        repo = str(args.repo or "").strip() or str(
            settings.get("agent-updates.source_repo") or "").strip()
        if not repo:
            print("[!] Репозиторий не настроен: заполните "
                  "agent-updates.source_repo в config.toml или передайте "
                  "--repo owner/name", file=sys.stderr)
            return 1
        token = build_sync.get_token(
            settings.get("agent-updates.token_env"))
        try:
            result = build_sync.sync_builds(conn, db_path, repo,
                                            token=token)
        except build_sync.GitHubSyncError as exc:
            print(f"[!] Ошибка синхронизации: {exc}", file=sys.stderr)
            return 1
        print(f"[i] Найдено: {result['found']}; зарегистрировано: "
              f"{result['registered']}; пропущено (уже есть): "
              f"{result['skipped']}")
        for err in result["errors"]:
            print(f"[!] {err}", file=sys.stderr)
        return 1 if result["errors"] else 0
    parser.error(f"Неизвестная команда: {sub_cmd}")


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        log_file = _server_log_file()
    except OSError:
        log_file = None
    try:
        configure_logging(level=logging.INFO, log_file=log_file)
    except OSError:
        # Файл логов не открылся — не ломаем запуск, работаем без файла.
        configure_logging(level=logging.INFO)
    logger = logging.getLogger(__name__)

    if args.command == "init-db":
        store.init_server_db()
        logger.info("Схема БД инициализирована: %s",
                    settings.get("storage.database"))
        print(f"[+] Схема БД готова: {settings.get('storage.database')}")
        return 0

    if args.command == "notify-test":
        from ncheck.server import notifications
        from ncheck.timeutil import now_iso

        store.init_server_db()
        problems = notifications.validate_config()
        for problem in problems:
            print(f"[!] {problem}")
        if problems:
            print("[!] Конфигурация уведомлений некорректна — "
                  "исправьте [notifications] в config.toml")
            return 1
        cfg = notifications.get_settings()
        if not cfg["enabled"]:
            print("[i] Уведомления отключены (notifications.enabled = false)")
            return 0
        channels = notifications.iter_channels(cfg)
        if not channels:
            print("[i] Не настроен ни один канал: заполните webhook_url, "
                  "smtp_* или telegram_* в [notifications]")
            return 1
        event = {
            "id": 0,
            "created_at": now_iso(),
            "event_type": "DEVICE_NEW",
            "device_id": None,
            "ip": "192.0.2.1",
            "details": "тестовое событие (ncheck-server notify-test)",
            "hostname": "",
            "friendly_name": "",
        }
        subject, text = notifications.build_message(event)
        delivered = []
        for channel, sender in channels:
            try:
                sender(event, subject, text)
                delivered.append(channel)
                logger.info("Тестовое событие доставлено через канал %s",
                            channel)
            except Exception as exc:
                logger.error("Тестовое событие не доставлено (канал %s): %s",
                             channel, exc)
                print(f"[!] Канал {channel}: {exc}")
        if delivered:
            print(f"[+] Тестовое событие доставлено: {', '.join(delivered)}")
            return 0
        print("[!] Ни один канал не доставил событие")
        return 1

    if args.command == "key":
        store.init_server_db()
        conn = store.get_server_connection()
        try:
            if args.key_command == "create":
                raw_key, expires_at = auth.create_api_key(
                    conn,
                    role=args.role,
                    label=args.label,
                    ttl_days=args.expires_days,
                )
                print("[+] Выпущен API-ключ:")
                print(f"    {raw_key}")
                print(f"    Роль: {args.role}; метка: {args.label or '(нет)'}")
                print(f"    Действует до: {expires_at or 'бессрочно'}")
                print("[!] Ключ показывается один раз; в БД хранится только хеш.")
                return 0
            if args.key_command == "list":
                keys = auth.list_api_keys(conn)
                if not keys:
                    print("[i] Ни одного API-ключа нет. Создать: "
                          "ncheck-server key create --role admin")
                    return 0
                for row in keys:
                    state = "отозван" if row["revoked_at"] else "активен"
                    expires = row["expires_at"] or "бессрочно"
                    print(f"[{row['id']}] {state}; роль={row['role']}; "
                          f"метка={row['label'] or '(нет)'}; "
                          f"до={expires}; последний вход={row['last_used_at'] or '—'}")
                return 0
            # revoke
            if auth.revoke_api_key(conn, args.key_id):
                print(f"[+] Ключ {args.key_id} отозван")
                return 0
            print(f"[!] Ключ {args.key_id} не найден или уже отозван",
                  file=sys.stderr)
            return 1
        except auth.AuthError as exc:
            parser.error(str(exc))
        finally:
            conn.close()

    if args.command == "audit":
        store.init_server_db()
        conn = store.get_server_connection()
        try:
            ok, problems = audit_chain.verify_chain(conn)
        finally:
            conn.close()
        if ok:
            print("[+] OK: хеш-цепочка журнала аудита цела")
            return 0
        for problem in problems:
            print(f"[!] запись id={problem['id']}: {problem['reason']}")
        print(f"[!] Нарушений хеш-цепочки: {len(problems)}")
        return 1

    if args.command == "agent":
        store.init_server_db()
        conn = store.get_server_connection()
        try:
            if args.agent_command == "build":
                return _run_build_command(args, conn, parser)
            if args.agent_command == "list":
                agents = store.list_agents(
                    conn,
                    stale_after_seconds=settings.get(
                        "server.agent_stale_after_seconds"
                    ),
                )
                if not agents:
                    print("[i] Агентов нет")
                    return 0
                for row in agents:
                    expires = row.get("token_expires_at") or "бессрочно"
                    print(f"{row['agent_id']}; статус={row['status']}; "
                          f"хост={row['hostname'] or '(нет)'}; "
                          f"версия={row['agent_version'] or '—'}; "
                          f"last_seen={row['last_seen'] or '—'}; "
                          f"токен до={expires}")
                return 0
            if args.agent_command == "pending":
                rows = store.list_enroll_requests(conn)
                if not rows:
                    print("[i] Заявок на регистрацию нет")
                    return 0
                for row in rows:
                    print(f"{row['request_id']}; "
                          f"хост={row['hostname'] or '(нет)'}; "
                          f"ОС={row['os_info'] or '—'}; "
                          f"IP={row['remote_ip'] or '—'}; "
                          f"создана={row['created_at']}; "
                          f"до={row['expires_at']}")
                print("[i] Одобрить: ncheck-server agent approve <id>; "
                      "отклонить: ncheck-server agent reject <id>")
                return 0
            if args.agent_command == "approve":
                try:
                    result = store.approve_enroll_request(
                        conn, args.request_id, label=args.label,
                        actor="cli",
                        token_ttl_days=settings.get(
                            "server.agent_token_ttl_days"
                        ),
                    )
                except store.EnrollmentError as exc:
                    print(f"[!] {exc}", file=sys.stderr)
                    return 1
                print(f"[+] Заявка одобрена: агент {result['agent_id']} "
                      f"({result['hostname'] or 'без имени'})")
                print("[i] Агент получит постоянный токен автоматически "
                      "при следующем опросе сервера")
                return 0
            if args.agent_command == "reject":
                if store.reject_enroll_request(conn, args.request_id,
                                               actor="cli"):
                    print(f"[+] Заявка {args.request_id} отклонена")
                    return 0
                print(f"[!] Заявка {args.request_id} не найдена или уже "
                      "обработана", file=sys.stderr)
                return 1
            if args.agent_command == "rotate":
                try:
                    raw_token, rotated_at = store.rotate_agent_token(
                        conn, args.agent_id
                    )
                except ValueError as exc:
                    print(f"[!] {exc}", file=sys.stderr)
                    return 1
                print("[+] Токен агента ротирован:")
                print(f"    {raw_token}")
                print(f"    Момент ротации: {rotated_at}")
                print("[!] Старый токен больше не действует; новый "
                      "показывается один раз.")
                return 0
            if args.agent_command == "config":
                try:
                    default_interval = int(settings.get(
                        "server.agent_report_interval_seconds"
                    ))
                except (TypeError, ValueError):
                    parser.error(
                        "server.agent_report_interval_seconds должен "
                        "быть целым числом"
                    )
                defaults = {
                    "report_interval_seconds": default_interval,
                }
                scope_arg = args.agent or ""
                sub_cmd = args.agent_config_command
                if sub_cmd == "show":
                    config = store.effective_agent_config(
                        conn, scope_arg, defaults=defaults
                    )
                    label = (f"агента {args.agent}" if args.agent
                             else "глобальная (для всех агентов)")
                    print(f"[i] Конфигурация {label}:")
                    for key in sorted(config):
                        print(f"    {key} = {config[key]}")
                    return 0
                if sub_cmd == "set":
                    try:
                        record = store.set_agent_setting(
                            conn, scope_arg, args.key, args.value,
                            actor="cli",
                        )
                    except ValueError as exc:
                        print(f"[!] {exc}", file=sys.stderr)
                        return 1
                    scope = record["agent_id"] or "(глобально)"
                    print(f"[+] Настройка {record['key']}="
                          f"{record['value']} сохранена ({scope})")
                    return 0
                if sub_cmd == "reset":
                    if store.unset_agent_setting(conn, scope_arg,
                                                 args.key, actor="cli"):
                        scope = args.agent or "(глобально)"
                        print(f"[+] Настройка {args.key} сброшена "
                              f"({scope}): действует глобальная настройка "
                              "или значение конфигурации сервера")
                        return 0
                    print(f"[!] Настройка {args.key} не найдена",
                          file=sys.stderr)
                    return 1
                # list
                rows = store.list_agent_settings(conn, args.agent)
                if not rows:
                    print("[i] Настроек нет")
                    return 0
                for row in rows:
                    scope = row["agent_id"] or "(глобально)"
                    print(f"{scope}; {row['key']}={row['value']}; "
                          f"обновлено={row['updated_at']}")
                return 0
            # revoke
            if store.revoke_agent(conn, args.agent_id):
                print(f"[+] Агент {args.agent_id} отозван: его токен "
                      "больше не принимается")
                return 0
            print(f"[!] Агент {args.agent_id} не найден или уже отозван",
                  file=sys.stderr)
            return 1
        finally:
            conn.close()

    if args.command == "scan-dispatch":
        store.init_server_db()
        conn = store.get_server_connection()
        try:
            if args.scan_dispatch_command == "assign":
                try:
                    assignment = store.create_scan_assignment(
                        conn, args.subnet, args.agent,
                        actor="cli", note=args.note,
                    )
                except store.DispatchError as exc:
                    print(f"[!] {exc}", file=sys.stderr)
                    return 1
                print(f"[+] Назначение id={assignment['id']}: сегмент "
                      f"{assignment['subnet']} -> агент "
                      f"{assignment['agent_id']}")
                return 0
            if args.scan_dispatch_command == "revoke":
                try:
                    assignment = store.revoke_scan_assignment(
                        conn, args.assignment_id, actor="cli"
                    )
                except store.DispatchError as exc:
                    print(f"[!] {exc}", file=sys.stderr)
                    return 1
                print(f"[+] Назначение id={assignment['id']} отозвано: "
                      f"сегмент {assignment['subnet']} больше не назначен")
                return 0
            # list
            try:
                items, total = store.list_scan_assignments(
                    conn,
                    status=args.status,
                    agent_id=args.agent,
                )
            except ValueError as exc:
                print(f"[!] {exc}", file=sys.stderr)
                return 1
            if not items:
                print("[i] Назначений нет")
                return 0
            for item in items:
                agent = item["agent_id"] or "(не назначен)"
                line = (f"{item['id']}; {item['subnet']}; {agent}; "
                        f"статус={item['status']}; "
                        f"назначено={item['assigned_at']}")
                if item["completed_at"]:
                    line += f"; завершено={item['completed_at']}"
                print(line)
            print(f"[i] Всего: {total}")
            return 0
        finally:
            conn.close()

    if args.command == "scan-once":
        store.init_server_db()
        try:
            subnets = (
                [args.subnet] if args.subnet
                else settings.get_scan_subnets()
            )
        except ValueError as exc:
            parser.error(str(exc))
        try:
            results = []
            for subnet in subnets:
                report_path = (
                    report_path_for_subnet(args.report, subnet)
                    if len(subnets) > 1 else args.report
                )
                snapshot = run_network_scan(
                    subnet=subnet,
                    db_path=settings.get("storage.database"),
                    enrich_mode=args.enrich_mode,
                    passive_timeout=args.passive_timeout,
                    interface=args.iface,
                    enable_ports=args.enable_ports,
                    ports_range=args.ports,
                    nmap_args=args.nmap_args,
                    report_path=report_path,
                )
                results.append((subnet, snapshot))
        except Exception as exc:
            logger.exception("Скан завершился ошибкой: %s", exc)
            print(f"[!] Ошибка сканирования: {exc}", file=sys.stderr)
            return 1
        for subnet, snapshot in results:
            print(
                f"[+] {subnet}: online={snapshot['online_count']}, "
                f"offline={snapshot['offline_count']}, "
                f"всего адресов={snapshot['total_hosts']}"
            )
        if len(results) > 1:
            print(f"[+] Просканировано подсетей: {len(results)}")
        return 0

    if args.command == "scheduler":
        # R12: автономный планировщик — отдельный процесс/сервис/cron.
        # Аренда в SQLite не даёт запустить дубль скана, если серверный
        # процесс тоже сканирует (или запущено несколько копий).
        store.init_server_db()
        db_path = settings.get("storage.database")
        interval = (args.interval if args.interval is not None
                    else settings.get("server.scan_interval_seconds"))
        if interval <= 0:
            parser.error(
                "--interval и server.scan_interval_seconds должны "
                "быть больше нуля")
        scheduler = NetworkScanScheduler(
            interval_seconds=interval,
            scan_func=lambda: run_network_scans(
                db_path=db_path,
                enable_ports=(args.enable_ports
                              or bool(settings.get("server.auto_scan_ports"))),
            ),
            run_immediately=True,
            name="networkcheck-scheduler",
            db_path=db_path,
        )
        if args.once:
            # Режим cron: один скан и выход. Код возврата отражает
            # результат (0 — успех, 1 — ошибка или скан занят/аренда
            # держится другим процессом).
            ok = scheduler.run_once()
            return 0 if ok else 1
        print(f"[*] NetworkCheck {__version__} — автономный "
              f"планировщик скана")
        print(f"[*] SQLite: {db_path}")
        print(f"[*] Скан каждые {interval} с; аренда защищает от дублей")
        logger.info(
            "Автономный планировщик запущен: интервал %s с, SQLite: %s",
            interval, db_path,
        )
        # SIGTERM (остановка systemd) — graceful, как Ctrl+C.
        if hasattr(signal, "SIGTERM"):
            def _terminate(signum, frame):
                raise KeyboardInterrupt()
            signal.signal(signal.SIGTERM, _terminate)
        try:
            scheduler.start()
            while scheduler.is_alive():
                scheduler.join(timeout=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            scheduler.stop()
            logger.info("Автономный планировщик остановлен")
        return 0

    if args.command == "serve":
        # Приватность по умолчанию: дашборд и API слушают только loopback.
        # Не-loopback адрес раскрывает приватный инвентарь в сеть — нужно
        # явное подтверждение оператора (--allow-remote или NC_ALLOW_REMOTE).
        remote_allowed = (
            bool(args.allow_remote)
            or os.environ.get("NC_ALLOW_REMOTE", "").strip().lower()
            in ("1", "true", "yes", "on")
        )
        if not _is_loopback_host(args.host) and not remote_allowed:
            print(
                f"[!] Адрес {args.host!r} не является loopback: сервер был "
                f"бы доступен из сети, а данные NetworkCheck — приватные.\n"
                f"    Запустите с --host 127.0.0.1 (только локально) либо, "
                f"если удалённый доступ осознан, добавьте --allow-remote "
                f"(или задайте окружение NC_ALLOW_REMOTE=1).",
                file=sys.stderr,
            )
            return 2
        if not _is_loopback_host(args.host):
            logger.warning(
                "ВНИМАНИЕ: сервер привязан к не-loopback адресу %s — "
                "дашборд и API доступны из сети. Настройте TLS (--cert/--key) "
                "и API-ключи.", args.host,
            )
            print(
                f"[!] ВНИМАНИЕ: {args.host} — не loopback; дашборд и API "
                f"доступны из сети (осознанно, --allow-remote).",
                file=sys.stderr,
            )
        if bool(args.cert) != bool(args.key):
            parser.error("--cert и --key нужно указывать вместе")
        # mTLS (п. 4.2): клиентский ЦС и строгость проверки; флаги
        # переопределяют конфигурацию server.ssl.*.
        client_ca_file = str(
            args.client_ca
            or settings.get("server.ssl.client_ca_file")
            or ""
        ).strip()
        require_client_cert = bool(args.require_client_cert) or bool(
            settings.get("server.ssl.require_client_cert")
        )
        if require_client_cert and not client_ca_file:
            parser.error(
                "--require-client-cert / server.ssl.require_client_cert "
                "требуют клиентский ЦС: укажите --client-ca FILE или "
                "server.ssl.client_ca_file"
            )
        if client_ca_file and not (args.cert and args.key):
            parser.error(
                "клиентский ЦС (--client-ca / server.ssl.client_ca_file) "
                "настраивает проверку сертификатов агентов только во "
                "встроенном TLS-сервере: укажите --cert/--key"
            )
        # Раздельные порты: разрешение и проверка до тяжёлой инициализации.
        try:
            agents_port = (
                args.agents_port if args.agents_port is not None
                else int(settings.get("server.agents_port") or 0)
            )
        except (TypeError, ValueError):
            parser.error(
                "server.agents_port должен быть целым числом (0 — выключено)"
            )
        if agents_port < 0 or agents_port > 65535:
            parser.error("--agents-port должен быть в диапазоне 0–65535")
        if agents_port and agents_port == args.port:
            parser.error("агентский порт должен отличаться от основного (--port)")
        # Дружелюбная диагностика занятых портов до создания БД и планировщика.
        for port_label, port_value in (
                ("основной", args.port), ("агентский", agents_port)):
            if not port_value:
                continue
            busy_reason = _check_port_free(args.host, port_value)
            if busy_reason:
                print(
                    f"[!] Порт {port_value} ({port_label}) занят: "
                    f"{busy_reason}.\n    Освободите порт или укажите другой: "
                    f"--port / --agents-port (server.port / server.agents_port).",
                    file=sys.stderr,
                )
                return 2
        store.init_server_db()
        # Валидация конфигурации уведомлений (этап 3.3): предупреждаем
        # при старте, а не при первой доставке.
        from ncheck.server import notifications
        for problem in notifications.validate_config():
            logger.warning("Конфигурация уведомлений: %s", problem)
        include_dashboard = (
            not args.no_dashboard
            and bool(settings.get("server.dashboard_enabled"))
        )
        app = create_app(
            db_path=settings.get("storage.database"),
            stale_after_seconds=settings.get("server.agent_stale_after_seconds"),
            history_limit=settings.get("server.report_history_limit"),
            include_dashboard=include_dashboard,
        )
        scheduler = None
        if settings.get("server.auto_scan") and not args.no_scheduler:
            scheduler = NetworkScanScheduler(
                interval_seconds=settings.get("server.scan_interval_seconds"),
                scan_func=lambda: run_network_scans(
                    db_path=settings.get("storage.database"),
                    enable_ports=(args.enable_ports
                                  or bool(settings.get("server.auto_scan_ports"))),
                ),
                run_immediately=True,
                db_path=settings.get("storage.database"),
            )
            scheduler.start()

        # Направление 3, п. 3.3: периодическое резервное копирование БД
        # (секция [backup]); аренда db-backup защищает от дублей между
        # процессами сервера.
        backup_scheduler = None
        if settings.get("backup.enabled"):
            backup_scheduler = BackupScheduler(
                interval_seconds=(
                    float(settings.get("backup.interval_hours")) * 3600.0),
                run_immediately=False,
                db_path=settings.get("storage.database"),
            )
            backup_scheduler.start()

        # Направление 3, п. 3.4: фоновая задача ретенции (секция
        # [retention]): месячные агрегаты monthly_stats и сжатие старых
        # строк scan_devices. Аренда db-retention защищает от дублей
        # между процессами сервера.
        retention_scheduler = None
        if settings.get("retention.enabled"):
            retention_scheduler = RetentionScheduler(
                interval_seconds=(
                    float(settings.get("retention.interval_hours")) * 3600.0),
                run_immediately=False,
                db_path=settings.get("storage.database"),
            )
            retention_scheduler.start()

        # План v2.4.x, п. 4.5: фоновая синхронизация сборок агентов из
        # репозитория (секция [agent-updates]); аренда db-build-sync
        # исключает дубли между процессами сервера.
        build_sync_scheduler = None
        if settings.get("agent-updates.auto_sync") and str(
                settings.get("agent-updates.source_repo") or "").strip():
            from ncheck.server import build_sync as build_sync_mod

            def _build_sync_once():
                db = settings.get("storage.database")
                sync_conn = store.get_server_connection(db)
                try:
                    return build_sync_mod.sync_builds(
                        sync_conn, db,
                        str(settings.get("agent-updates.source_repo")
                            or "").strip(),
                        token=build_sync_mod.get_token(
                            settings.get("agent-updates.token_env")),
                    )
                finally:
                    sync_conn.close()

            build_sync_scheduler = BuildSyncScheduler(
                interval_seconds=(
                    float(settings.get("agent-updates.interval_hours"))
                    * 3600.0),
                sync_func=_build_sync_once,
                run_immediately=False,
                db_path=settings.get("storage.database"),
            )
            build_sync_scheduler.start()

        scheme = "https" if args.cert else "http"
        print(f"[*] NetworkCheck {__version__}")
        if include_dashboard:
            print(f"[*] Дашборд и API: {scheme}://{args.host}:{args.port}/")
        else:
            print(f"[*] API (веб-дашборд отключён): "
                  f"{scheme}://{args.host}:{args.port}/api/health")
        if agents_port:
            print(f"[*] Эндпоинты агентов: "
                  f"{scheme}://{args.host}:{agents_port}"
                  f"{AGENT_PATH_PREFIX}")
        print(f"[*] SQLite: {settings.get('storage.database')}")
        if scheduler is not None:
            print("[*] Фоновый скан каждые "
                  f"{settings.get('server.scan_interval_seconds')} с")
        else:
            print("[i] Фоновый сетевой скан отключён")
        if backup_scheduler is not None:
            print("[*] Резервное копирование БД каждые "
                  f"{settings.get('backup.interval_hours')} ч "
                  "(хранится копий: "
                  f"{settings.get('backup.keep')})")
        if retention_scheduler is not None:
            print("[*] Ретенция: месячные агрегаты "
                  f"{'вкл' if settings.get('retention.rollup') else 'выкл'}, "
                  "хранение scan_devices: "
                  f"{settings.get('retention.scan_devices_keep_months')} мес., "
                  f"задача каждые "
                  f"{settings.get('retention.interval_hours')} ч")
        if build_sync_scheduler is not None:
            print("[*] Синхронизация сборок агентов из репозитория "
                  f"({settings.get('agent-updates.source_repo')}) каждые "
                  f"{settings.get('agent-updates.interval_hours')} ч")
        scan_state = (
            f"каждые {settings.get('server.scan_interval_seconds')} с"
            if scheduler is not None else "отключён"
        )
        logger.info(
            "Старт сервера NetworkCheck %s: адрес %s://%s:%s, SQLite: %s, "
            "TLS: %s, фоновый скан: %s",
            __version__, scheme, args.host, args.port,
            settings.get("storage.database"),
            "включён" if args.cert else "выключен", scan_state,
        )
        # 4.4 WSGI: вместо app.run (встроенный сервер разработки) —
        # waitress в проде. app.run оставлен только для локальной отладки.
        if _use_waitress():
            if args.cert:
                waitress_tls_note = (
                    "waitress не терминирует TLS: --cert/--key и mTLS-"
                    "настройки (--client-ca/--require-client-cert) "
                    "проигнорированы; запускайте без waitress (встроенный "
                    "сервер) либо терминируйте TLS reverse proxy "
                    "(docs/deployment.md, «mTLS для агентов»)"
                )
                logger.warning(waitress_tls_note)
                print(f"[!] {waitress_tls_note}", file=sys.stderr)
            from waitress import serve as _wsgi_serve

            agent_server = None
            if agents_port:
                from waitress import create_server as _wsgi_create_server
                logger.info(
                    "Агентский слушатель: %s://%s:%s — только %s*",
                    scheme, args.host, agents_port, AGENT_PATH_PREFIX,
                )
                try:
                    agent_server = _wsgi_create_server(
                        make_agents_only_app(app),
                        host=args.host, port=agents_port,
                    )
                except OSError as exc:
                    print(f"[!] Не удалось занять агентский порт "
                          f"{agents_port}: {exc}", file=sys.stderr)
                    if scheduler is not None:
                        scheduler.stop()
                    return 2
                threading.Thread(
                    target=agent_server.run, daemon=True,
                    name="ncheck-agents-listener",
                ).start()
            logger.info("Запуск WSGI через waitress: %s://%s:%s",
                        scheme, args.host, args.port)
            try:
                _wsgi_serve(app, host=args.host, port=args.port)
            except KeyboardInterrupt:
                pass
            except OSError as exc:
                print(f"[!] Не удалось занять основной порт {args.port}: "
                      f"{exc}", file=sys.stderr)
            finally:
                if agent_server is not None:
                    try:
                        agent_server.close()
                    except Exception:  # pragma: no cover — best-effort
                        logger.debug("агентский слушатель не закрылся чисто")
        else:
            if agents_port:
                print("[i] Раздельные порты требуют waitress (промышленная "
                      "зависимость); запускаюсь на одном порте.",
                      file=sys.stderr)
            ssl_context = None
            if args.cert:
                try:
                    ssl_context = build_server_ssl_context(
                        args.cert, args.key,
                        client_ca_file=client_ca_file or None,
                        require_client_cert=require_client_cert,
                    )
                except (OSError, ValueError) as exc:
                    print(f"[!] Не удалось загрузить TLS-материалы сервера: "
                          f"{exc}", file=sys.stderr)
                    return 2
                if client_ca_file:
                    mode = ("обязательны" if require_client_cert
                            else "необязательны (проверяются при "
                                 "предъявлении)")
                    print(f"[*] mTLS агентов: клиентские сертификаты {mode}; "
                          f"ЦС: {client_ca_file}")
            try:
                app.run(host=args.host, port=args.port, debug=False,
                        use_reloader=False, threaded=True,
                        ssl_context=ssl_context)
            except KeyboardInterrupt:
                pass
        logger.info("Остановка сервера: приём запросов завершён")
        if scheduler is not None:
            scheduler.stop()
            logger.info("Фоновый планировщик остановлен")
        if backup_scheduler is not None:
            backup_scheduler.stop()
            logger.info("Планировщик резервного копирования остановлен")
        if retention_scheduler is not None:
            retention_scheduler.stop()
            logger.info("Планировщик ретенции остановлен")
        if build_sync_scheduler is not None:
            build_sync_scheduler.stop()
            logger.info("Планировщик синхронизации сборок остановлен")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
