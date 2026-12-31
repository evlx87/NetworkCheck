#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI кроссплатформенного агента NetworkCheck."""

import argparse
import json
import logging
import sys
from pathlib import Path

from ncheck import __version__
from ncheck.agent import updater
from ncheck.agent.client import (
    AgentClientError,
    AgentTokenRejected,
    enroll,
    fetch_agent_config,
    load_state,
    run_agent,
)
from ncheck.agent.collector import build_report, collect_inventory
from ncheck.agent.dispatch import process_scan_dispatch

logger = logging.getLogger(__name__)


def default_state_file():
    try:
        from platformdirs import user_config_dir
        base = Path(user_config_dir("NetworkCheck", appauthor=False))
    except Exception as exc:
        # platformdirs желателен, но не обязателен: есть резервный путь.
        logger.debug("platformdirs недоступен, резервный каталог: %s", exc)
        base = Path.home() / ".config" / "networkcheck"
    return str(base / "agent.json")


def _verify_value(ca_cert=None, insecure=False):
    if insecure:
        logger.warning("проверка TLS-сертификата отключена (--insecure)")
        return False
    if ca_cert:
        return str(Path(ca_cert).expanduser())
    return True


def _run_update_command(args):
    """Команды ``ncheck-agent update`` (направление 6.3, pull-модель)."""
    sub_cmd = args.update_command
    base = updater.updates_base_for(args.state_file)
    if sub_cmd == "check":
        try:
            state = load_state(args.state_file)
        except AgentClientError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        config = fetch_agent_config(state, timeout=15)
        if config is None:
            print("[!] Сервер недоступен или вернул некорректную "
                  "конфигурацию", file=sys.stderr)
            return 1
        task = updater.plan_update(
            config,
            current_version=__version__,
            pending_dirs=updater.pending_versions(base),
            last_attempt=updater.load_update_state(base).get("last_attempt"),
        )
        build = config.get("build")
        auto = config.get("auto_update", True)
        print(f"[i] Локальная версия агента: {__version__}")
        print(f"[i] auto_update (настройка сервера): {auto}")
        if isinstance(build, dict) and build.get("version"):
            sha = str(build.get("sha256") or "")[:12]
            print(f"[i] Целевая сборка на сервере: {build['version']} "
                  f"(sha256={sha}…)")
        else:
            print("[i] Целевая сборка на сервере не назначена")
        if task is not None:
            print(f"[+] Доступно обновление: {task['version']}")
            if not updater.auto_update_supported():
                print("[i] Автоподмена возможна только в службе Windows — "
                      "примените обновление вручную")
            elif updater.install_directory():
                print("[i] Агент подготовит и применит обновление сам "
                      "в следующем цикле")
            else:
                print("[i] Подготовка выполнится автоматически; для "
                      "применения нужен запуск службой Windows")
        else:
            print("[i] Обновлений нет: локальная версия актуальна, "
                  "автообновление выключено или сборка уже подготовлена")
        return 0
    if sub_cmd == "status":
        result = updater.read_pending_result(base)
        state_data = updater.load_update_state(base)
        attempt = state_data.get("last_attempt") or {}
        backups = updater.list_backups(base)
        pending = updater.pending_versions(base)
        print(f"[i] Каталог обновлений: {base}")
        if result:
            print(f"[+] Последний результат helper'а: {result.get('status')} "
                  f"— {result.get('detail') or 'без пояснений'}")
        else:
            print("[i] Неотправленных результатов обновления нет")
        if attempt.get("version"):
            print(f"[i] Последняя попытка подготовки: "
                  f"версия={attempt['version']}, момент={attempt.get('at')}")
        if pending:
            print(f"[i] Подготовленные сборки (ожидают применения): "
                  f"{', '.join(pending)}")
        if backups:
            tail = ", ".join(backups[-3:])
            print(f"[i] копий для отката ({len(backups)}): {tail}")
        else:
            print("[i] Копий для отката пока нет")
        return 0
    if sub_cmd == "rollback":
        if not updater.auto_update_supported():
            print("[!] Откат доступен только на Windows (служба "
                  "«NetworkCheck Agent»)", file=sys.stderr)
            return 1
        if not args.yes:
            answer = input(
                "Откатить к предыдущей версии? [y/N] "
            ).strip().lower()
            if answer not in ("y", "yes", "д", "да"):
                print("[i] Откат отменён")
                return 0
        try:
            state = load_state(args.state_file)
        except AgentClientError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        ok, message = updater.rollback_update(state, args.state_file)
        if ok:
            print(f"[+] {message}")
            return 0
        print(f"[!] {message}", file=sys.stderr)
        return 1
    print(f"[!] Неизвестная команда: {sub_cmd}", file=sys.stderr)
    return 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ncheck-agent",
        description="Агент NetworkCheck: сбор инвентаря компьютера и "
                    "периодическая отправка на центральный сервер.",
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="Показать отчёт, который будет отправлен")
    collect.add_argument("--compact", action="store_true",
                         help="Компактный JSON в одну строку")

    enroll_parser = sub.add_parser(
        "enroll",
        help="Зарегистрировать агента на сервере: заявка одобряется "
             "администратором (ncheck-server agent pending/approve)",
    )
    enroll_parser.add_argument("--server-url", required=True,
                               help="URL сервера, например http://192.168.1.10:8080")
    enroll_parser.add_argument("--state-file", default=default_state_file(),
                               help="Файл для сохранения токена агента")
    enroll_parser.add_argument("--name", default=None,
                               help="Имя компьютера для регистрации")
    enroll_parser.add_argument("--wait", type=float, default=300,
                               help="Предел ожидания одобрения заявки в "
                                    "секундах (по умолчанию 300)")
    enroll_parser.add_argument("--interval", type=float, default=3.0,
                               help="Интервал опроса состояния заявки в "
                                    "секундах (по умолчанию 3)")
    enroll_parser.add_argument("--timeout", type=float, default=15)
    enroll_parser.add_argument("--ca-cert", default=None,
                               help="PEM CA для проверки HTTPS-сертификата")
    enroll_parser.add_argument("--insecure", action="store_true",
                               help="Не проверять TLS-сертификат (не для production)")
    enroll_parser.add_argument("--client-cert", default=None,
                               help="PEM клиентского сертификата агента (mTLS, "
                                    "п. 4.2): сервер сверяет его с клиентским "
                                    "ЦС; задаётся вместе с --client-key")
    enroll_parser.add_argument("--client-key", default=None,
                               help="Приватный ключ клиентского сертификата "
                                    "(задаётся вместе с --client-cert)")
    enroll_parser.add_argument("--force", action="store_true",
                               help="Перезаписать существующий файл состояния")

    run = sub.add_parser("run", help="Отправлять отчёт один раз или периодически")
    run.add_argument("--state-file", default=default_state_file())
    run.add_argument("--interval", type=int, default=300,
                     help="Начальный интервал между отчётами в секундах "
                          "(по умолчанию 300); сервер может задать свой "
                          "через /api/v1/agents/config (направление 6.2)")
    run.add_argument("--once", action="store_true",
                     help="Отправить один отчёт и завершиться")
    run.add_argument("--timeout", type=float, default=15)

    scan = sub.add_parser(
        "scan",
        help="Один проход распределённого сканирования (пункт 5.1): "
             "получить назначенные сервером сегменты, просканировать и "
             "отправить результаты",
    )
    scan.add_argument("--state-file", default=default_state_file())
    scan.add_argument("--timeout", type=float, default=30,
                      help="Таймаут HTTP-запросов к серверу в секундах "
                           "(по умолчанию 30)")

    update_parent = argparse.ArgumentParser(add_help=False)
    update_parent.add_argument(
        "--state-file", default=default_state_file(),
        help="Файл состояния агента",
    )

    update = sub.add_parser(
        "update",
        help="Обновления агента с сервера (направление 6.3, pull-модель): "
             "проверка, статус результата, откат к предыдущей версии",
    )
    update_sub = update.add_subparsers(dest="update_command", required=True)
    update_sub.add_parser(
        "check", parents=[update_parent],
        help="Есть ли на сервере целевая сборка новее текущей версии",
    )
    update_sub.add_parser(
        "status", parents=[update_parent],
        help="Последний результат обновления и состояние подготовки",
    )
    update_rollback = update_sub.add_parser(
        "rollback", parents=[update_parent],
        help="Откат к предыдущей версии (служба Windows, права "
             "администратора)",
    )
    update_rollback.add_argument(
        "--yes", action="store_true",
        help="Не запрашивать подтверждение отката",
    )

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "collect":
        logger.debug("команда collect: сбор отчёта для показа пользователю")
        payload = build_report(collect_inventory())
        print(json.dumps(payload, ensure_ascii=False,
                         separators=(",", ":") if args.compact else None,
                         indent=None if args.compact else 2))
        return 0
    if args.command == "enroll":
        verify = _verify_value(args.ca_cert, args.insecure)
        logger.info("регистрация агента: сервер=%s, файл состояния=%s",
                    args.server_url, args.state_file)
        try:
            state = enroll(
                args.server_url, args.state_file,
                name=args.name, timeout=args.timeout, verify=verify,
                force=args.force, wait=args.wait,
                interval=args.interval,
                client_cert=args.client_cert,
                client_key=args.client_key,
            )
        except AgentClientError as exc:
            logger.error("ошибка регистрации агента: %s", exc)
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        except ValueError as exc:
            logger.error("некорректные параметры регистрации: %s", exc)
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        logger.info("агент зарегистрирован: agent_id=%s, сервер=%s",
                    state["agent_id"], state["server_url"])
        return 0
    if args.command == "run":
        logger.info("запуск цикла агента: интервал=%d с, once=%s, "
                    "файл состояния=%s", args.interval, args.once,
                    args.state_file)
        try:
            ok = run_agent(
                args.state_file, interval=args.interval,
                once=args.once, timeout=args.timeout,
            )
        except KeyboardInterrupt:
            logger.info("агент остановлен пользователем")
            print("\n[i] Агент остановлен", file=sys.stderr)
            return 0
        except (AgentClientError, ValueError) as exc:
            logger.error("цикл агента завершился ошибкой: %s", exc)
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        if not ok:
            logger.error("агент завершил работу с ошибкой")
        return 0 if ok else 1
    if args.command == "scan":
        logger.info("распределённый скан: файл состояния=%s",
                    args.state_file)
        try:
            state = load_state(args.state_file)
        except AgentClientError as exc:
            logger.error("не удалось загрузить состояние агента: %s", exc)
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        try:
            summary = process_scan_dispatch(state, timeout=args.timeout)
        except AgentTokenRejected as exc:
            logger.error("токен агента отклонён сервером: %s", exc)
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        except AgentClientError as exc:
            logger.error("распределённый скан завершился ошибкой: %s", exc)
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        if not summary["enabled"]:
            print("[i] Распределённое сканирование на сервере выключено "
                  "(scan_dispatch.enabled = false)")
            return 0
        print(f"[i] Задач: {summary['tasks']}, выполнено: "
              f"{summary['completed']}, ошибок: {summary['errors']}")
        return 0 if summary["errors"] == 0 else 1
    if args.command == "update":
        return _run_update_command(args)
    logger.debug("команда не распознана, выводится справка")
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
