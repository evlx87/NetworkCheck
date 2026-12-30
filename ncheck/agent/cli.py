#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI кроссплатформенного агента NetworkCheck."""

import argparse
import json
import logging
import sys
from pathlib import Path

from ncheck import __version__
from ncheck.agent.client import (
    AgentClientError,
    enroll,
    run_agent,
)
from ncheck.agent.collector import build_report, collect_inventory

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
    logger.debug("команда не распознана, выводится справка")
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
