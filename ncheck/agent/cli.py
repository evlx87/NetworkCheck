#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI кроссплатформенного агента NetworkCheck."""

import argparse
import json
import os
import sys
from pathlib import Path

from ncheck import __version__
from ncheck.agent.client import (
    AgentClientError,
    enroll,
    run_agent,
)
from ncheck.agent.collector import build_report, collect_inventory


def default_state_file():
    try:
        from platformdirs import user_config_dir
        base = Path(user_config_dir("NetworkCheck", appauthor=False))
    except Exception:
        base = Path.home() / ".config" / "networkcheck"
    return str(base / "agent.json")


def _verify_value(ca_cert=None, insecure=False):
    if insecure:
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

    enroll_parser = sub.add_parser("enroll", help="Зарегистрировать агент на сервере")
    enroll_parser.add_argument("--server-url", required=True,
                               help="URL сервера, например https://ncheck.example.local")
    enroll_parser.add_argument("--token", default=None,
                               help="Токен регистрации; лучше передать через NCHECK_ENROLL_TOKEN")
    enroll_parser.add_argument("--state-file", default=default_state_file(),
                               help="Файл для сохранения токена агента")
    enroll_parser.add_argument("--name", default=None,
                               help="Имя компьютера для регистрации")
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
                     help="Интервал между отчётами в секундах (по умолчанию 300)")
    run.add_argument("--once", action="store_true",
                     help="Отправить один отчёт и завершиться")
    run.add_argument("--timeout", type=float, default=15)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "collect":
        payload = build_report(collect_inventory())
        print(json.dumps(payload, ensure_ascii=False,
                         separators=(",", ":") if args.compact else None,
                         indent=None if args.compact else 2))
        return 0
    if args.command == "enroll":
        token = args.token or os.environ.get("NCHECK_ENROLL_TOKEN")
        if not token:
            print("[!] Укажите --token или переменную NCHECK_ENROLL_TOKEN",
                  file=sys.stderr)
            return 1
        verify = _verify_value(args.ca_cert, args.insecure)
        try:
            state = enroll(
                args.server_url, token, args.state_file,
                name=args.name, timeout=args.timeout,
                verify=verify, force=args.force,
            )
        except AgentClientError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        print(f"[+] Агент зарегистрирован: {state['agent_id']}")
        print(f"[+] Сервер: {state['server_url']}")
        print(f"[+] Файл состояния: {Path(args.state_file).expanduser()}")
        print("[!] В файле хранится постоянный токен агента; ограничьте доступ к нему.")
        return 0
    if args.command == "run":
        try:
            ok = run_agent(
                args.state_file, interval=args.interval,
                once=args.once, timeout=args.timeout,
            )
        except KeyboardInterrupt:
            print("\n[i] Агент остановлен", file=sys.stderr)
            return 0
        except (AgentClientError, ValueError) as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1
        return 0 if ok else 1
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
