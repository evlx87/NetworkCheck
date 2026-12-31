#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Точка запуска клиент-администратора NetworkCheck (направление 6.4).

Модуль намеренно не импортирует PySide6 на верхнем уровне: команда
``ncheck-admin-gui`` работает и там, где Qt не установлен, — вместо
падения с трейсбэком печатается подсказка по установке extra-зависимости.
Классы виджетов живут в :mod:`ncheck.admin_gui.qt_app` и импортируются
лениво, только после проверки доступности PySide6.

Использование::

    ncheck-admin-gui [--url http://server:8080] [--key API-КЛЮЧ]

URL и ключ можно не задавать: тогда программа спросит их в диалоге
подключения и запомнит ответ в настройках Qt (QSettings). Переменные
окружения ``NCHECK_SERVER_URL`` и ``NCHECK_ADMIN_KEY`` имеют приоритет
над сохранёнными настройками, но уступают аргументам командной строки.
"""

import argparse
import os
import sys

from ncheck import __version__

__all__ = ["main", "resolve_connection"]


def build_parser():
    """Аргументы командной строки клиент-администратора."""
    parser = argparse.ArgumentParser(
        prog="ncheck-admin-gui",
        description=(
            "Клиент-администратор NetworkCheck: заявки на регистрацию, "
            "агенты и токены, интервалы отчётов, API-ключи, сборки."
        ),
    )
    parser.add_argument(
        "--url", default="",
        help="базовый URL сервера (например http://192.168.1.10:8080)",
    )
    parser.add_argument(
        "--key", default=None,
        help="API-ключ роли admin (иначе запросит в диалоге подключения)",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"{parser.prog} {__version__}",
    )
    return parser


def resolve_connection(args):
    """URL и ключ с учётом приоритетов: аргументы → окружение → None.

    Возвращает пару ``(url, key)``; ``key=None`` означает «ключ не задан,
    спросить пользователя». Пустые строки приравниваются к отсутствию.
    """
    url = str(getattr(args, "url", "") or "").strip()
    if not url:
        url = str(os.environ.get("NCHECK_SERVER_URL", "") or "").strip()
    key = getattr(args, "key", None)
    if key is None:
        env_key = str(os.environ.get("NCHECK_ADMIN_KEY", "") or "").strip()
        key = env_key or None
    elif str(key).strip() == "":
        key = None
    return url, key


def main(argv=None):
    """Входная точка скрипта ``ncheck-admin-gui``; код возврата процесса."""
    args = build_parser().parse_args(argv)
    url, key = resolve_connection(args)
    try:
        import PySide6  # noqa: F401  (проверка доступности extra-зависимости)
    except ImportError:
        print(
            "Для клиент-администратора нужен PySide6. Установите:\n"
            "    pip install \"ncheck[gui]\"\n"
            "или вручную: pip install PySide6",
            file=sys.stderr,
        )
        return 2
    from ncheck.admin_gui.qt_app import run_app

    return run_app(url=url, key=key)


if __name__ == "__main__":
    raise SystemExit(main())
