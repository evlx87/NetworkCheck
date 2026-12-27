#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Сборка единого файла дашборда из частей ``web-src/``.

Источники: ``web-src/dashboard.html`` (скелет с маркерами),
``dashboard.css`` и ``dashboard.js``. Итоговый ``ncheck/web/dashboard.html``
— единственный шаблон для живого сервера (роль «/») и статических снимков
отчётов (``reports.build_html_report_bytes``), поэтому артефакт остаётся
самодостаточным одним HTML: офлайн-снимок открывается через ``file://``,
инлайн-блоки получают CSP-nonce.

Запуск:
  python scripts/build_dashboard.py          # собрать и записать артефакт
  python scripts/build_dashboard.py --check  # только сверка (exit 1 при расхождении)

Артефакт версионируется в git; тест ``tests/test_dashboard_build.py``
проверяет ``--check``, чтобы части и артефакт не разъезжались.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "web-src"
OUT_PATH = ROOT / "ncheck" / "web" / "dashboard.html"

CSS_MARKER = "/*__DASHBOARD_CSS__*/"
JS_MARKER = "//__DASHBOARD_JS__"


def _read(name):
    return (SRC_DIR / name).read_text(encoding="utf-8")


def build():
    """Склейка css/js в скелет; ошибки — сразу SystemExit с описанием."""
    skeleton = _read("dashboard.html")
    css = _read("dashboard.css")
    js = _read("dashboard.js")
    problems = []
    if "</style>" in css.lower():
        problems.append("dashboard.css содержит </style> — блок сломается")
    if "</script>" in js.lower():
        problems.append("dashboard.js содержит </script> — блок сломается")
    for marker in (CSS_MARKER, JS_MARKER):
        if skeleton.count(marker) != 1:
            problems.append(
                f"в скелете маркер {marker} встречается не ровно один раз"
            )
    if problems:
        raise SystemExit(
            "Сборка дашборда невозможна:\n- " + "\n- ".join(problems)
        )
    return skeleton.replace(CSS_MARKER, css).replace(JS_MARKER, js)


def main(argv):
    html = build()
    if "--check" in argv[1:]:
        current = (
            OUT_PATH.read_text(encoding="utf-8")
            if OUT_PATH.exists() else None
        )
        if current != html:
            print(
                "RASHEHDENE: ncheck/web/dashboard.html устарел — "
                "запустите python scripts/build_dashboard.py",
                file=sys.stderr,
            )
            return 1
        print("OK: ncheck/web/dashboard.html соответствует web-src/")
        return 0
    OUT_PATH.write_text(html, encoding="utf-8")
    print(f"Собран {OUT_PATH} ({len(html.encode('utf-8'))} байт)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
