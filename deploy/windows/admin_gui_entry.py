#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Точка входа PyInstaller для клиент-администратора NetworkCheck.

GUI-сборка windowed: ``sys.stdout``/``sys.stderr`` равны ``None``, поэтому
``--version`` обрабатывается здесь до импорта Qt и печатается только если
поток доступен; код возврата в любом случае 0 (по нему smoke-тест CI).
"""

import sys

if "--version" in sys.argv:
    from ncheck import __version__

    try:
        print(f"ncheck-admin-gui {__version__}")
    except (AttributeError, OSError):  # windowed-сборка: stdout недоступен
        pass
    sys.exit(0)

from ncheck.admin_gui.ui_qt import main

if __name__ == "__main__":
    sys.exit(main())
