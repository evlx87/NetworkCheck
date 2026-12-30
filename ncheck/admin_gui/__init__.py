#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Клиент-администратор NetworkCheck (направление 6.4).

МVP-программа для Windows-администратора поверх управленческого API
``/api/admin/v1/*``: заявки на регистрацию агентов, список агентов и
статусы, ротация/отзыв токенов, интервалы отчётов, API-ключи и сборки.

Слои:

* :mod:`ncheck.admin_gui.core` — безголовый контроллер (тестируется в CI);
* :mod:`ncheck.admin_gui.ui_qt` — оболочка PySide6 (ленивый импорт,
  доступность проверяется при запуске, а не при импорте пакета).

Запуск::

    ncheck-admin-gui --url http://server:8080 --key <API-ключ роли admin>

или без аргументов — диалог подключения с запоминанием настроек.
Требуется extra-зависимость: ``pip install "ncheck[gui]"`` (PySide6).
"""

from ncheck.admin_gui.core import AdminController

__all__ = ["AdminController"]
