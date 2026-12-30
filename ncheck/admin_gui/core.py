#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ядро клиент-администратора NetworkCheck (направление 6.4, MVP).

Безголовый контроллер :class:`AdminController` — тонкая прослойка между
виджетами GUI (Qt) и переиспользуемым HTTP-клиентом :mod:`ncheck.apiclient`.
Модуль не импортирует PySide6 и полностью тестируется в CI без дисплея:
достаточно подставить в конструктор любой объект с методами ``ApiClient``
(например, заглушку или адаптер поверх Flask test_client).

Ответственность контроллера:

* нормализация и проверка ввода перед запросом (идентификаторы, роли,
  непустые ключи настроек) — ошибки ввода поднимаются как ``ValueError``;
* единая точка для операций MVP-экранов: заявки на регистрацию, агенты
  (ротация/отзыв токенов), настройки области (интервалы отчётов),
  API-ключи, сборки агентов;
* форматирование данных для табличного отображения (:func:`rows_for_table`) —
  списки словарей превращаются в пары «заголовки / строки строк».

Ошибки сервера (4xx/5xx, сетевые сбои) не обёртываются: ``ApiClient``
поднимает :class:`~ncheck.apiclient.ApiClientError`, GUI показывает его
сообщение в статусной строке.
"""

import logging


logger = logging.getLogger(__name__)

__all__ = ["AdminController", "ROLES", "SECRET_FIELDS"]

#: Роли API-ключей, которые выдаёт клиент-администратор.
ROLES = ("admin", "viewer")

#: Поля ответа, содержащие одноразовые секреты (показывать ровно один раз).
SECRET_FIELDS = ("token", "api_key")


def _require_text(value, name):
    """Строковый непустой идентификатор без обрамющих пробелов."""
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name} не задан")
    return text


def _require_id(value, name):
    """Целый положительный числовой идентификатор (для ключей и сборок)."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{name} должен быть числом: {value!r}") from None
    if number <= 0:
        raise ValueError(f"{name} должен быть положительным числом: {number}")
    return number


class AdminController:
    """Безголовый контроллер управленческих операций для GUI.

    :param api: готовый :class:`~ncheck.apiclient.ApiClient` (или любой
        совместимый объект: тестовая заглушка, адаптер test_client).
    """

    def __init__(self, api):
        self.api = api

    # --- подключение -------------------------------------------------------

    def check_connection(self):
        """Пинг сервера: возвращает распарсенный ответ ``/api/health``.

        Сетевые ошибки и ошибки аутентификации прокидываются как
        :class:`~ncheck.apiclient.ApiClientError` — диалог подключения
        GUI показывает их пользователю.
        """
        payload = self.api.health()
        logger.info("Подключение к серверу выполнено: %s", self.api.base_url)
        return payload

    # --- заявки на регистрацию -----------------------------------------------

    def pending_enrollments(self):
        """Pending-заявки: список словарей (пустой, если заявок нет)."""
        return list(self.api.list_enrollments().get("enrollments") or [])

    def approve_enrollment(self, request_id, label=""):
        """Одобрить заявку; возвращает результат с ``agent_id`` и токеном."""
        rid = _require_text(request_id, "идентификатор заявки")
        result = self.api.approve_enrollment(rid, label=str(label or "").strip())
        logger.info("Заявка %s одобрена: agent_id=%s", rid, result.get("agent_id"))
        return result

    def reject_enrollment(self, request_id):
        """Отклонить pending-заявку."""
        rid = _require_text(request_id, "идентификатор заявки")
        result = self.api.reject_enrollment(rid)
        logger.info("Заявка %s отклонена", rid)
        return result

    # --- агенты -----------------------------------------------------------------

    def agents(self, status=None):
        """Список агентов через дашборд-маршрут ``/api/agents``."""
        return list(self.api.list_agents(status=status).get("items") or [])

    def rotate_token(self, agent_id):
        """Ротация токена агента; новый токен показывается один раз."""
        aid = _require_text(agent_id, "идентификатор агента")
        result = self.api.rotate_agent_token(aid)
        logger.info("Токен агента %s ротирован", aid)
        return result

    def revoke_agent(self, agent_id):
        """Отозвать агента (его токен больше не принимается сервером)."""
        aid = _require_text(agent_id, "идентификатор агента")
        result = self.api.revoke_agent(aid)
        logger.info("Агент %s отозван", aid)
        return result

    # --- настройки области (интервалы отчётов и пр.) -----------------------------

    def settings(self, agent=None):
        """Настройки: глобальная область или конкретный агент."""
        target = str(agent or "").strip() or None
        return self.api.list_settings(agent=target)

    def save_setting(self, key, value, agent=None):
        """Сохранить настройку; ключ обязан быть непустым."""
        k = _require_text(key, "ключ настройки")
        target = str(agent or "").strip() or None
        return self.api.set_setting(k, value, agent=target)

    def clear_setting(self, key, agent=None):
        """Сбросить настройку области к значению по умолчанию."""
        k = _require_text(key, "ключ настройки")
        target = str(agent or "").strip() or None
        return self.api.unset_setting(k, agent=target)

    # --- API-ключи ------------------------------------------------------------------

    def api_keys(self):
        """Список API-ключей (хеши сервером никогда не возвращаются)."""
        return list(self.api.list_keys().get("keys") or [])

    def issue_key(self, role, label="", ttl_days=None):
        """Выпустить API-ключ; сырой ключ виден ровно один раз."""
        normalized = str(role or "").strip().lower()
        if normalized not in ROLES:
            raise ValueError(
                f"роль должна быть одной из {ROLES}: {role!r}"
            )
        body_label = str(label or "").strip()
        days = None
        if ttl_days is not None and str(ttl_days).strip() != "":
            days = _require_id(ttl_days, "срок действия (дни)")
        result = self.api.create_key(normalized, body_label, ttl_days=days)
        logger.info("Выпущен API-ключ роли %s (id=%s)", normalized,
                    result.get("key_id"))
        return result

    def revoke_key(self, key_id):
        """Отозвать API-ключ по числовому идентификатору."""
        kid = _require_id(key_id, "идентификатор ключа")
        result = self.api.revoke_key(kid)
        logger.info("API-ключ %s отозван", kid)
        return result

    # --- сборки агентов ----------------------------------------------------------------

    def builds(self):
        """Список сборок агентов на сервере."""
        return list(self.api.list_builds().get("builds") or [])

    def promote_build(self, build_id):
        """Назначить сборку целевой для выдач агентам."""
        bid = _require_id(build_id, "идентификатор сборки")
        result = self.api.promote_build(bid)
        logger.info("Сборка %s назначена целевой", bid)
        return result

    def delete_build(self, build_id):
        """Удалить сборку (файл и запись); True — если удалена."""
        bid = _require_id(build_id, "идентификатор сборки")
        result = self.api.delete_build(bid)
        logger.info("Сборка %s удалена", bid)
        return result


def rows_for_table(payload, columns, fields):
    """Подготовка данных для табличного виджета.

    :param payload: словарь ответа API (ожиждается список по ``columns[0]``…
        упрощённо: берётся весь словарь или его поле ``items``).
    :param columns: заголовки столбцов (список строк).
    :param fields: функции/ключа извлечения значения из строки-словаря;
        элемент — либо имя поля, либо ``(заголовок, callable(row))``.
    :returns: кортеж ``(headers, rows)``, где rows — список списков строк.
    """
    data = payload
    if isinstance(payload, dict):
        for candidate in ("enrollments", "agents", "keys", "builds", "items"):
            if candidate in payload:
                data = payload[candidate]
                break
    rows = []
    for item in data or []:
        row = []
        for field in fields:
            if isinstance(field, tuple):
                row.append(str(field[1](item)))
            else:
                value = item.get(field)
                row.append("" if value is None else str(value))
        rows.append(row)
    headers = [c for c in columns]
    return headers, rows


__all__.append("rows_for_table")
