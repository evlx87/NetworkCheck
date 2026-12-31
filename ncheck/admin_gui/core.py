#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ядро клиент-администратора NetworkCheck (направление 6.4, MVP).

Безголовый контроллер :class:`AdminController` — тонкая прослойка между
виджетами GUI (Qt) и переиспользуемым HTTP-клиентом :mod:`ncheck.apiclient`.
Модуль не импортирует PySide6 и полностью тестируется в CI без дисплея:
достаточно подставить в конструктор любой объект с методами ``ApiClient``
(например, заглушку или адаптер поверх Flask test_client).

Ответственность контроллера:

* сводные данные вкладки «Обзор»: :meth:`AdminController.overview` и
  :meth:`AdminController.health_stats`, нормализация карточек —
  :func:`overview_cards` (план развития 5.4);
* нормализация и проверка ввода перед запросом (идентификаторы, роли,
  непустые ключи настроек) — ошибки ввода поднимаются как ``ValueError``;
* единая точка для операций экранов: заявки на регистрацию, агенты
  (ротация/отзыв токенов, push-триггер обновления), настройки
  области (интервалы отчётов), API-ключи, сборки агентов (включая
  загрузку по HTTP), отчёты, события, сканы;
* форматирование данных для табличного отображения (:func:`rows_for_table`) —
  списки словарей превращаются в пары «заголовки / строки строк».

Ошибки сервера (4xx/5xx, сетевые сбои) не обёртываются: ``ApiClient``
поднимает :class:`~ncheck.apiclient.ApiClientError`, GUI показывает его
сообщение в статусной строке.
"""

import logging
import os


logger = logging.getLogger(__name__)

__all__ = ["AdminController", "ROLES", "SECRET_FIELDS",
           "REPORT_FORMATS"]

#: Роли API-ключей, которые выдаёт клиент-администратор.
ROLES = ("admin", "viewer")

#: Поля ответа, содержащие одноразовые секреты (показывать ровно один раз).
SECRET_FIELDS = ("token", "api_key")

#: Форматы отчётов, поддерживаемые сервером (/api/reports/download).
REPORT_FORMATS = ("html", "xlsx", "json", "pdf")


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

    # --- сводка (вкладка «Обзор», план развития 5.4) --------------------------

    def overview(self):
        """Сводка KPI сервера: ``GET /api/overview``.

        Payload используется для построения карточек дашборда
        (:func:`overview_cards`); ошибки сервера прокидываются как
        :class:`~ncheck.apiclient.ApiClientError`.
        """
        payload = self.api.overview()
        if not isinstance(payload, dict):
            raise ValueError(
                f"сервер вернул неожиданный формат overview: {payload!r}"
            )
        return payload

    def health_stats(self):
        """Снимок метрик здоровья сервера: ``GET /api/health-stats``."""
        payload = self.api.health_stats()
        if not isinstance(payload, dict):
            raise ValueError(
                f"сервер вернул неожиданный формат health-stats: {payload!r}"
            )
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
        """Список сборок агентов на сервере (поле ``items``)."""
        return list(self.api.list_builds().get("items") or [])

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

    def upload_build(self, source_path, version, notes="",
                      promote=False):
        """Загрузка сборки агента с локальной машины (направление 6.4,
        фаза 2).

        Проверяет, что файл архива существует и версия непуста; SHA256
        и размер вычисляет сервер. ``promote=True`` — сразу назначить
        сборку целевой для выдач агентам.
        """
        path = str(source_path or "").strip()
        if not path or not os.path.isfile(path):
            raise ValueError(f"Файл сборки не найден: {source_path!r}")
        ver = _require_text(version, "версия сборки")
        result = self.api.upload_build(
            path, ver, notes=str(notes or "").strip(),
            promote=bool(promote),
        )
        logger.info("Сборка %s загружена через API", ver)
        return result

    def sync_builds(self, repo=None):
        """Синхронизация сборок агентов из репозитория (план 4.5).

        Источник — конфиг сервера ``agent-updates.source_repo`` (или
        переопределение ``repo``). Возвращает результат сервера
        ``{found, registered, skipped, errors}``.
        """
        override = str(repo or "").strip() or None
        result = self.api.sync_builds(override)
        if not isinstance(result, dict):
            raise ValueError(
                f"сервер вернул неожиданный формат sync: {result!r}"
            )
        logger.info("Синхронизация сборок: найдено=%s зарегистрировано=%s "
                    "пропущено=%s ошибки=%s", result.get("found"),
                    result.get("registered"), result.get("skipped"),
                    result.get("errors"))
        return result

    def trigger_agent_update(self, agent_id):
        """Push-триггер: срочное обновление до целевой сборки.

        Агент подхватит флаг при следующем опросе конфигурации и
        подготовит обновление, минуя сравнение версий и кулдаун;
        флаг израсходуется, когда агент отчитается о результате.
        """
        aid = _require_text(agent_id, "идентификатор агента")
        result = self.api.trigger_agent_update(aid)
        logger.info("Push-триггер выдан агенту %s", aid)
        return result

    # --- отчёты, события, сканы (направление 6.4, фаза 2) ----------

    def events(self, event_type=None, state=None, limit=None,
               offset=None):
        """Журнал событий с фильтрами (вкладка «События»)."""
        query = {}
        if event_type and str(event_type).strip():
            query["event_type"] = str(event_type).strip()
        if state and str(state).strip():
            query["state"] = str(state).strip()
        if limit is not None:
            query["limit"] = int(limit)
        if offset is not None:
            query["offset"] = int(offset)
        return list(self.api.list_events(**query).get("items") or [])

    def scans(self, limit=None, offset=None):
        """История сканирований (источник вкладки «Отчёты»)."""
        query = {}
        if limit is not None:
            query["limit"] = int(limit)
        if offset is not None:
            query["offset"] = int(offset)
        return list(self.api.list_scans(**query).get("items") or [])

    def download_report(self, scan_id, fmt="xlsx"):
        """Скачать отчёт по скану; возвращает (байты, имя файла).

        Идентификатор скана — положительное число, формат — из
        ``REPORT_FORMATS`` (не зависит от регистра и обрамющих пробелов).
        """
        sid = _require_id(scan_id, "идентификатор скана")
        fmt_normalized = str(fmt or "").strip().lower()
        if fmt_normalized not in REPORT_FORMATS:
            raise ValueError(
                f"формат отчёта должен быть одним из "
                f"{REPORT_FORMATS}: {fmt!r}"
            )
        data, filename = self.api.download_report(sid, fmt=fmt_normalized)
        logger.info("Отчёт сформирован: скан %s, формат %s",
                    sid, fmt_normalized)
        return data, filename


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


#: Значение-заполнитель для отсутствующих полей карточек «Обзора».
CARD_PLACEHOLDER = "—"


def _format_uptime(seconds):
    """Аптайм в секундах → человекочитаемая строка («1 день 1 час»)."""
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return CARD_PLACEHOLDER
    if total <= 0:
        return CARD_PLACEHOLDER
    if total < 60:
        return f"{total} сек"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    parts = []
    if days:
        parts.append(f"{days} дн")
    if hours:
        parts.append(f"{hours} час")
    if minutes or not parts:
        parts.append(f"{minutes} мин")
    return " ".join(parts)


def overview_cards(overview, health_stats=None, builds=None):
    """Нормализация данных вкладки «Обзор» в карточки (план развития 5.4).

    Функция терпима к неполным данным: отсутствующие поля отображаются
    как ``—`` и не приводят к исключению.

    :param overview: ответ ``GET /api/overview`` (сводка KPI сервера).
    :param health_stats: ответ ``GET /api/health-stats`` или None —
        без него карточка «Сервер» показывает аптайм как ``—``.
    :param builds: список сборок агентов или None; карточка «Целевая
        сборка» показывает сборку с ``is_target``.
    :returns: список словарей ``{key, title, value, detail, tab}``, где
        ``tab`` — ключ вкладки для перехода по клику (``None`` — карточка
        не кликабельна).
    """
    overview = overview if isinstance(overview, dict) else {}
    health_stats = health_stats if isinstance(health_stats, dict) else {}
    agents = overview.get("agents") or {}
    devices = overview.get("devices") or {}
    scans = overview.get("scans") or {}
    api_keys = overview.get("api_keys") or {}

    last_scan = scans.get("last") or {}
    if last_scan:
        scan_detail = (
            "последний: {started_at} · {subnet} · {online}/{total} хостов"
            .format(
                started_at=last_scan.get("started_at") or "—",
                subnet=last_scan.get("subnet") or "—",
                online=last_scan.get("online_count", "—"),
                total=last_scan.get("total_hosts", "—"),
            )
        )
    else:
        scan_detail = "сканов ещё не было"

    expiring = api_keys.get("expiring_soon")
    if expiring:
        keys_detail = f"истекают в ближайшие {api_keys.get('warn_days', '?')} дн"
    else:
        keys_detail = "скоро истекающих нет"

    target = None
    for build in builds or []:
        if isinstance(build, dict) and build.get("is_target"):
            target = build
            break
    if target:
        build_detail = f"загружена: {target.get('uploaded_at') or '—'}"
    else:
        build_detail = "целевая сборка не назначена"

    uptime = _format_uptime(health_stats.get("uptime_seconds"))

    return [
        {"key": "agents", "title": "Агенты",
         "value": agents.get("total", CARD_PLACEHOLDER),
         "detail": "онлайн {online} · офлайн {offline} · "
                   "ожидают регистрации {pending}".format(
                       online=agents.get("online", "—"),
                       offline=agents.get("offline", "—"),
                       pending=agents.get("pending", "—"),
                   ),
         "tab": "agents"},
        {"key": "devices", "title": "Устройства",
         "value": devices.get("total", CARD_PLACEHOLDER),
         "detail": "онлайн {online} · офлайн {offline} · "
                   "конфликты {conflict}".format(
                       online=devices.get("online", "—"),
                       offline=devices.get("offline", "—"),
                       conflict=devices.get("conflict", "—"),
                   ),
         "tab": None},
        {"key": "scans", "title": "Сканы",
         "value": scans.get("total", CARD_PLACEHOLDER),
         "detail": scan_detail,
         "tab": "reports"},
        {"key": "keys", "title": "Ключи истекают",
         "value": expiring if expiring is not None else CARD_PLACEHOLDER,
         "detail": keys_detail,
         "tab": "keys"},
        {"key": "build", "title": "Целевая сборка",
         "value": (target or {}).get("version", CARD_PLACEHOLDER),
         "detail": build_detail,
         "tab": None},
        {"key": "server", "title": "Сервер",
         "value": overview.get("version", CARD_PLACEHOLDER),
         "detail": f"аптайм: {uptime}",
         "tab": None},
    ]


__all__.append("rows_for_table")
__all__.append("overview_cards")
