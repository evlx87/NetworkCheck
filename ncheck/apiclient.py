#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP-клиент управленческого API сервера NetworkCheck (направление 6.4).

Переиспользуемый клиент эндпоинтов ``/api/admin/v1/*`` и связанных
маршрутов: им пользуются GUI-клиенты, скрипты автоматизации и CI.
Транспорт — ``requests`` (уже зависимость проекта через агента), но всё
состояние клиента — только URL, API-ключ и таймаут, поэтому объект легко
создаётся в любом процессе.

Контракт ошибок: сервер отвечает JSON ``{"ok": false, "error": "<сообщение>"}``
с кодом состояния HTTP; клиент поднимает :class:`ApiClientError` с этим
сообщением, кодом и полным телом ответа. Успешные ответы возвращаются
распарсенными словарями (без обёртки ``Response``).

Пример::

    from ncheck.apiclient import ApiClient

    api = ApiClient("http://127.0.0.1:8080", api_key="<ключ роли admin>")
    for row in api.list_enrollments()["enrollments"]:
        result = api.approve_enrollment(row["request_id"])
        print(result["agent_id"], result["hostname"])
"""

import logging
import os
import re

import requests

logger = logging.getLogger(__name__)

__all__ = ["ApiClient", "ApiClientError"]


class ApiClientError(RuntimeError):
    """Ошибка управленческого API: код состояния и сообщение сервера.

    ``status_code`` — HTTP-код ответа (None — сетевая ошибка или не-JSON);
    ``payload`` — распарсенное тело ответа, если оно было JSON.
    """

    def __init__(self, message, status_code=None, payload=None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload


def _error_message(response, payload=None):
    """Сообщение об ошибке: из JSON-тела ``error`` либо начало тела."""
    if payload is None:
        try:
            payload = response.json()
        except ValueError:
            payload = None
    message = ""
    if isinstance(payload, dict):
        message = str(payload.get("error") or "")
    if not message:
        message = (response.text or "")[:200] or "пустой ответ сервера"
    return message


class ApiClient:
    """Клиент управленческого API (``/api/admin/v1/*`` + публичные /api/*).

    :param base_url: базовый URL сервера, например ``http://host:8080``.
    :param api_key: сырой API-ключ роли ``admin`` (заголовок Authorization);
        None — запросы без ключа (подходит только при ``server.auth_required=false``).
    :param timeout: таймаут каждого запроса в секундах.
    :param session: готовый ``requests.Session`` (для тестов и общих пулов).
    """

    def __init__(self, base_url, api_key=None, timeout=30.0, session=None):
        url = str(base_url or "").strip().rstrip("/")
        if not url:
            raise ValueError("base_url не задан")
        if "://" not in url:
            raise ValueError(
                f"base_url должен начинаться со схемы http:// или https://: {url!r}"
            )
        self.base_url = url
        self.api_key = api_key or None
        self.timeout = float(timeout)
        self._session = session if session is not None else requests.Session()

    # --- транспорт -------------------------------------------------------

    def _headers(self):
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _request(self, method, path, json_body=None, params=None,
                 data=None, files=None):
        """Один запрос к API; возвращает распарсенный JSON-ответ."""
        url = self.base_url + path
        try:
            response = self._session.request(
                method, url, json=json_body, params=params, data=data,
                files=files, headers=self._headers(), timeout=self.timeout,
            )
        except requests.RequestException as exc:
            logger.warning("Сетевая ошибка запроса %s %s: %s", method, url, exc)
            raise ApiClientError(f"Сервер недоступен: {exc}") from exc
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if response.status_code >= 400:
            message = ""
            if isinstance(payload, dict):
                message = str(payload.get("error") or "")
            if not message:
                message = (response.text or "")[:200] or "пустой ответ сервера"
            raise ApiClientError(
                message, status_code=response.status_code, payload=payload
            )
        if not isinstance(payload, dict):
            raise ApiClientError(
                f"Сервер вернул не-JSON ответ (код {response.status_code})",
                status_code=response.status_code,
            )
        return payload

    # --- чтение ------------------------------------------------------------

    def health(self):
        """Статус сервера (публичный маршрут /api/health)."""
        return self._request("GET", "/api/health")

    def overview(self):
        """Сводка KPI сервера (/api/overview; план развития 5.4)."""
        return self._request("GET", "/api/overview")

    def health_stats(self):
        """Снимок метрик здоровья сервера (/api/health-stats; план 5.4)."""
        return self._request("GET", "/api/health-stats")

    def list_agents(self, status=None, limit=None, offset=None, **params):
        """Список агентов (существующий дашборд-маршрут /api/agents)."""
        query = dict(params)
        if status:
            query["status"] = status
        if limit is not None:
            query["limit"] = limit
        if offset is not None:
            query["offset"] = offset
        return self._request("GET", "/api/agents", params=query)

    def list_builds(self):
        """Сборки агентов на сервере (/api/v1/agent-builds)."""
        return self._request("GET", "/api/v1/agent-builds")

    # --- заявки на регистрацию ----------------------------------------------

    def list_enrollments(self):
        """Pending-заявки на регистрацию агентов."""
        return self._request("GET", "/api/admin/v1/enrollments")

    def approve_enrollment(self, request_id, label=""):
        """Одобрить заявку; результат ``{agent_id, request_id, hostname}``."""
        return self._request(
            "POST",
            f"/api/admin/v1/enrollments/{request_id}/approve",
            json_body={"label": label},
        )

    def reject_enrollment(self, request_id):
        """Отклонить pending-заявку."""
        return self._request(
            "POST", f"/api/admin/v1/enrollments/{request_id}/reject"
        )

    # --- агенты --------------------------------------------------------------

    def rotate_agent_token(self, agent_id):
        """Ротация токена агента; новый токен показывается один раз."""
        return self._request(
            "POST", f"/api/admin/v1/agents/{agent_id}/rotate-token"
        )

    def revoke_agent(self, agent_id):
        """Отозвать агента: его токен больше не принимается."""
        return self._request(
            "POST", f"/api/admin/v1/agents/{agent_id}/revoke"
        )

    def trigger_agent_update(self, agent_id):
        """Push-триггер: срочное обновление до целевой сборки.

        Устанавливает агентскую настройку ``force_update``; флаг
        израсходуется, когда агент отчитается о результате обновления.
        """
        return self._request(
            "POST", f"/api/admin/v1/agents/{agent_id}/trigger-update"
        )

    # --- настройки агентов (интервалы и пр.) -----------------------------------

    def list_settings(self, agent=None):
        """Настройки агентов: строки хранилища + эффективная конфигурация.

        Без ``agent`` — глобальная область (как ``config show`` CLI).
        """
        params = {"agent": agent} if agent else None
        return self._request("GET", "/api/admin/v1/settings", params=params)

    def set_setting(self, key, value, agent=None):
        """Сохранить настройку (например ``report_interval_seconds``)."""
        body = {"key": key, "value": value}
        if agent:
            body["agent"] = agent
        return self._request("PUT", "/api/admin/v1/settings", json_body=body)

    def unset_setting(self, key, agent=None):
        """Сбросить настройку области к глобальной/значению по умолчанию."""
        params = {"key": key}
        if agent:
            params["agent"] = agent
        return self._request(
            "DELETE", "/api/admin/v1/settings", params=params
        )

    # --- API-ключи ------------------------------------------------------------

    def list_keys(self):
        """Список API-ключей (хеши never возвращаются сервером)."""
        return self._request("GET", "/api/admin/v1/keys")

    def create_key(self, role, label="", ttl_days=None):
        """Выпустить API-ключ; сырой ключ возвращается ровно один раз."""
        body = {"role": role, "label": label}
        if ttl_days is not None:
            body["ttl_days"] = ttl_days
        return self._request("POST", "/api/admin/v1/keys", json_body=body)

    def revoke_key(self, key_id):
        """Отозвать API-ключ по числовому идентификатору."""
        return self._request("POST", f"/api/admin/v1/keys/{int(key_id)}/revoke")

    # --- сборки -----------------------------------------------------------------

    def promote_build(self, build_id):
        """Назначить сборку целевой для выдач агентам."""
        return self._request(
            "POST", f"/api/admin/v1/builds/{int(build_id)}/promote"
        )

    def delete_build(self, build_id):
        """Удалить сборку (файл и запись); True — если удалена."""
        return self._request(
            "DELETE", f"/api/admin/v1/builds/{int(build_id)}"
        )

    def sync_builds(self, repo=None):
        """Синхронизация сборок из репозитория (POST
        /api/admin/v1/builds/sync; план v2.4.x, п. 4.5). ``repo`` —
        переопределение конфига ``agent-updates.source_repo``."""
        body = {"repo": repo} if repo else None
        return self._request("POST", "/api/admin/v1/builds/sync",
                             json_body=body)

    def upload_build(self, source_path, version, notes="", promote=False):
        """Загрузка сборки агента по HTTP (multipart/form-data).

        ``source_path`` — путь к zip-архиву на локальной машине; SHA256
        и размер вычисляет сервер. ``promote=True`` — сразу назначить
        сборку целевой для выдач агентам.
        """
        path = str(source_path)
        with open(path, "rb") as fh:
            return self._request(
                "POST", "/api/admin/v1/builds",
                data={
                    "version": str(version),
                    "notes": str(notes or ""),
                    "promote": "true" if promote else "false",
                },
                files={"file": (os.path.basename(path), fh,
                                "application/zip")},
            )

    # --- отчёты, события, сканы ---------------------------------------

    def list_events(self, event_type=None, state=None, limit=None,
                    offset=None):
        """Журнал событий (дашборд-маршрут /api/events)."""
        query = {}
        if event_type:
            query["event_type"] = event_type
        if state:
            query["state"] = state
        if limit is not None:
            query["limit"] = limit
        if offset is not None:
            query["offset"] = offset
        return self._request("GET", "/api/events", params=query or None)

    def list_scans(self, limit=None, offset=None):
        """Список сканов (дашборд-маршрут /api/scans)."""
        query = {}
        if limit is not None:
            query["limit"] = limit
        if offset is not None:
            query["offset"] = offset
        return self._request("GET", "/api/scans", params=query or None)

    def download_report(self, scan_id, fmt="xlsx"):
        """Скачать отчёт по скану (/api/reports/download).

        Возвращает кортеж ``(данные, имя_файла)``: байты отчёта и имя
        из заголовка Content-Disposition сервера.
        """
        params = {"scan_id": int(scan_id), "format": str(fmt)}
        url = self.base_url + "/api/reports/download"
        try:
            response = self._session.get(
                url, params=params, headers=self._headers(),
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise ApiClientError(f"Сервер недоступен: {exc}") from exc
        if response.status_code >= 400:
            raise ApiClientError(
                _error_message(response),
                status_code=response.status_code,
            )
        filename = None
        match = re.search(
            'filename="?([^";]+)"?',
            response.headers.get("Content-Disposition") or "",
        )
        if match:
            filename = match.group(1)
        return response.content, filename
