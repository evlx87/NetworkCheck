#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Задачи распределённого сканирования с сервера (пункт 5.1 плана).

Сервер назначает подсети (CIDR) enrolled-агентам; агент опрашивает
``GET /api/v1/agents/scan-tasks``, сканирует назначенные сегменты
модулем ``ncheck.scanner`` и отправляет результаты на
``POST /api/v1/agents/scan-results``. Механика близка к получению
конфигурации агента (направление 6.2): ошибки отдельных сегментов не
рвут цикл отчётов, кроме отклонённого токена агента.

Функция включается на сервере секцией ``[scan_dispatch]``
(``enabled``); при выключенной функции сервер отдаёт пустой список
задач и агент ничего не сканирует дополнительно.
"""

import logging
import sys
from datetime import datetime, timezone

import requests

from ncheck import __version__
from ncheck.agent.client import (
    AgentClientError,
    AgentTokenRejected,
    normalize_server_url,
)

logger = logging.getLogger(__name__)


def _headers(state):
    """Заголовки запросов агента: постоянный токен и User-Agent."""
    return {
        "Authorization": f"Bearer {state['agent_token']}",
        "User-Agent": f"NetworkCheck-Agent/{__version__}",
    }


def _response_error(response):
    """Короткое пояснение ошибки из JSON-тела ответа сервера."""
    try:
        data = response.json()
    except ValueError:
        return (response.text or "").strip()[:300]
    if isinstance(data, dict):
        return str(data.get("error") or data.get("message") or data)[:300]
    return str(data)[:300]


def fetch_scan_tasks(state, timeout=15, get=None):
    """Получает назначенные агенту сегменты с сервера.

    GET /api/v1/agents/scan-tasks с Bearer-токеном агента. Возвращает
    словарь ``{"ok", "enabled", "tasks": [...]}``; None — сервер
    недоступен или ответил некорректно (цикл продолжит на текущем
    интервале). 401 — AgentTokenRejected (токен отозван/истёк).
    """
    base_url = normalize_server_url(state["server_url"])
    getter = get or requests.get
    url = base_url + "/api/v1/agents/scan-tasks"
    logger.debug("GET %s (агент_id=%s)", url, state.get("agent_id"))
    try:
        response = getter(
            url,
            headers=_headers(state),
            timeout=timeout,
            verify=state.get("verify", True),
        )
    except requests.RequestException as exc:
        logger.warning("сервер недоступен при запросе задач скана: %s", exc)
        return None
    if response.status_code == 401:
        logger.warning("сервер отклонил токен агента при запросе задач "
                       "скана (HTTP 401)")
        raise AgentTokenRejected(
            f"Сервер отклонил запрос задач скана (HTTP 401): "
            f"{_response_error(response)}"
        )
    if response.status_code != 200:
        logger.warning("неожиданный ответ задач скана: HTTP %s",
                       response.status_code)
        return None
    try:
        data = response.json()
    except ValueError:
        logger.warning("сервер вернул некорректный JSON в задачах скана")
        return None
    if (not isinstance(data, dict)
            or not isinstance(data.get("tasks"), list)):
        logger.warning("ответ сервера без списка tasks")
        return None
    return data


def default_scan_func(subnet):
    """Скан подсети по умолчанию: ncheck.scanner.build_snapshot.

    Реестр известных устройств агенту не передаётся: снимок строится
    только по ответам скана этого сегмента. Для тестов скан
    подменяется инъекцией ``scan_func``.
    """
    from ncheck.scanner import build_snapshot

    snapshot, _online = build_snapshot(subnet, [])
    return snapshot


def send_scan_result(state, payload, timeout=15, post=None):
    """Отправляет результат скана сегмента на сервер.

    POST /api/v1/agents/scan-results с Bearer-токеном агента. Возвращает
    тело ответа сервера (``{"ok": true, "result": {...}}``). Ошибки —
    как у отчёта инвентаря: 401 — AgentTokenRejected, 429 —
    AgentRateLimited.
    """
    base_url = normalize_server_url(state["server_url"])
    poster = post or requests.post
    url = base_url + "/api/v1/agents/scan-results"
    logger.debug("POST %s (агент_id=%s, таймаут=%s с)",
                 url, state.get("agent_id"), timeout)
    try:
        response = poster(
            url,
            json=payload,
            headers=_headers(state),
            timeout=timeout,
            verify=state.get("verify", True),
        )
    except requests.RequestException as exc:
        logger.error("не удалось отправить результат скана на %s: %s",
                     url, exc)
        raise AgentClientError(
            f"Не удалось отправить результат скана: {exc}") from exc
    if response.status_code == 401:
        logger.warning("сервер отклонил токен агента при отправке "
                       "результата скана (HTTP 401)")
        raise AgentTokenRejected(
            f"Сервер отклонил результат скана (HTTP 401): "
            f"{_response_error(response)}"
        )
    if response.status_code != 200:
        logger.error("сервер отклонил результат скана: HTTP %s: %s",
                     response.status_code, _response_error(response))
        raise AgentClientError(
            f"Сервер отклонил результат скана "
            f"(HTTP {response.status_code}): {_response_error(response)}"
        )
    try:
        return response.json()
    except ValueError:
        logger.debug("ответ сервера без JSON-тела, отправка считается "
                     "успешной")
        return {"ok": True}


def run_scan_task(state, task, timeout=15, post=None, scan_func=None):
    """Сканирует один назначенный сегмент и отправляет результат.

    Возвращает ответ сервера. Скан выполняется инъекцией ``scan_func``
    (по умолчанию — :func:`default_scan_func`); в тесты подменяется.
    """
    subnet = str(task.get("subnet") or "")
    assignment_id = task.get("assignment_id")
    if not subnet:
        raise AgentClientError("Задача скана без подсети")
    scanner = scan_func or default_scan_func
    logger.info("скан назначенного сегмента: %s (назначение id=%s)",
                subnet, assignment_id)
    snapshot = scanner(subnet)
    if not isinstance(snapshot, dict):
        raise AgentClientError("Скан вернул некорректный снимок")
    timestamp = (snapshot.get("timestamp")
                 or datetime.now(timezone.utc)
                 .replace(microsecond=0).isoformat())
    devices = [dev for dev in (snapshot.get("devices") or [])
               if isinstance(dev, dict)]
    payload = {
        "assignment_id": assignment_id,
        "subnet": subnet,
        "collected_at": timestamp,
        "ports_scanned": bool(snapshot.get("ports_scanned")),
        "devices": devices,
    }
    return send_scan_result(state, payload, timeout=timeout, post=post)


def process_scan_dispatch(state, timeout=15, get=None, post=None,
                          scan_func=None, stream=None):
    """Один проход распределённого сканирования. Возвращает сводку.

    Запрашивает задачи с сервера и последовательно обрабатывает их:
    скан сегмента и отправка результата. Ошибки отдельного сегмента
    копируются в лог и не рвут проход; отклонённый токен пробрасывается
    (цикл агента должен остановиться). Сводка: ``{"enabled", "tasks",
    "completed", "errors"}``.
    """
    data = fetch_scan_tasks(state, timeout=timeout, get=get)
    summary = {"enabled": False, "tasks": 0, "completed": 0, "errors": 0}
    if data is None:
        return summary
    summary["enabled"] = bool(data.get("enabled"))
    tasks = data.get("tasks") or []
    summary["tasks"] = len(tasks)
    out = stream or sys.stdout
    if not tasks:
        logger.debug("назначенных сегментов нет (enabled=%s)",
                     summary["enabled"])
        return summary
    for task in tasks:
        if not isinstance(task, dict):
            summary["errors"] += 1
            logger.warning("некорректная задача скана: %r", task)
            continue
        try:
            result = run_scan_task(
                state, task, timeout=timeout, post=post,
                scan_func=scan_func,
            )
        except AgentTokenRejected:
            raise
        except Exception as exc:
            summary["errors"] += 1
            logger.error("сбой обработки сегмента %s: %s",
                         task.get("subnet"), exc)
            print(f"[!] Сегмент {task.get('subnet')}: {exc}",
                  file=sys.stderr, flush=True)
            continue
        summary["completed"] += 1
        scan_result = (result or {}).get("result") or {}
        print(f"[+] Сегмент {task.get('subnet')} просканирован: "
              f"run_id={scan_result.get('run_id')}, "
              f"устройств={scan_result.get('devices')}",
              file=out, flush=True)
    return summary
