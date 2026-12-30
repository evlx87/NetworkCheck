#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP-клиент, безопасное состояние и цикл периодической отправки агента."""

import json
import logging
import os
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

from ncheck import __version__
from ncheck.agent.collector import build_report

logger = logging.getLogger(__name__)


def _mask_secret(value):
    """Маскирует секрет для логов: видны не более первых 4 символов."""
    text = str(value or "")
    if not text:
        return "<пусто>"
    if len(text) <= 4:
        return "…"
    return text[:4] + "…"


class AgentClientError(RuntimeError):
    """Ошибка регистрации, отправки или локального состояния агента."""


class AgentTokenRejected(AgentClientError):
    """Сервер отклонил токен агента: отозван или истёк (этап 4.2).

    Повторять отправку с тем же токеном бессмысленно — нужна повторная
    регистрация; цикл агента останавливается и печатает инструкцию.
    """


class AgentRateLimited(AgentClientError):
    """Сервер ограничил частоту запросов (HTTP 429) — временный лимит.

    В отличие от отклонённого отчёта, повтор осмысленен: цикл агента
    пропускает текущую итерацию и пробует снова после паузы.
    """


def normalize_server_url(url):
    value = str(url or "").strip().rstrip("/")
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AgentClientError(
            "URL сервера должен иметь вид http://host:port или https://host"
        )
    logger.debug("URL сервера нормализован: %s", value)
    return value


def _response_error(response):
    try:
        data = response.json()
    except ValueError:
        return (response.text or "").strip()[:300]
    if isinstance(data, dict):
        return str(data.get("error") or data.get("message") or data)[:300]
    return str(data)[:300]


def load_state(state_file):
    path = Path(state_file).expanduser()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            state = json.load(fh)
    except FileNotFoundError as exc:
        logger.error("файл состояния агента не найден: %s", path)
        raise AgentClientError(
            f"Файл состояния агента не найден: {path}. Сначала выполните enroll."
        ) from exc
    except (OSError, ValueError) as exc:
        logger.error("не удалось прочитать состояние %s: %s", path, exc)
        raise AgentClientError(f"Не удалось прочитать состояние {path}: {exc}") from exc
    if not isinstance(state, dict):
        raise AgentClientError("Файл состояния агента повреждён")
    for key in ("server_url", "agent_id", "agent_token"):
        if not isinstance(state.get(key), str) or not state[key]:
            raise AgentClientError(f"В файле состояния отсутствует поле {key}")
    state["server_url"] = normalize_server_url(state["server_url"])
    logger.debug("состояние агента загружено: сервер=%s, агент_id=%s",
                 state["server_url"], state["agent_id"])
    return state


def save_state(state_file, state):
    path = Path(state_file).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError as exc:
            logger.debug("права %s не выставлены: %s", tmp, exc)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            logger.debug("права %s не выставлены: %s", path, exc)
        logger.debug("состояние агента сохранено: %s", path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError as exc:
            logger.debug("временный файл %s не удалён: %s", tmp, exc)


def enroll(server_url, enrollment_token, state_file, name=None,
           timeout=15, verify=True, force=False):
    """Регистрирует агент и сохраняет выданный постоянный токен."""
    path = Path(state_file).expanduser()
    if path.exists() and not force:
        logger.warning("файл состояния уже существует: %s", path)
        raise AgentClientError(
            f"Файл {path} уже существует. Для повторной регистрации укажите --force."
        )
    if not isinstance(enrollment_token, str) or not enrollment_token.strip():
        logger.error("регистрация невозможна: не передан токен регистрации")
        raise AgentClientError("Не передан токен регистрации")
    base_url = normalize_server_url(server_url)
    logger.info("регистрация агента: сервер=%s, таймаут=%s с", base_url, timeout)
    logger.debug("POST %s/api/v1/agents/enroll (verify=%s)", base_url, verify)
    try:
        response = requests.post(
            base_url + "/api/v1/agents/enroll",
            json={"token": enrollment_token.strip(),
                  "name": name or socket.gethostname()},
            timeout=timeout,
            verify=verify,
            headers={"User-Agent": f"NetworkCheck-Agent/{__version__}"},
        )
    except requests.RequestException as exc:
        logger.error("сервер недоступен при регистрации: %s", exc)
        raise AgentClientError(f"Не удалось подключиться к серверу: {exc}") from exc
    if response.status_code == 429:
        logger.warning("сервер ограничивает частоту регистрации (HTTP 429): %s",
                       base_url)
        raise AgentRateLimited(
            "Сервер ограничивает частоту регистрации (HTTP 429): "
            "повторите попытку позже"
        )
    if response.status_code != 201:
        logger.error("сервер отклонил регистрацию: HTTP %s: %s",
                     response.status_code, _response_error(response))
        raise AgentClientError(
            f"Сервер отклонил регистрацию (HTTP {response.status_code}): "
            f"{_response_error(response)}"
        )
    try:
        data = response.json()
    except ValueError as exc:
        logger.error("сервер вернул некорректный JSON регистрации: %s", exc)
        raise AgentClientError("Сервер вернул некорректный JSON регистрации") from exc
    if not isinstance(data, dict) or not data.get("agent_id") or not data.get("agent_token"):
        logger.error("ответ регистрации не содержит agent_id/agent_token")
        raise AgentClientError("Ответ регистрации не содержит agent_id/agent_token")

    state = {
        "server_url": base_url,
        "agent_id": str(data["agent_id"]),
        "agent_token": str(data["agent_token"]),
        "enrolled_at": str(data.get("enrolled_at") or datetime.now(timezone.utc)
                           .replace(microsecond=0).isoformat(timespec="seconds")),
        "verify": verify,
    }
    save_state(path, state)
    logger.info("агент зарегистрирован: agent_id=%s, токен регистрации %s",
                state["agent_id"], _mask_secret(enrollment_token))
    return state


def send_inventory_once(state, report=None, timeout=15, post=None,
                        report_builder=build_report):
    """Собирает (если нужно) и отправляет один отчёт на сервер."""
    base_url = normalize_server_url(state["server_url"])
    payload = report if report is not None else report_builder()
    poster = post or requests.post
    headers = {
        "Authorization": f"Bearer {state['agent_token']}",
        "User-Agent": f"NetworkCheck-Agent/{__version__}",
    }
    url = base_url + "/api/v1/agents/report"
    logger.debug("POST %s (агент_id=%s, таймаут=%s с)",
                 url, state.get("agent_id"), timeout)
    try:
        response = poster(
            url,
            json=payload,
            headers=headers,
            timeout=timeout,
            verify=state.get("verify", True),
        )
    except requests.RequestException as exc:
        logger.error("не удалось отправить отчёт на %s: %s", url, exc)
        raise AgentClientError(f"Не удалось отправить отчёт: {exc}") from exc
    if response.status_code == 401:
        # Токен отозван/истёк (этап 4.2): повторять бессмысленно.
        logger.warning("сервер отклонил токен агента (HTTP 401): %s — "
                       "требуется повторная регистрация",
                       _response_error(response))
        raise AgentTokenRejected(
            f"Сервер отклонил отчёт (HTTP 401): "
            f"{_response_error(response)}"
        )
    if response.status_code == 429:
        logger.warning("сервер ограничивает частоту отправки (HTTP 429): "
                       "отчёт не отправлен, повторим позже")
        raise AgentRateLimited(
            "Сервер ограничивает частоту отправки (HTTP 429): "
            "отчёт не отправлен, повторите попытку позже"
        )
    if response.status_code != 200:
        logger.error("сервер отклонил отчёт: HTTP %s: %s",
                     response.status_code, _response_error(response))
        raise AgentClientError(
            f"Сервер отклонил отчёт (HTTP {response.status_code}): "
            f"{_response_error(response)}"
        )
    try:
        result = response.json()
    except ValueError:
        logger.debug("ответ сервера без JSON-тела, отправка считается успешной")
        return {"ok": True}
    logger.info("отчёт принят сервером: агент_id=%s, device_id=%s",
                state.get("agent_id"),
                result.get("device_id") if isinstance(result, dict) else None)
    return result


def run_agent(state_file, interval=300, once=False, timeout=15, post=None,
              report_builder=build_report, stop_event=None, stream=None):
    """Цикл периодической отправки. При once возвращает успех одного запуска."""
    if interval <= 0:
        raise ValueError("interval должен быть больше нуля")
    state = load_state(state_file)
    out = stream or sys.stdout
    logger.info("цикл агента запущен: сервер=%s, агент_id=%s, интервал=%d с, "
                "once=%s", state["server_url"], state["agent_id"], interval,
                once)
    while True:
        ok = True
        try:
            logger.debug("итерация цикла: сбор и отправка отчёта")
            result = send_inventory_once(
                state, timeout=timeout, post=post,
                report_builder=report_builder,
            )
            now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now}] [+] Отчёт отправлен: agent_id={state['agent_id']}, "
                  f"device_id={result.get('device_id')}", file=out, flush=True)
            logger.info("отчёт отправлен: agent_id=%s, device_id=%s",
                        state["agent_id"], result.get("device_id"))
        except AgentTokenRejected as exc:
            ok = False
            logger.error("токен агента отклонён сервером, требуется повторная "
                         "регистрация: %s", exc)
            now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now}] [!] {exc}", file=sys.stderr, flush=True)
            print(
                "[!] Токен агента больше не действует. Повторная "
                "регистрация: выпустите новый токен регистрации "
                "(ncheck-server token create) и выполните "
                f"ncheck-agent enroll --server-url {state['server_url']} "
                f"--token <токен> --force --state-file {state_file}",
                file=sys.stderr, flush=True,
            )
            return False
        except AgentRateLimited as exc:
            # HTTP 429 — временное ограничение частоты: цикл продолжит
            # работу после паузы (в режиме --once это код возврата 1).
            ok = False
            logger.warning("сервер ограничивает частоту отправки: %s", exc)
            now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now}] [~] {exc}", file=sys.stderr, flush=True)
        except Exception as exc:
            ok = False
            logger.error("сбой при отправке отчёта: %s", exc)
            now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now}] [!] Ошибка агента: {exc}", file=sys.stderr, flush=True)
        if once:
            logger.info("цикл агента завершён (режим --once): успех=%s", ok)
            return ok
        if stop_event is not None:
            if stop_event.wait(interval):
                logger.info("получен сигнал остановки, агент завершается")
                return True
        else:
            logger.debug("пауза %d с до следующего отчёта", interval)
            time.sleep(interval)
