#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP-клиент, безопасное состояние и цикл периодической отправки агента."""

import json
import logging
import os
import platform
import socket
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

from ncheck import __version__
from ncheck.agent import updater
from ncheck.agent.collector import build_report
from ncheck.agent.tls import normalize_client_cert, tls_request_options
from ncheck.agent_schema import (
    REPORT_INTERVAL_MAX_SECONDS,
    REPORT_INTERVAL_MIN_SECONDS,
)

logger = logging.getLogger(__name__)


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


def _default_os_info():
    """Короткая строка об ОС для заявки на регистрацию."""
    return f"{platform.system()} {platform.release()}".strip()


def enroll(server_url, state_file, name=None, os_info=None, timeout=15,
           verify=True, force=False, wait=300, interval=3.0,
           post=None, get=None, sleep=time.sleep, stream=None,
           client_cert=None, client_key=None):
    """Регистрирует агента через заявку с одобрением на сервере.

    Отправляет заявку (request_id, имя компьютера, ОС) и опрашивает её
    состояние, пока администратор не одобрит её
    (``ncheck-server agent approve``) или заявка не будет отклонена/истечь.
    При одобрении постоянный токен сохраняется в файл состояния.
    ``wait`` — предел ожидания в секундах, ``interval`` — интервал
    опроса. ``client_cert``/``client_key`` — клиентская пара для mTLS
    (п. 4.2): сохраняется в файл состояния и используется всеми
    последующими запросами агента. Для тестов можно передать
    post/get/sleep/stream.
    """
    if wait <= 0:
        raise ValueError("wait должен быть больше нуля")
    if interval <= 0:
        raise ValueError("interval должен быть больше нуля")
    # mTLS (п. 4.2): пара клиентского сертификата валидируется до сети —
    # сервер может требовать сертификат уже на эндпоинте enroll.
    cert_pair = normalize_client_cert(client_cert, client_key)
    cert_kwarg = {"cert": cert_pair} if cert_pair else {}
    path = Path(state_file).expanduser()
    if path.exists() and not force:
        logger.warning("файл состояния уже существует: %s", path)
        raise AgentClientError(
            f"Файл {path} уже существует. Для повторной регистрации укажите --force."
        )
    base_url = normalize_server_url(server_url)
    request_id = str(uuid.uuid4())
    hostname = str(name or socket.gethostname())
    os_value = _default_os_info() if os_info is None else str(os_info)
    poster = post or requests.post
    getter = get or requests.get
    headers = {"User-Agent": f"NetworkCheck-Agent/{__version__}"}
    out = stream or sys.stdout

    logger.info(
        "регистрация агента: сервер=%s, таймаут=%s с, ожидание одобрения=%s с",
        base_url, timeout, wait,
    )
    logger.debug("POST %s/api/v1/agents/enroll (request_id=%s)",
                 base_url, request_id)
    try:
        response = poster(
            base_url + "/api/v1/agents/enroll",
            json={"request_id": request_id, "hostname": hostname,
                  "os_info": os_value},
            timeout=timeout,
            verify=verify,
            headers=headers,
            **cert_kwarg,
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
    if response.status_code not in (200, 201):
        logger.error("сервер отклонил заявку: HTTP %s: %s",
                     response.status_code, _response_error(response))
        raise AgentClientError(
            f"Сервер отклонил заявку (HTTP {response.status_code}): "
            f"{_response_error(response)}"
        )

    print(f"[i] Заявка на регистрацию отправлена на {base_url}",
          file=out, flush=True)
    print(f"[i] Id заявки: {request_id}", file=out, flush=True)
    print("[i] Ожидание одобрения администратором "
          "(ncheck-server agent pending / approve)...", file=out, flush=True)

    deadline = time.monotonic() + float(wait)
    while True:
        if time.monotonic() >= deadline:
            logger.error("заявка не одобрена за %s с", wait)
            raise AgentClientError(
                f"Администратор не одобрил заявку за {wait} с: повторите "
                "enroll после одобрения или проверьте ncheck-server agent "
                "pending"
            )
        try:
            response = getter(
                base_url + "/api/v1/agents/enroll/" + request_id,
                timeout=timeout,
                verify=verify,
                headers=headers,
                **cert_kwarg,
            )
        except requests.RequestException as exc:
            logger.warning("сервер недоступен при опросе, повторим: %s", exc)
            sleep(float(interval))
            continue
        if response.status_code == 404:
            logger.error("сервер не узнаёт заявку (HTTP 404)")
            raise AgentClientError(
                "Сервер не узнаёт заявку на регистрацию (HTTP 404): "
                "повторите enroll"
            )
        if response.status_code != 200:
            logger.warning("неожиданный ответ при опросе: HTTP %s",
                           response.status_code)
            sleep(float(interval))
            continue
        try:
            data = response.json()
        except ValueError:
            logger.warning("сервер вернул некорректный JSON при опросе")
            sleep(float(interval))
            continue
        status = data.get("status") if isinstance(data, dict) else None
        if status == "pending":
            sleep(float(interval))
            continue
        if status == "rejected":
            logger.error("заявка на регистрацию отклонена администратором")
            raise AgentClientError(
                "Заявка на регистрацию отклонена администратором"
            )
        if status == "expired":
            logger.error("заявка на регистрацию истекла")
            raise AgentClientError(
                "Заявка на регистрацию истекла: повторите enroll"
            )
        if status == "approved":
            agent_token = data.get("agent_token")
            agent_id = data.get("agent_id")
            if not agent_token or not agent_id:
                logger.error("ответ approved без agent_id/agent_token")
                raise AgentClientError(
                    "Ответ сервера без agent_id/agent_token: повторите "
                    "enroll --force"
                )
            state = {
                "server_url": base_url,
                "agent_id": str(agent_id),
                "agent_token": str(agent_token),
                "enrolled_at": str(
                    data.get("decided_at")
                    or datetime.now(timezone.utc)
                    .replace(microsecond=0).isoformat(timespec="seconds")
                ),
                "verify": verify,
            }
            if cert_pair:
                state["client_cert"] = cert_pair[0]
                state["client_key"] = cert_pair[1]
            save_state(path, state)
            print(f"[+] Агент зарегистрирован: {state['agent_id']}",
                  file=out, flush=True)
            print(f"[+] Сервер: {state['server_url']}", file=out, flush=True)
            print(f"[+] Файл состояния: {path}", file=out, flush=True)
            print("[!] В файле хранится постоянный токен агента; "
                  "ограничьте доступ к нему.", file=out, flush=True)
            logger.info("агент зарегистрирован: agent_id=%s",
                        state["agent_id"])
            return state
        logger.warning("неизвестный статус заявки при опросе: %s", status)
        sleep(float(interval))


def fetch_agent_config(state, timeout=15, get=None):
    """Получает конфигурацию агента с сервера (направление 6.2).

    GET /api/v1/agents/config с Bearer-токеном агента. Возвращает
    словарь настроек; None — сервер недоступен или ответил некорректно
    (цикл продолжит на текущем интервале). 401 — AgentTokenRejected
    (токен отозван/истёк, повторять бессмысленно).
    """
    base_url = normalize_server_url(state["server_url"])
    getter = get or requests.get
    headers = {
        "Authorization": f"Bearer {state['agent_token']}",
        "User-Agent": f"NetworkCheck-Agent/{__version__}",
    }
    url = base_url + "/api/v1/agents/config"
    logger.debug("GET %s (агент_id=%s)", url, state.get("agent_id"))
    try:
        response = getter(
            url,
            headers=headers,
            timeout=timeout,
            **tls_request_options(state),
        )
    except requests.RequestException as exc:
        logger.warning("сервер недоступен при запросе конфигурации: %s", exc)
        return None
    if response.status_code == 401:
        logger.warning("сервер отклонил токен агента при запросе "
                       "конфигурации (HTTP 401)")
        raise AgentTokenRejected(
            f"Сервер отклонил конфигурационный запрос (HTTP 401): "
            f"{_response_error(response)}"
        )
    if response.status_code != 200:
        logger.warning("неожиданный ответ конфигурации: HTTP %s",
                       response.status_code)
        return None
    try:
        data = response.json()
    except ValueError:
        logger.warning("сервер вернул некорректный JSON в конфигурации")
        return None
    config = data.get("config") if isinstance(data, dict) else None
    if not isinstance(config, dict):
        logger.warning("конфигурация сервера без поля config")
        return None
    return config


def _config_interval(config):
    """Интервал отчётов из конфигурации сервера или None.

    Значение вне допустимых границ (общих с сервером) отклоняется:
    агент продолжает работать на текущем интервале.
    """
    if not config:
        return None
    raw = config.get("report_interval_seconds")
    if raw is None:
        return None
    try:
        interval = int(raw)
    except (TypeError, ValueError):
        logger.warning("некорректный интервал отчётов в конфигурации "
                       "сервера: %r", raw)
        return None
    if not (REPORT_INTERVAL_MIN_SECONDS <= interval
            <= REPORT_INTERVAL_MAX_SECONDS):
        logger.warning("интервал отчётов %d с вне диапазона %d–%d с — "
                       "игнорируется", interval,
                       REPORT_INTERVAL_MIN_SECONDS,
                       REPORT_INTERVAL_MAX_SECONDS)
        return None
    return interval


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
            **tls_request_options(state),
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


def _flush_update_result_quietly(state, state_file):
    """Отчёт о результате обновления не должен влиять на цикл отчётов."""
    try:
        updater.flush_update_result(state, state_file)
    except Exception as exc:  # pragma: no cover — страховка
        logger.debug("сбой отправки статуса обновления: %s", exc)


def _process_server_update_quietly(config, state, state_file, get=None,
                                   post=None):
    """Логика обновлений выполняется по возможности: ошибки цикла не рвёт."""
    try:
        updater.process_server_update(
            config, state, state_file, getter=get, poster=post
        )
    except Exception as exc:  # pragma: no cover — страховка
        logger.debug("сбой логики обновления агента: %s", exc)


def _process_scan_dispatch_quietly(state, timeout=15, get=None, post=None):
    """Распределённый скан (пункт 5.1) выполняется по возможности.

    Ошибки отдельных сегментов ``dispatch.process_scan_dispatch`` уже
    глотает; отклонённый токен пробрасывается — цикл агента должен
    остановиться с инструкцией повторной регистрации.
    """
    from ncheck.agent import dispatch

    try:
        dispatch.process_scan_dispatch(
            state, timeout=timeout, get=get, post=post
        )
    except AgentTokenRejected:
        raise
    except Exception as exc:  # pragma: no cover — страховка
        logger.debug("сбой распределённого скана: %s", exc)


def run_agent(state_file, interval=300, once=False, timeout=15, post=None,
              report_builder=build_report, stop_event=None, stream=None,
              get=None, fetch_config=True, manage_updates=True,
              manage_dispatch=True):
    """Цикл периодической отправки. При once возвращает успех одного запуска.

    Направление 6.2: при ``fetch_config`` каждый цикл агент запрашивает
    конфигурацию с сервера (GET /api/v1/agents/config) и применяет
    интервал отчётов на лету; ``interval`` — начальное значение (например,
    из CLI ``--interval``). Ошибки конфигурации (недоступность сервера,
    некорректное значение) цикл не рвут: действует последний известный
    интервал.

    Направление 6.3: при ``manage_updates`` и доступной конфигурации агент
    проверяет целевую сборку на сервере (план/подготовка/helper —
    ncheck/agent/updater.py) и отправляет на сервер результат предыдущего
    обновления. Ошибки обновлений на цикл отчётов не влияют.

    Пункт 5.1: при ``manage_dispatch`` каждый цикл агент также
    забирает назначенные сервером сегменты (GET
    /api/v1/agents/scan-tasks), сканирует их (ncheck.scanner) и
    отправляет результаты (POST /api/v1/agents/scan-results) —
    ncheck/agent/dispatch.py. Ошибки сканирования не рвут цикл
    отчётов; отклонённый токен останавливает агента, как обычно.
    """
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
            _flush_update_result_quietly(state, state_file)
            if fetch_config:
                config = fetch_agent_config(
                    state, timeout=timeout, get=get
                )
                server_interval = _config_interval(config)
                if (server_interval is not None
                        and server_interval != interval):
                    logger.info(
                        "интервал отчётов изменён сервером: %d с -> %d с",
                        interval, server_interval,
                    )
                    interval = server_interval
                if manage_updates and config is not None:
                    _process_server_update_quietly(
                        config, state, state_file, get=get, post=post
                    )
            result = send_inventory_once(
                state, timeout=timeout, post=post,
                report_builder=report_builder,
            )
            now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now}] [+] Отчёт отправлен: agent_id={state['agent_id']}, "
                  f"device_id={result.get('device_id')}", file=out, flush=True)
            logger.info("отчёт отправлен: agent_id=%s, device_id=%s",
                        state["agent_id"], result.get("device_id"))
            if manage_dispatch:
                _process_scan_dispatch_quietly(
                    state, timeout=timeout, get=get, post=post
                )
        except AgentTokenRejected as exc:
            ok = False
            logger.error("токен агента отклонён сервером, требуется повторная "
                         "регистрация: %s", exc)
            now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now}] [!] {exc}", file=sys.stderr, flush=True)
            print(
                "[!] Токен агента больше не действует. Повторная "
                "регистрация: выполните "
                f"ncheck-agent enroll --server-url {state['server_url']} "
                f"--force --state-file {state_file}, затем администратор "
                "одобряет заявку (ncheck-server agent pending / approve)",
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
