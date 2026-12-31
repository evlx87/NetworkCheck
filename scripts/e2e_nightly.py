#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nightly smoke e2e (направление 3, п. 3.1 плана развития).

Полная цепочка на реальном окружении — ловит регрессии, невидимые
юнит-тестам с моками:

  1. изолированный временный каталог + config.toml (SQLite, логи);
  2. ``ncheck-server init-db`` — схема БД;
  3. ``ncheck-server key create`` — API-ключ роли admin;
  4. ``ncheck-server serve`` (waitress, только loopback, без планировщика)
     + ожидание готовности по ``/api/health``;
  5. ``ncheck-agent enroll`` — заявка на регистрацию, одобрение через
     admin-API (``/api/admin/v1/enrollments``), ожидание токена;
  6. ``ncheck-agent run --once`` — реальный отчёт инвентаря на сервер;
  7. проверка через API с ключом: агент виден в ``/api/agents``,
     устройство — в ``/api/devices``;
  8. реальный скан ``ncheck --no-save`` по безопасному сегменту
     127.0.0.0/30 (loopback; чужие сети не сканируются) + JSON/Excel-отчёт;
  9. ``ncheck-server scan-once`` — снимок в БД, проверка ``/api/scans``;
  10. graceful-остановка сервера (SIGINT → SIGTERM → kill).

При любом сбое — ненулевой код возврата, дамп хвоста логов сервера и
сохранение рабочего каталога (артефакт CI). Успех — каталог удаляется
(если не задан ``--keep``/``NCHECK_E2E_KEEP``).

Запуск:  python scripts/e2e_nightly.py [--workdir DIR] [--keep] [--port N]
Только Linux/CI: ubuntu-latest (workflow .github/workflows/nightly.yml).
"""

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TEST_SUBNET = "127.0.0.0/30"  # безопасный loopback-сегмент: только 127.0.0.1–2
AGENT_NAME = "nightly-e2e"
KEY_MARKER = "[+] Выпущен API-ключ:"


class E2EError(RuntimeError):
    """Шаг e2e-цепочки не выполнен."""


def log(message):
    """Отметка времени + сообщение (stdout, буферизация сброшена)."""
    stamp = datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S")
    print(f"[{stamp}] {message}", flush=True)


def pick_free_port(host="127.0.0.1"):
    """Свободный TCP-порт: ядро само выбирает незанятый (bind :0)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def build_config_text(workdir, port):
    """Изолированный config.toml: БД/логи/отчёты — только в workdir."""
    root = str(workdir).replace("\\", "\\\\")
    return (
        "[scan]\n"
        f'subnet = "{TEST_SUBNET}"\n'
        "passive_timeout = 0\n"
        "\n"
        "[storage]\n"
        f'database = "{root}/ncheck.db"\n'
        f'history_file = "{root}/scan_history.json"\n'
        f'known_devices_file = "{root}/known_devices.json"\n'
        f'logs_dir = "{root}/logs"\n'
        "\n"
        "[reports]\n"
        f'default_excel = "{root}/network_report.xlsx"\n'
        "\n"
        "[server]\n"
        'host = "127.0.0.1"\n'
        f"port = {port}\n"
        "auto_scan = false\n"
        "auth_required = true\n"
        "\n"
        "[notifications]\n"
        "enabled = false\n"
    )


def write_config(workdir, port):
    """Пишет config.toml в workdir, возвращает путь."""
    path = Path(workdir) / "config.toml"
    path.write_text(build_config_text(str(workdir), port), encoding="utf-8")
    return str(path)


def parse_api_key(output):
    """Достаёт сырой API-ключ из вывода ``ncheck-server key create``.

    Ключ печатается одиночной строкой сразу после маркера KEY_MARKER.
    """
    lines = output.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == KEY_MARKER:
            for candidate in lines[index + 1:]:
                text = candidate.strip()
                if text:
                    return text
            break
    raise E2EError(f"Не удалось найти API-ключ в выводе key create:\n{output}")


def tail_file(path, lines=60):
    """Последние ``lines`` строк файла (для дампа при сбое); '' если нет."""
    path = Path(path)
    if not path.is_file():
        return ""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read().splitlines()
    return "\n".join(content[-lines:])


def http_json(method, url, key=None, payload=None, timeout=15):
    """HTTP-запрос к API; возвращает (status, разобранные данные или текст).

    HTTPError (4xx/5xx) не бросается — его статус и тело полезны для
    диагностики.
    """
    headers = {"User-Agent": "NetworkCheck-E2E/nightly"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.getcode()
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        raise E2EError(f"Сервер не ответил на {method} {url}: {exc}") from exc
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


def wait_for_health(base_url, proc=None, log_path=None, timeout=90.0,
                    interval=0.5):
    """Ждёт готовности сервера по /api/health; падает при смерти процесса."""
    deadline = time.monotonic() + timeout
    last_error = "нет ответов"
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            detail = tail_file(log_path) if log_path else ""
            raise E2EError(
                f"Сервер завершился до готовности (код {proc.returncode}).\n"
                f"{detail}"
            )
        try:
            status, data = http_json("GET", base_url + "/api/health",
                                     timeout=5)
            if status == 200 and isinstance(data, dict) and data.get("ok"):
                log(f"Сервер готов: {base_url} (version={data.get('version')})")
                return
            last_error = f"HTTP {status}"
        except E2EError as exc:
            last_error = str(exc)
        time.sleep(interval)
    detail = tail_file(log_path) if log_path else ""
    raise E2EError(f"Сервер не ответил /api/health за {timeout} с: {last_error}"
                   f"\n{detail}")


def run_cmd(cmd, env, cwd, log_path, timeout=300):
    """Запускает команду, дописывая вывод в лог-файл; при rc!=0 — E2EError."""
    log("RUN: " + " ".join(cmd))
    with open(log_path, "a", encoding="utf-8") as sink:
        proc = subprocess.run(cmd, env=env, cwd=str(cwd), stdout=sink,
                              stderr=subprocess.STDOUT, timeout=timeout)
    if proc.returncode != 0:
        raise E2EError(
            f"Команда завершилась с кодом {proc.returncode}: {' '.join(cmd)}\n"
            f"{tail_file(log_path, 40)}"
        )
    return log_path


def stop_server(proc, log_path):
    """Graceful-остановка: SIGINT → SIGTERM → kill. Возвращает код возврата."""
    if proc.poll() is not None:
        return proc.returncode
    for sig, grace in ((signal.SIGINT, 20), (signal.SIGTERM, 10)):
        try:
            proc.send_signal(sig)
        except OSError:
            break
        try:
            return proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            log(f"Сервер не остановился по {sig.name}, эскалация...")
    proc.kill()
    log("Сервер убит принудительно (SIGKILL)")
    return proc.wait(timeout=15)


def build_env(config_path):
    """Окружение дочерних процессов: изолированный конфиг + UTF-8."""
    env = dict(os.environ)
    env["NCHECK_CONFIG"] = config_path
    env["PYTHONIOENCODING"] = "utf-8"
    env.setdefault("NCHECK_LOG_LEVEL", "info")
    return env


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Nightly smoke e2e NetworkCheck (п. 3.1 плана развития)."
    )
    parser.add_argument("--workdir", default=None,
                        help="Рабочий каталог (по умолчанию — mktemp)")
    parser.add_argument("--port", type=int, default=0,
                        help="Порт сервера (0 — свободный)")
    parser.add_argument("--keep", action="store_true",
                        help="Не удалять рабочий каталог после успеха")
    args = parser.parse_args(argv)

    keep = args.keep or os.environ.get("NCHECK_E2E_KEEP", "").strip() \
        .lower() in ("1", "true", "yes", "on")
    workdir = args.workdir or tempfile.mkdtemp(prefix="ncheck-e2e-")
    workdir = str(Path(workdir).resolve())
    port = args.port or pick_free_port()
    config_path = write_config(workdir, port)
    env = build_env(config_path)
    steps_log = os.path.join(workdir, "steps.log")
    server_log = os.path.join(workdir, "server-out.log")
    agent_enroll_log = os.path.join(workdir, "agent-enroll.log")
    server_log_file = os.path.join(workdir, "logs", "server.log")
    base_url = f"http://127.0.0.1:{port}"

    log(f"Рабочий каталог: {workdir}")
    log(f"Конфигурация: {config_path}; порт сервера: {port}")

    server = None
    enroll = None
    state_file = None
    failed = False
    try:
        # --- 1. Схема БД ---
        run_cmd([sys.executable, "-m", "ncheck.server", "init-db"],
                env, workdir, steps_log)

        # --- 2. API-ключ (роль admin: и чтение, и одобрение заявок) ---
        # Вывод НЕ пишем на диск: сырой ключ остаётся только в памяти
        # процесса (иначе ключ/токен попали бы в CI-артефакт при сбое).
        log("RUN: ncheck-server key create --role admin --label nightly-e2e")
        key_proc = subprocess.run(
            [sys.executable, "-m", "ncheck.server", "key", "create",
             "--role", "admin", "--label", "nightly-e2e"],
            env=env, cwd=workdir, capture_output=True, text=True,
            encoding="utf-8", timeout=120,
        )
        if key_proc.returncode != 0:
            raise E2EError(
                f"key create завершился с кодом {key_proc.returncode}:\n"
                f"{key_proc.stderr}"
            )
        api_key = parse_api_key(key_proc.stdout)
        log("API-ключ выпущен (роль admin)")

        # --- 3. Сервер в фоне (waitress, loopback, без фонового скана) ---
        with open(server_log, "w", encoding="utf-8") as sink:
            server = subprocess.Popen(
                [sys.executable, "-m", "ncheck.server", "serve",
                 "--host", "127.0.0.1", "--port", str(port),
                 "--no-scheduler"],
                env=env, cwd=workdir, stdout=sink,
                stderr=subprocess.STDOUT,
            )
        wait_for_health(base_url, proc=server, log_path=server_log_file,
                        timeout=90)

        # --- 4. Заявка агента + одобрение через admin-API ---
        state_file = os.path.join(workdir, "agent.json")
        with open(agent_enroll_log, "w", encoding="utf-8") as sink:
            enroll = subprocess.Popen(
                [sys.executable, "-m", "ncheck.agent", "enroll",
                 "--server-url", base_url, "--state-file", state_file,
                 "--name", AGENT_NAME, "--wait", "120", "--interval", "1",
                 "--timeout", "10"],
                env=env, cwd=workdir, stdout=sink, stderr=subprocess.STDOUT,
            )
        request_id = None
        enroll_deadline = time.monotonic() + 60
        while time.monotonic() < enroll_deadline:
            status, data = http_json("GET", base_url + "/api/admin/v1/enrollments",
                                     key=api_key)
            if status == 200 and isinstance(data, dict):
                rows = data.get("enrollments") or []
                if rows:
                    request_id = str(rows[0]["request_id"])
                    break
            time.sleep(1)
        if not request_id:
            raise E2EError(f"Заявка на регистрацию не появилась за 60 с:\n"
                           f"{tail_file(agent_enroll_log)}")
        log(f"Заявка найдена: {request_id}; одобряю через admin-API")
        status, data = http_json(
            "POST",
            f"{base_url}/api/admin/v1/enrollments/{request_id}/approve",
            key=api_key, payload={"label": AGENT_NAME},
        )
        if status != 200 or not (isinstance(data, dict) and data.get("ok")):
            raise E2EError(f"Одобрение заявки не удалось: HTTP {status}: {data}")
        enroll_rc = enroll.wait(timeout=120)
        if enroll_rc != 0:
            raise E2EError(
                f"enroll завершился с кодом {enroll_rc}:\n"
                f"{tail_file(agent_enroll_log)}"
            )
        if not Path(state_file).is_file():
            raise E2EError("После enroll нет файла состояния агента")
        with open(state_file, "r", encoding="utf-8") as fh:
            state = json.load(fh)
        log(f"Агент зарегистрирован: agent_id={state.get('agent_id')}")

        # --- 5. Разовый отчёт агента на сервер ---
        run_cmd([sys.executable, "-m", "ncheck.agent", "run",
                 "--state-file", state_file, "--once", "--timeout", "15"],
                env, workdir, steps_log, timeout=120)

        # --- 6. Проверка через API с ключом: агент и устройство ---
        status, data = http_json("GET", base_url + "/api/agents", key=api_key)
        if status != 200 or not isinstance(data, dict) or data.get("total", 0) < 1:
            raise E2EError(f"/api/agents не вернул агентов: HTTP {status}: {data}")
        agents = data.get("items") or []
        if not any(str(a.get("agent_id")) == str(state.get("agent_id"))
                   for a in agents):
            raise E2EError(f"Агента {state.get('agent_id')} нет в /api/agents: "
                           f"{agents}")
        log(f"Агент виден в /api/agents: {agents[0].get('hostname') or '?'} "
            f"(статус={agents[0].get('status')})")
        status, data = http_json("GET", base_url + "/api/devices", key=api_key)
        if status != 200 or not isinstance(data, dict) or data.get("total", 0) < 1:
            raise E2EError(f"/api/devices не вернул устройств: HTTP {status}: {data}")
        log(f"Устройство агента в /api/devices (всего: {data.get('total')})")

        # --- 7. Реальный скан ncheck --no-save (loopback-сегмент) ---
        scan_json = os.path.join(workdir, "scan.json")
        scan_xlsx = os.path.join(workdir, "scan-report.xlsx")
        run_cmd([sys.executable, "-m", "ncheck", "--no-save",
                 "-s", TEST_SUBNET, "--passive-timeout", "0",
                 "-o", scan_xlsx, "--json", scan_json, "-q"],
                env, workdir, steps_log, timeout=300)
        with open(scan_json, "r", encoding="utf-8") as fh:
            snapshot = json.load(fh)
        summary = snapshot.get("summary")
        if not isinstance(summary, dict) or not isinstance(
                summary.get("online"), int):
            raise E2EError(f"JSON-отчёт скана без summary.online: {snapshot}")
        if not Path(scan_xlsx).is_file() or Path(scan_xlsx).stat().st_size == 0:
            raise E2EError("Excel-отчёт скана не создан или пуст")
        log(f"Скан {TEST_SUBNET} (--no-save) отработал: online="
            f"{summary['online']}, devices={len(snapshot.get('devices') or [])}")

        # --- 8. Скан с записью в БД + проверка /api/scans ---
        run_cmd([sys.executable, "-m", "ncheck.server", "scan-once",
                 "-s", TEST_SUBNET],
                env, workdir, steps_log, timeout=300)
        status, data = http_json("GET", base_url + "/api/scans", key=api_key)
        if status != 200 or not isinstance(data, dict) or data.get("total", 0) < 1:
            raise E2EError(f"/api/scans не вернул снимков: HTTP {status}: {data}")
        log(f"Снимок скана сохранён в БД (всего в /api/scans: {data.get('total')})")

        log("Все шаги цепочки выполнены успешно")
    except Exception as exc:
        failed = True
        log(f"СБОЙ: {exc}")
        if server is not None:
            log(f"Хвост server.log:\n{tail_file(server_log_file)}")
            log(f"Хвост server-out.log:\n{tail_file(server_log)}")
        if enroll is not None:
            log(f"Хвост agent-enroll.log:\n{tail_file(agent_enroll_log)}")
    finally:
        if server is not None:
            try:
                rc = stop_server(server, server_log_file)
                log(f"Сервер остановлен (код {rc})")
                if rc != 0:
                    failed = True
            except Exception as exc:  # pragma: no cover — страховка очистки
                log(f"Ошибка остановки сервера: {exc}")
                failed = True
        if enroll is not None and enroll.poll() is None:
            enroll.kill()
            enroll.wait(timeout=15)

    if failed:
        # Токен агента не оставляем в каталоге диагностики (артефакт CI).
        if state_file:
            try:
                Path(state_file).unlink(missing_ok=True)
            except OSError:
                pass
        log(f"Рабочий каталог сохранён для диагностики: {workdir}")
        return 1
    if keep:
        log(f"Каталог сохранён (--keep): {workdir}")
    else:
        shutil.rmtree(workdir, ignore_errors=True)
    log("E2E OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
