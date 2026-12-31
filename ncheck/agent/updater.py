#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Обновления агентов с сервера, pull-модель (направление 6.3).

Жизненный цикл обновления Windows-службы «NetworkCheck Agent»:

1. Агент каждый цикл получает конфигурацию с сервера
   (GET /api/v1/agents/config). Если в ней есть целевая сборка
   (``build``) строго новее локальной версии и ``auto_update`` включён,
   строится план обновления (``plan_update``).
2. Архив скачивается в staging-каталог, контрольная сумма SHA256 сверяется
   со значением с сервера, архив распаковывается в ``updates/pending/<версия>/``
   (с защитой от zip-slip), пишется манифест (``stage_update``).
3. Подмену файлов работающей службы выполняет внешний процесс: скрипт
   PowerShell (``UPDATE_HELPER_PS1``) останавливает службу, ждёт её
   останова, переносит каталог установки в ``updates/previous/`` (откат),
   копирует подготовленную сборку на её место и запускает службу обратно.
   Результат — JSON-маркер ``updates/results/pending.json``.
4. На следующем цикле агент отправляет результат на сервер
   (POST /api/v1/agents/update-status) и удаляет маркер
   (``flush_update_result``).

Вне службы Windows (ручной запуск, Linux/macOS) автоматическая подмена не
выполняется: агент лишь сообщает о доступном обновлении, а применение —
на стороне администратора. Все файловые операции ограничены каталогом
обновлений и каталогом установки агента; неудачная подмена откатывается
скриптом самостоятельно. Повторные попытки одной версии throttled кулдауном
(``ATTEMPT_COOLDOWN_SECONDS``). Откат к предыдущей версии —
``rollback_update`` (CLI ``ncheck-agent update rollback``).
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from ncheck import __version__
from ncheck.agent.tls import tls_request_options

logger = logging.getLogger(__name__)

# Id службы WinSW (направление 6.1): именно её helper останавливает и
# запускает при подмене файлов.
SERVICE_NAME = "ncheck-agent"

# Допустимые статусы результата обновления (совпадают со значениями
# POST /api/v1/agents/update-status на сервере).
RESULT_STATUSES = ("applied", "failed", "rolled_back", "skipped")

# Пауза между попытками подготовки одной и той же версии (секунды):
# защита от storms скачиваний при повторяющихся сбоях.
ATTEMPT_COOLDOWN_SECONDS = 3600

_DOWNLOAD_CHUNK = 64 * 1024

_STAGING_DIRNAME = "staging"
_PENDING_DIRNAME = "pending"
_PREVIOUS_DIRNAME = "previous"
_RESULTS_DIRNAME = "results"
_STATE_FILENAME = "update-state.json"


class UpdateStageError(RuntimeError):
    """Ошибка скачивания/проверки/распаковки сборки обновления."""


# ---------------------------------------------------------------------------
# Скрипт helper'а: подмена файлов остановленной службы.
# Единственный источник текста — эта константа; файл перезаписывается в
# каталоге обновлений перед каждым запуском.
# ---------------------------------------------------------------------------
UPDATE_HELPER_PS1 = r'''# Утилита подмены файлов службы агента NetworkCheck (направление 6.3).
# Файл создаётся модулем ncheck/agent/updater.py и перезаписывается при
# каждом запуске; запуск только через updater.build_helper_command:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File update.ps1 ...
param(
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [Parameter(Mandatory = $true)][string]$StagedDir,
    [string]$ServiceName = "",
    [int]$WaitPid = 0,
    [string]$OldVersion = "",
    [string]$PreviousRoot = "",
    [string]$ResultFile = ""
)

$ErrorActionPreference = "Stop"
$result = [ordered]@{
    status      = "failed"
    detail      = ""
    old_version = $OldVersion
    version     = ""
    finished_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

function Write-Result {
    param([hashtable]$R)
    if ($ResultFile) {
        $dir = Split-Path -Parent $ResultFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        $json = $R | ConvertTo-Json -Compress
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($ResultFile, $json, $utf8NoBom)
    }
}

try {
    if (-not (Test-Path -LiteralPath $InstallDir)) {
        throw "Каталог установки не найден: $InstallDir"
    }
    if (-not (Test-Path -LiteralPath $StagedDir)) {
        throw "Подготовленная сборка не найдена: $StagedDir"
    }

    # 1. Остановить службу (или дождаться останова родительского процесса).
    $svc = $null
    if ($ServiceName) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($null -eq $svc) { throw "Служба не найдена: $ServiceName" }
        if ($svc.Status -ne "Stopped") {
            Stop-Service -Name $ServiceName -Force -ErrorAction Stop
            $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(120))
        }
    } elseif ($WaitPid -gt 0) {
        $proc = Get-Process -Id $WaitPid -ErrorAction SilentlyContinue
        if ($null -ne $proc -and -not $proc.WaitForExit(120000)) {
            throw "Процесс $WaitPid не завершился за 120 секунд"
        }
    }

    # 2. Сохранить текущую версию в previous/ и подменить файлы сборкой.
    if (-not $OldVersion) { $OldVersion = "unknown" }
    if ($PreviousRoot -and -not (Test-Path -LiteralPath $PreviousRoot)) {
        New-Item -ItemType Directory -Path $PreviousRoot -Force | Out-Null
    }
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $prevDir = Join-Path $PreviousRoot "$stamp-$OldVersion"
    Move-Item -LiteralPath $InstallDir -Destination $prevDir -ErrorAction Stop
    try {
        Copy-Item -LiteralPath $StagedDir -Destination $InstallDir -Recurse -Force -ErrorAction Stop
    } catch {
        # Новая сборка не скопировалась — вернуть прежнюю версию на место.
        if (Test-Path -LiteralPath $InstallDir) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $prevDir) {
            Move-Item -LiteralPath $prevDir -Destination $InstallDir -ErrorAction SilentlyContinue
        }
        throw "Подмена файлов не удалась: $($_.Exception.Message)"
    }
    $result.version = Split-Path -Leaf $StagedDir

    # 3. Запустить службу обратно (сбой запуска — отдельная ветка отчёта).
    if ($ServiceName -and $svc) {
        try {
            Start-Service -Name $ServiceName -ErrorAction Stop
            $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(60))
        } catch {
            $result.status = "failed"
            $msg = $_.Exception.Message
            $result.detail = "Файлы заменены, но служба не запустилась."
            $result.detail += " Сообщение: $msg. Проверьте службу вручную."
            Write-Result $result
            exit 1
        }
    }
    $result.status = "applied"
    $result.detail = "Сборка $OldVersion -> $($result.version) применена"
    Write-Result $result
    exit 0
} catch {
    $result.detail = $_.Exception.Message
    Write-Result $result
    exit 1
}
'''


# ---------------------------------------------------------------------------
# Каталог обновлений и состояние попыток
# ---------------------------------------------------------------------------
def updates_base_for(state_file):
    """Каталог обновлений рядом с файлом состояния агента.

    Для службы Windows это ``C:\\ProgramData\\NetworkCheck\\updates``
    (файл состояния agent.json туда же перенесён направлением 6.1).
    """
    return str(Path(state_file).expanduser().parent / "updates")


def _utc_now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _read_json(path):
    # utf-8-sig: терпим к BOM (его пишет PowerShell 5.1 при других путях).
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_json_atomic(path, data):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.replace(tmp, path)


def load_update_state(base_dir):
    """Сохранённое состояние логики обновлений (попытки и прочее)."""
    return _read_json(os.path.join(base_dir, _STATE_FILENAME)) or {}


def save_update_state(base_dir, **fields):
    state = load_update_state(base_dir)
    state.update(fields)
    _write_json_atomic(os.path.join(base_dir, _STATE_FILENAME), state)
    return state


def pending_versions(base_dir):
    """Версии, уже подготовленные в updates/pending/ (ожидают применения)."""
    root = os.path.join(base_dir, _PENDING_DIRNAME)
    try:
        return sorted(
            name for name in os.listdir(root)
            if os.path.isdir(os.path.join(root, name))
        )
    except OSError:
        return []


def list_backups(base_dir):
    """Имена резервных копий предыдущих версий (updates/previous/)."""
    root = os.path.join(base_dir, _PREVIOUS_DIRNAME)
    try:
        return sorted(
            name for name in os.listdir(root)
            if os.path.isdir(os.path.join(root, name))
        )
    except OSError:
        return []


def latest_backup(base_dir):
    """Последняя резервная копия (для отката) или None."""
    names = list_backups(base_dir)
    if not names:
        return None
    return os.path.join(base_dir, _PREVIOUS_DIRNAME, names[-1])


# ---------------------------------------------------------------------------
# План обновления: сравнение версий и решения
# ---------------------------------------------------------------------------
def parse_version(value):
    """Версия в кортеж целых для сравнения; None при неверном формате."""
    text = str(value or "").strip()
    if not text:
        return None
    parts = []
    for chunk in text.split("."):
        # isdigit() истинна и для «²»/«１», а int() принимает только
        # ASCII-цифры — требуем ASCII, иначе ValueError (фаззинг 3.5).
        if not chunk.isascii() or not chunk.isdigit():
            return None
        parts.append(int(chunk))
    return tuple(parts) if parts else None


def plan_update(config, current_version=None, pending_dirs=(),
                last_attempt=None, force=False):
    """Решение об автоматическом обновлении; словарь задачи или None.

    Требуется одновременно: блок ``build`` в конфигурации сервера с
    версией и SHA256, версия сборки строго новее локальной, ``auto_update``
    не выключен настройкой сервера, этой версии ещё нет в pending и
    прошлая попытка (если была) старше кулдауна. Сравнение версий только
    числовое: «2.2.1» > «2.2.0»; нестандартные форматы игнорируются.

    ``force=True`` (push-триггер клиент-администратора, направление
    6.4 фаза 2): пропускает сравнение версий, кулдаун и настройку
    ``auto_update`` — администратор явно попросил обновиться до
    целевой сборки сейчас; проверки наличия блока build и уже
    подготовленной версии в pending сохраняются.
    """
    if not isinstance(config, dict):
        return None
    force = bool(force)
    if force:
        logger.info(
            "Push-триггер с сервера: подготовка обновления вне зависимости "
            "от настройки auto_update и сравнения версий"
        )
    elif not config.get("auto_update", True):
        logger.debug("Автообновление выключено настройкой сервера")
        return None
    build = config.get("build")
    if not isinstance(build, dict):
        return None
    version = str(build.get("version") or "").strip()
    sha256 = str(build.get("sha256") or "").strip().lower()
    if not version or not sha256:
        logger.warning(
            "Целевая сборка без версии или SHA256 — автообновление "
            "пропущено: %r", build,
        )
        return None
    if not force:
        local = parse_version(
            current_version if current_version is not None else __version__
        )
        target = parse_version(version)
        if local is None or target is None:
            logger.warning(
                "Нельзя сравнить версии (локальная=%r, сборка=%r) — "
                "автообновление пропущено", current_version, version,
            )
            return None
        if target <= local:
            logger.debug(
                "Локальная версия %s не ниже целевой %s — обновление не нужно",
                current_version, version,
            )
            return None
    if version in set(pending_dirs):
        logger.info(
            "Сборка %s уже подготовлена — ожидание применения службой",
            version,
        )
        return None
    attempt = last_attempt if isinstance(last_attempt, dict) else {}
    if not force and attempt.get("version") == version:
        try:
            elapsed = time.time() - float(attempt.get("at") or 0)
        except (TypeError, ValueError):
            elapsed = ATTEMPT_COOLDOWN_SECONDS
        if elapsed < ATTEMPT_COOLDOWN_SECONDS:
            logger.debug(
                "Повторная попытка обновления %s раньше кулдауна (%.0f с) — "
                "пропуск", version, elapsed,
            )
            return None
    size_raw = build.get("size_bytes")
    try:
        size_bytes = int(size_raw) if size_raw else 0
    except (TypeError, ValueError):
        size_bytes = 0
    return {
        "version": version,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "url": str(build.get("download") or ""),
    }


# ---------------------------------------------------------------------------
# Скачивание, проверка суммы и распаковка (staging)
# ---------------------------------------------------------------------------
def _default_getter(url, **kwargs):
    import requests

    return requests.get(url, **kwargs)


def _cleanup_partial(staging_dir, pending_dir, manifest_path):
    shutil.rmtree(staging_dir, ignore_errors=True)
    shutil.rmtree(pending_dir, ignore_errors=True)
    try:
        os.remove(manifest_path)
    except OSError:
        pass


def _safe_member_names(archive):
    """Элементы архива с проверкой имён (защита от zip-slip и абсолютных
    путей Windows): запрещены ``..``, ведущий ``/`` и диск (``C:``)."""
    infos = []
    for info in archive.infolist():
        name = info.filename.replace("\\", "/")
        segments = name.split("/")
        if (name.startswith("/") or ".." in segments
                or ":" in segments[0]):
            raise ValueError(
                f"Небезопасный путь в архиве обновления: {info.filename!r}"
            )
        infos.append(info)
    return infos


def extract_archive(archive_path, dest_dir):
    """Распаковка архива в ``dest_dir`` с проверкой имён; число файлов."""
    os.makedirs(dest_dir, exist_ok=True)
    base = os.path.abspath(dest_dir)
    count = 0
    with zipfile.ZipFile(archive_path) as archive:
        for info in _safe_member_names(archive):
            target = os.path.normpath(os.path.join(base, info.filename))
            if target != base and not target.startswith(base + os.sep):
                raise ValueError(  # pragma: no cover — защита многослойная
                    f"Элемент архива вне каталога распаковки: "
                    f"{info.filename!r}"
                )
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            parent = os.path.dirname(target)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with archive.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, _DOWNLOAD_CHUNK)
            count += 1
    return count


def stage_update(task, base_dir, getter=None, headers=None, timeout=60,
                 tls=None):
    """Скачивает сборку, проверяет SHA256/размер, распаковывает в pending.

    ``getter`` — функция скачивания, совместимая с ``requests.get``
    (принимает url, headers, stream, timeout; возвращает ответ с
    ``iter_content``/``status_code``/``close``); внедряется в тестах.
    ``tls`` — дополнительные TLS-параметры запроса (``verify``/``cert``
    из состояния агента, mTLS п. 4.2), чтобы скачивание сборки ходило
    к серверу с теми же настройками, что и отчёты.
    Возвращает манифест (также сохранён в ``pending/<версия>.manifest.json``).
    При любой ошибке незавершённые данные удаляются, бросается
    ``UpdateStageError``.
    """
    getter = getter or _default_getter
    version = str(task.get("version") or "")
    url = str(task.get("url") or "")
    if not url:
        raise UpdateStageError("В задаче обновления нет URL скачивания")
    staging_dir = os.path.join(base_dir, _STAGING_DIRNAME, version)
    pending_dir = os.path.join(base_dir, _PENDING_DIRNAME, version)
    manifest_path = os.path.join(
        base_dir, _PENDING_DIRNAME, f"{version}.manifest.json"
    )
    archive_path = os.path.join(staging_dir, "build.zip")
    os.makedirs(staging_dir, exist_ok=True)
    expected_sha = str(task.get("sha256") or "").lower()
    expected_size = int(task.get("size_bytes") or 0)
    logger.info("Скачивание сборки %s: %s", version, url)
    digest = hashlib.sha256()
    size = 0
    try:
        response = getter(
            url, headers=headers, stream=True, timeout=timeout,
            **(tls or {}),
        )
        try:
            code = getattr(response, "status_code", 200)
            if code != 200:
                raise UpdateStageError(
                    f"Сервер вернул HTTP {code} при скачивании сборки"
                )
            with open(archive_path, "wb") as fh:
                for chunk in response.iter_content(_DOWNLOAD_CHUNK):
                    if chunk:
                        fh.write(chunk)
                        size += len(chunk)
                        digest.update(chunk)
        finally:
            closer = getattr(response, "close", None)
            if callable(closer):
                closer()
    except UpdateStageError:
        _cleanup_partial(staging_dir, pending_dir, manifest_path)
        raise
    except Exception as exc:
        _cleanup_partial(staging_dir, pending_dir, manifest_path)
        raise UpdateStageError(
            f"Не удалось скачать сборку {version}: {exc}"
        ) from exc
    got_sha = digest.hexdigest()
    if got_sha != expected_sha:
        _cleanup_partial(staging_dir, pending_dir, manifest_path)
        raise UpdateStageError(
            f"Контрольная сумма сборки {version} не совпала: ожидалось "
            f"{expected_sha}, получено {got_sha}"
        )
    if expected_size and size != expected_size:
        _cleanup_partial(staging_dir, pending_dir, manifest_path)
        raise UpdateStageError(
            f"Размер сборки {version} не совпал: ожидалось {expected_size}, "
            f"получено {size}"
        )
    try:
        files = extract_archive(archive_path, pending_dir)
    except (ValueError, zipfile.BadZipFile, OSError) as exc:
        _cleanup_partial(staging_dir, pending_dir, manifest_path)
        raise UpdateStageError(
            f"Архив сборки {version} повреждён или небезопасен: {exc}"
        ) from exc
    manifest = {
        "version": version,
        "sha256": got_sha,
        "size_bytes": size,
        "files": files,
        "staged_at": _utc_now_iso(),
        "source_url": url,
    }
    _write_json_atomic(manifest_path, manifest)
    try:
        os.remove(archive_path)
    except OSError as exc:
        logger.debug("Архив сборки не удалён после распаковки: %s", exc)
    shutil.rmtree(staging_dir, ignore_errors=True)
    logger.info(
        "Сборка %s подготовлена: %d файлов, sha256 ок, каталог %s",
        version, files, pending_dir,
    )
    return manifest


# ---------------------------------------------------------------------------
# Helper: запуск подмены файлов остановленной службы
# ---------------------------------------------------------------------------
def helper_script_path(base_dir):
    return os.path.join(base_dir, "helper", "update.ps1")


def write_helper_script(base_dir):
    """Записывает актуальный текст helper-скрипта (CRLF для Windows)."""
    path = helper_script_path(base_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
        fh.write(UPDATE_HELPER_PS1)
    return path


def build_helper_command(base_dir, install_dir, staged_dir, old_version,
                         service_name=SERVICE_NAME, wait_pid=None):
    """Аргументы запуска helper'а powershell для подмены файлов службы."""
    script = write_helper_script(base_dir)
    cmd = [
        "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", script,
        "-InstallDir", str(install_dir),
        "-StagedDir", str(staged_dir),
        "-OldVersion", str(old_version or ""),
        "-PreviousRoot", os.path.join(base_dir, _PREVIOUS_DIRNAME),
        "-ResultFile", os.path.join(
            base_dir, _RESULTS_DIRNAME, "pending.json"
        ),
    ]
    if service_name:
        cmd += ["-ServiceName", str(service_name)]
    if wait_pid:
        cmd += ["-WaitPid", str(int(wait_pid))]
    return cmd


def auto_update_supported():
    """Автоподмена возможна только в службе Windows (WinSW, направление 6.1)."""
    return sys.platform == "win32"


def install_directory():
    """Каталог установки агента; пусто, если агент запущен не из exe."""
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve().parent)
    return ""


def spawn_helper(cmd):
    """Запускает helper detached: родитель завершится вместе со службой."""
    flags = 0
    if os.name == "nt":
        flags = (subprocess.DETACHED_PROCESS  # pragma: no cover — Windows
                 | subprocess.CREATE_NEW_PROCESS_GROUP)
    devnull = subprocess.DEVNULL
    proc = subprocess.Popen(
        cmd, stdin=devnull, stdout=devnull, stderr=devnull,
        close_fds=True, creationflags=flags,
    )
    logger.info("Helper обновления запущен: PID=%d", proc.pid)
    return proc.pid


# ---------------------------------------------------------------------------
# Маркер результата и его отправка на сервер
# ---------------------------------------------------------------------------
def result_path(base_dir):
    return os.path.join(base_dir, _RESULTS_DIRNAME, "pending.json")


def read_pending_result(base_dir):
    """Маркер результата helper'а или None; битый маркер очищается."""
    path = result_path(base_dir)
    data = _read_json(path)
    if data is None:
        return None
    if str(data.get("status") or "") not in RESULT_STATUSES:
        logger.warning(
            "Некорректный маркер результата обновления очищен: %r", data
        )
        clear_pending_result(base_dir)
        return None
    return data


def clear_pending_result(base_dir):
    try:
        os.remove(result_path(base_dir))
        return True
    except OSError:
        return False


def _default_poster(url, **kwargs):
    import requests

    return requests.post(url, **kwargs)


def flush_update_result(state, state_file, poster=None):
    """Отправляет результат helper'а на сервер и удаляет маркер.

    Вызывается каждый цикл агента. При сетевой ошибке маркер сохраняется —
    статус будет повторён в следующем цикле. Возвращает отправленный
    payload или None.
    """
    base_dir = updates_base_for(state_file)
    data = read_pending_result(base_dir)
    if data is None:
        return None
    payload = {
        "status": str(data.get("status") or ""),
        "detail": str(data.get("detail") or "")[:512],
    }
    poster = poster or _default_poster
    url = str(state["server_url"]).rstrip("/") + "/api/v1/agents/update-status"
    headers = {
        "Authorization": f"Bearer {state['agent_token']}",
        "User-Agent": f"NetworkCheck-Agent/{__version__}",
    }
    logger.debug("Отправка статуса обновления: %s", payload)
    try:
        response = poster(url, json=payload, headers=headers, timeout=15,
                          **tls_request_options(state))
    except Exception as exc:
        logger.warning(
            "Не удалось отправить статус обновления на сервер (повторим "
            "в следующем цикле): %s", exc,
        )
        return None
    clear_pending_result(base_dir)
    code = getattr(response, "status_code", 0)
    if code == 200:
        logger.info("Статус обновления отправлен: %s", payload["status"])
        return payload
    logger.warning("Сервер отклонил статус обновления: HTTP %s", code)
    return None


# ---------------------------------------------------------------------------
# Оркестрация в цикле агента и откат
# ---------------------------------------------------------------------------
def process_server_update(config, state, state_file, base_dir=None,
                          getter=None, poster=None, spawner=None,
                          current_version=None):
    """Проверяет конфигурацию сервера и готовит обновление при необходимости.

    Вызывается из цикла агента (client.run_agent) каждый цикл при наличии
    конфигурации. Никогда не бросает исключений: ошибка подготовки — запись
    в журнал; попытка фиксируется в update-state.json (кулдаун защищает от
    повторных скачиваний при сбоях). Возвращает манифест подготовленной
    сборки или None.
    """
    base = base_dir or updates_base_for(state_file)
    try:
        version_now = str(current_version or __version__)
        task = plan_update(
            config,
            current_version=version_now,
            pending_dirs=pending_versions(base),
            last_attempt=load_update_state(base).get("last_attempt"),
            force=bool(config.get("force_update"))
            if isinstance(config, dict) else False,
        )
        if task is None:
            return None
        url = str(state["server_url"]).rstrip("/") + task["url"]
        task["url"] = url
        headers = {
            "Authorization": f"Bearer {state['agent_token']}",
            "User-Agent": f"NetworkCheck-Agent/{version_now}",
        }
        # Attempt фиксируется ДО скачивания: сбой сети не приведёт к
        # штурму сервера каждые несколько секунд.
        save_update_state(
            base,
            last_attempt={"version": task["version"], "at": time.time()},
        )
        try:
            manifest = stage_update(
                task, base, getter=getter, headers=headers,
                tls=tls_request_options(state),
            )
        except UpdateStageError as exc:
            logger.error(
                "Подготовка обновления %s не удалась: %s",
                task["version"], exc,
            )
            return None
        pending_dir = os.path.join(base, _PENDING_DIRNAME, task["version"])
        install_dir = install_directory()
        if not auto_update_supported() or not install_dir:
            logger.warning(
                "Доступно обновление до %s, но автоподмена невозможна "
                "(нужна служба Windows): подготовленный каталог — %s; "
                "примените обновление вручную", task["version"], pending_dir,
            )
            return manifest
        spawner = spawner or spawn_helper
        cmd = build_helper_command(
            base, install_dir, pending_dir, version_now,
            wait_pid=os.getpid(),
        )
        pid = spawner(cmd)
        logger.info(
            "Обновление до %s запланировано: helper PID=%s",
            task["version"], pid,
        )
        return manifest
    except Exception as exc:  # страховка: цикл отчётов рвать нельзя
        logger.warning("Сбой логики обновления агента: %s", exc)
        return None


def rollback_update(state, state_file, base_dir=None, runner=None):
    """Откат к предыдущей версии из updates/previous/ (синхронно).

    Helper останавливает службу, заменяет файлы резервной копией и
    запускает службу обратно; результат будет отправлен на сервер агентом
    в следующем цикле. Требует Windows-службу и права администратора.
    Возвращает ``(ok, сообщение)``.
    """
    base = base_dir or updates_base_for(state_file)
    backup = latest_backup(base)
    if backup is None:
        return False, "Резервная копия предыдущей версии не найдена"
    install_dir = install_directory()
    if not install_dir:
        return False, (
            "Каталог установки не определён: откат доступен при запуске "
            "из установленного агента (служба Windows)"
        )
    cmd = build_helper_command(base, install_dir, backup, "")
    runner = runner or subprocess.run
    logger.info("Откат к резервной копии: %s", backup)
    try:
        completed = runner(cmd)
    except OSError as exc:
        return False, f"Не удалось запустить helper отката: {exc}"
    rc = getattr(completed, "returncode", None)
    result = read_pending_result(base)
    detail = str((result or {}).get("detail") or "")
    if rc == 0:
        return True, detail or "Предыдущая версия восстановлена"
    return False, (
        f"Helper отката завершился с кодом {rc}"
        + (f": {detail}" if detail else "")
    )
