#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Синхронизация сборок агентов из репозитория (план v2.4.x, п. 4.5).

Дополнительный источник сборок ``agent_builds`` — GitHub Releases
репозитория из ``agent-updates.source_repo``: asset-ы агентов
``ncheck-agent-win64-*.zip`` скачиваются, получают SHA256 и
регистрируются в БД (дедупликация по версии; ``is_target=0`` —
promote остаётся ручной операцией, чтобы не ломать контур отката).

Pull-модель агентов не меняется: агент по-прежнему получает целевую
сборку от сервера (``GET /api/v1/agents/config`` + builds/download);
синхронизация — только способ регистрации сборки на сервере.

Сетевой слой инъектируем: все запросы идут через объект ``session``
с методом ``get`` (по умолчанию — ``requests.Session``), поэтому
тестируются на мок-ответах без сети.
"""

import logging
import os
import re
import tempfile

import requests

from ncheck.server import store

logger = logging.getLogger(__name__)

__all__ = [
    "AGENT_ASSET_PREFIX",
    "GitHubSyncError",
    "get_token",
    "fetch_releases",
    "agent_assets",
    "release_version",
    "download_asset",
    "sync_builds",
]

#: Префикс имени asset-а сборки агента (см. release-workflow).
AGENT_ASSET_PREFIX = "ncheck-agent-win64-"

#: Формат репозитория «owner/name».
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

_GITHUB_API = "https://api.github.com"


class GitHubSyncError(RuntimeError):
    """Ошибка GitHub API (токен, сеть, ответ сервера, репозиторий)."""


def get_token(token_env=""):
    """GitHub-токен из переменной окружения с именем ``token_env``.

    Пустое ``token_env`` или неустановленная/пустая переменная —
    анонимный запрос (публичные репозитории). Сам токен никогда не
    читается из конфигурации — только по имени переменной.
    """
    name = str(token_env or "").strip()
    if not name:
        return ""
    return str(os.environ.get(name, "") or "").strip()


def _headers(token=""):
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ncheck-build-sync",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _session(session):
    return session if session is not None else requests.Session()


def _error_text(response):
    """Короткое описание плохого ответа для логов и ошибок."""
    try:
        body = (response.text or "")[:200]
    except Exception:  # pragma: no cover — транспорт уже упал
        body = ""
    return body.strip() or f"HTTP {response.status_code}"


def fetch_releases(repo, token="", session=None, timeout=30.0,
                   per_page=30):
    """Список релизов репозитория (новые сверху).

    ``repo`` — «owner/name». При ответе не-200 или сетевом сбое
    поднимается :class:`GitHubSyncError`; 401/403 подсказывают про
    токен. Возвращает список словарей-релизов GitHub API.
    """
    url = f"{_GITHUB_API}/repos/{repo}/releases"
    try:
        response = _session(session).get(
            url, params={"per_page": int(per_page)},
            headers=_headers(token), timeout=timeout,
        )
    except requests.RequestException as exc:
        raise GitHubSyncError(
            f"Сетевая ошибка при обращении к GitHub: {exc}"
        ) from exc
    if response.status_code in (401, 403):
        raise GitHubSyncError(
            f"GitHub отклонил запрос ({response.status_code}): проверьте "
            "токен (agent-updates.token_env) и доступность репозитория"
        )
    if response.status_code == 404:
        raise GitHubSyncError(f"Репозиторий или релизы не найдены: {repo}")
    if response.status_code != 200:
        raise GitHubSyncError(
            f"GitHub вернул HTTP {response.status_code}: "
            f"{_error_text(response)}"
        )
    try:
        payload = response.json()
    except ValueError as exc:
        raise GitHubSyncError("GitHub вернул не-JSON ответ") from exc
    if not isinstance(payload, list):
        raise GitHubSyncError("GitHub вернул неожиданный формат релизов")
    return payload


def agent_assets(release):
    """Asset-ы агента релиза: имя начинается с префикса и .zip."""
    result = []
    for asset in release.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "")
        if name.startswith(AGENT_ASSET_PREFIX) and name.endswith(".zip"):
            result.append(asset)
    return result


def release_version(release):
    """Версия из тега релиза: Leading «v» отбрасывается.

    Пустой/некорректный тег — пустая строка (asset будет пропущен
    с ошибкой при синхронизации).
    """
    tag = str(release.get("tag_name") or "").strip()
    if tag[:1] in ("v", "V"):
        tag = tag[1:]
    return tag


def download_asset(asset, dest_path, token="", session=None, timeout=120.0):
    """Скачивает asset в ``dest_path``; при сбое — GitHubSyncError."""
    url = str(asset.get("browser_download_url") or "")
    if not url:
        raise GitHubSyncError("У asset нет browser_download_url")
    try:
        response = _session(session).get(
            url, headers=_headers(token), timeout=timeout, stream=True,
        )
    except requests.RequestException as exc:
        raise GitHubSyncError(
            f"Ошибка скачивания {url}: {exc}"
        ) from exc
    if response.status_code != 200:
        raise GitHubSyncError(
            f"Ошибка скачивания {url}: HTTP {response.status_code}"
        )
    try:
        with open(dest_path, "wb") as fh:
            for chunk in response.iter_content(chunk_size=256 * 1024):
                if chunk:
                    fh.write(chunk)
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()
    return dest_path


def sync_builds(conn, db_path, repo, token="", session=None,
                max_releases=20):
    """Синхронизирует сборки агентов из GitHub Releases в ``agent_builds``.

    Возвращает словарь ``{found, registered, skipped, errors}``:
    ``found`` — найдено asset-ов агента в свежих релизах,
    ``registered`` — новых сборок зарегистрировано, ``skipped`` —
    версии уже есть на сервере, ``errors`` — строки с описанием проблем
    (битый zip, некорректная версия). Сетевые/токен-ошибки поднимаются
    как :class:`GitHubSyncError`. Битый zip не создаёт запись:
    проверку архива и дедупликацию выполняет
    :func:`store.add_agent_build`.
    """
    repo = str(repo or "").strip()
    if not _REPO_RE.match(repo):
        raise ValueError(
            f"Некорректный формат репозитория (ожидается «owner/name»): "
            f"{repo!r}"
        )
    releases = fetch_releases(repo, token=token, session=session)
    existing = {row["version"] for row in store.list_agent_builds(conn)}
    found = registered = skipped = 0
    errors = []
    for release in releases[:max(0, int(max_releases))]:
        if not isinstance(release, dict) or release.get("draft"):
            continue
        assets = agent_assets(release)
        if not assets:
            continue
        version = release_version(release)
        found += len(assets)
        for asset in assets:
            if not version:
                errors.append(
                    f"{asset.get('name')}: у релиза нет корректного тега"
                )
                continue
            if version in existing:
                skipped += 1
                continue
            tmp_dir = tempfile.mkdtemp(prefix="ncheck-sync-")
            tmp_path = os.path.join(
                tmp_dir, str(asset.get("name") or "build.zip")
            )
            try:
                download_asset(asset, tmp_path, token=token,
                               session=session)
                build = store.add_agent_build(
                    conn, db_path, tmp_path, version,
                    notes=f"sync: {release.get('tag_name') or version}",
                    actor="build-sync",
                )
            except (ValueError, OSError, GitHubSyncError) as exc:
                errors.append(f"{version}: {exc}")
                continue
            finally:
                try:
                    os.remove(tmp_path)
                    os.rmdir(tmp_dir)
                except OSError:
                    pass
            existing.add(build["version"])
            registered += 1
            logger.info(
                "Сборка синхронизирована из репозитория: версия=%s, id=%d",
                version, build["id"],
            )
    return {
        "found": found,
        "registered": registered,
        "skipped": skipped,
        "errors": errors,
    }
