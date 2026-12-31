#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Flask-приложение: API агентов, чтение базы и веб-дашборд."""

import json
import logging
import os
import secrets
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, Response, g, jsonify, request, send_file

from ncheck import (
    __version__,
    assets as assets_mod,
    db,
    freeips,
    metrics,
    reports,
    retention,
    topology as topology_mod,
)
from ncheck.agent_schema import ReportValidationError
from ncheck import settings
from ncheck.server import auth, build_sync, notifications, store
from ncheck.server.ratelimit import SlidingWindowLimiter
from ncheck.server.session import (
    SESSION_COOKIE_NAME,
    LoginFailureGuard,
    SessionStore,
)


logger = logging.getLogger(__name__)
_DASHBOARD_FILE = Path(__file__).resolve().parent.parent / "web" / "dashboard.html"

# Порог «медленного» запроса: дольше — INFO вместо DEBUG (журнал аномалий).
_SLOW_REQUEST_SECONDS = 1.0

# Этап 4.1 (R26): пути API без аутентификации. Дашборд-страница (/)
# остаётся публичной оболочкой — данные она берёт из защищённых /api/*.
# Пути агентов (/api/v1/agents/*) аутентифицируются собственными
# токенами агентов (enroll/report), ключи RBAC к ним не относятся.
# Пункт 4.8: /api/login аутентифицируется сам (API-ключ в теле
# запроса), /api/session и /api/logout идемпотентны и без ключа
# (отвечают «не аутентифицирован», а не 401).
PUBLIC_API_PATHS = frozenset({
    "/api/health",
    "/api/login",
    "/api/logout",
    "/api/session",
})
AGENT_API_PREFIX = "/api/v1/agents/"

# Минимальная роль для префиксов путей (иначе — viewer). Экспорт,
# журнал аудита и управление токенами регистрации — самые
# «чувствительные» операции.
ROLE_BY_PATH_PREFIX = (
    ("/api/admin/", "admin"),
    ("/api/audit", "admin"),
    ("/api/notifications", "operator"),
    ("/api/reports/", "operator"),
    ("/api/export/", "operator"),
    ("/api/scans/compare/export", "operator"),
)


def _error(message, status):
    return jsonify({"ok": False, "error": message}), status


def _bearer_token():
    header = request.headers.get("Authorization", "")
    parts = header.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def _month_arg(name):
    """Необязательный query-параметр месяца «YYYY-MM» (п. 3.4).

    Пустое/отсутствующее значение — None; некорректное — ValueError
    (вызывающий отдаёт 400).
    """
    raw = (request.args.get(name) or "").strip()
    if not raw:
        return None
    if not retention.MONTH_RE.match(raw):
        raise ValueError(
            f"{name} должен быть в формате YYYY-MM (например, 2026-01)")
    return raw


def _time_arg(name, end_of_day=False):
    """Необязательный query-параметр метки времени ``from``/``to`` (п. 1.2).

    Пустое/отсутствующее значение — None; некорректная ISO-строка —
    ValueError (вызывающий отдаёт 400). Значение нормализуется к UTC ISO
    (``+00:00``) — формату, в котором метки хранятся в базе.
    ``end_of_day=True`` (для ``to``): дата без времени (``YYYY-MM-DD``)
    означает конец этого дня, а не его начало.
    """
    raw = (request.args.get(name) or "").strip()
    if not raw:
        return None
    value = store.parse_time(raw)
    if end_of_day and len(raw) == 10:
        value = value + timedelta(days=1) - timedelta(seconds=1)
    return store.iso_utc(value)


# Раздельные порты (подготовка направления 6.4): контур агентов может
# слушать отдельный порт (server.agents_port). WSGI-обёртка пропускает
# через свой слушатель только эндпоинты агентов; прочее — 404 JSON.
# Контуры аутентификации и так независимы (токены agnt_ против API-
# ключей), но раздельный порт позволяет открывать фаервол по сегментам.
AGENT_PATH_PREFIX = "/api/v1/agents/"


class AgentsOnlyWSGI:
    """Пропускает только пути с префиксом ``AGENT_PATH_PREFIX``."""

    def __init__(self, application):
        self._application = application

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO") or ""
        if not path.startswith(AGENT_PATH_PREFIX):
            body = json.dumps(
                {"error": "Эндпоинт недоступен на агентском порте"},
                ensure_ascii=False,
            ).encode("utf-8")
            start_response("404 Not Found", [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ])
            return [body]
        return self._application(environ, start_response)


def make_agents_only_app(application):
    """Заворачивает WSGI-приложение фильтром агентского порта."""
    return AgentsOnlyWSGI(application)


def create_app(db_path=None, stale_after_seconds=None,
               history_limit=None, dashboard_path=None,
               auth_required=None, rate_limit_enabled=None,
               api_rate_limit_per_minute=None, enroll_attempts=None,
               enroll_window_minutes=None, agent_token_ttl_days=None,
               enroll_request_ttl_hours=None, include_dashboard=None,
               agent_report_interval_seconds=None,
               session_ttl_hours=None,
               scan_dispatch_enabled=None,
               scan_dispatch_claim_ttl_seconds=None):
    """Создаёт приложение. Для тестов можно передать временный путь БД.

    ``auth_required`` — обязательна ли аутентификация /api/* ключами RBAC
    (этап 4.1). None — брать из конфигурации ``server.auth_required``.
    Параметры rate-limit, ``agent_token_ttl_days`` (этап 4.2),
    ``enroll_request_ttl_hours`` (срок жизни заявки на регистрацию) и
    ``session_ttl_hours`` (срок жизни серверной сессии дашборда,
    пункт 4.8) аналогично берутся из конфигурации ``server.*`` при
    None.
    ``include_dashboard``
    — отдавать ли веб-дашборд («/»); при None берётся из
    ``server.dashboard_enabled`` (False — режим «только API»).
    ``scan_dispatch_enabled`` и ``scan_dispatch_claim_ttl_seconds``
    (пункт 5.1, распределённое сканирование агентами) аналогично
    берутся из конфигурации ``scan_dispatch.*`` при None.
    """
    if stale_after_seconds is None:
        stale_after_seconds = settings.get("server.agent_stale_after_seconds")
    if history_limit is None:
        history_limit = settings.get("server.report_history_limit")
    if auth_required is None:
        auth_required = bool(settings.get("server.auth_required"))
    if rate_limit_enabled is None:
        rate_limit_enabled = bool(settings.get("server.rate_limit_enabled"))
    if api_rate_limit_per_minute is None:
        api_rate_limit_per_minute = settings.get(
            "server.api_rate_limit_per_minute"
        )
    if enroll_attempts is None:
        enroll_attempts = settings.get("server.enroll_attempts")
    if enroll_window_minutes is None:
        enroll_window_minutes = settings.get("server.enroll_window_minutes")
    if agent_token_ttl_days is None:
        agent_token_ttl_days = settings.get("server.agent_token_ttl_days")
    if enroll_request_ttl_hours is None:
        enroll_request_ttl_hours = settings.get(
            "server.enroll_request_ttl_hours"
        )
    if agent_report_interval_seconds is None:
        agent_report_interval_seconds = settings.get(
            "server.agent_report_interval_seconds"
        )
    if session_ttl_hours is None:
        session_ttl_hours = settings.get("server.session_ttl_hours")
    if include_dashboard is None:
        include_dashboard = bool(settings.get("server.dashboard_enabled"))
    if scan_dispatch_enabled is None:
        scan_dispatch_enabled = bool(settings.get("scan_dispatch.enabled"))
    if scan_dispatch_claim_ttl_seconds is None:
        scan_dispatch_claim_ttl_seconds = settings.get(
            "scan_dispatch.claim_ttl_seconds"
        )
    if not include_dashboard:
        logger.info(
            "Веб-дашборд отключён (server.dashboard_enabled=false): "
            "сервер отдаёт только API"
        )
    app = Flask(__name__)
    # 64 МиБ — предел тела запроса: загрузка сборок агента по HTTP
    # (направление 6.4, фаза 2); отчёты и JSON-запросы остаются малыми.
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024
    app.config["JSON_AS_ASCII"] = False

    store_path = str(db_path or settings.get("storage.database"))
    logger.info("Инициализация серверной базы: %s", store_path)
    store.init_server_db(store_path)

    # Retention журнала аудита (этап 4.1): чистим при старте приложения.
    retention_days = settings.get("server.audit_retention_days")
    if retention_days:
        _conn = store.get_server_connection(store_path)
        try:
            auth.prune_audit(_conn, retention_days)
        finally:
            _conn.close()

    # Предупреждение об истечении API-ключей (пункт 4.4): при старте
    # сервера фиксируем события API_KEY_EXPIRING для ключей с TTL в
    # пределах API_KEY_EXPIRY_WARN_DAYS и доставляем накопившиеся
    # уведомления. Ошибка не мешает старту приложения.
    try:
        auth.record_expiring_api_key_events(db_path=store_path)
        notifications.notify_pending_events(store_path)
    except Exception:
        logger.exception(
            "Не удалось проверить срок действия API-ключей при старте"
        )
    dashboard_file = Path(dashboard_path or _DASHBOARD_FILE)

    # Rate limiting (этап 4.2): внутрипроцессный, на IP клиента.
    api_limiter = (
        SlidingWindowLimiter(api_rate_limit_per_minute, 60)
        if rate_limit_enabled else None
    )
    enroll_limiter = (
        SlidingWindowLimiter(
            enroll_attempts, max(1, int(enroll_window_minutes)) * 60
        )
        if rate_limit_enabled else None
    )

    # Серверные сессии дашборда (пункт 4.8): внутрипроцессное
    # хранилище (TTL продлевается по активности) и счётчик неудачных
    # входов /api/login (brute-force защита по IP).
    sessions = SessionStore(ttl_hours=session_ttl_hours)
    login_guard = LoginFailureGuard()
    app.extensions["ncheck_sessions"] = sessions

    def _rate_limited(retry_after):
        """429 с заголовком Retry-After (секунды до освобождения окна)."""
        response = jsonify({
            "ok": False,
            "error": "Слишком много запросов: превышен лимит частоты. "
                     "Повторите позже.",
        })
        response.headers["Retry-After"] = str(int(retry_after))
        return response, 429

    def _set_session_cookie(response, session_id, max_age):
        """Cookie-сессии: httpOnly, SameSite=Lax, Secure при TLS (п. 4.8)."""
        response.set_cookie(
            SESSION_COOKIE_NAME,
            session_id,
            max_age=max_age,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )
        return response

    def _clear_session_cookie(response):
        """Гасит cookie-сессию (logout): пустое значение, max_age=0."""
        response.set_cookie(
            SESSION_COOKIE_NAME,
            "",
            max_age=0,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )
        return response

    def connect():
        return store.get_server_connection(store_path)

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        # Пункт 4.3: Permissions-Policy — дашборду не нужны геолокация,
        # камера/микрофон и FLoC; всё запрещено явно.
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), camera=(), microphone=(), interest-cohort=()",
        )
        # HSTS отправляется только при TLS: браузеры игнорируют его по
        # HTTP, а политика includeSubDomains действует на поддомены.
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        else:
            response.headers.setdefault("Cache-Control", "no-cache")
        # Этап 4.3: строгий CSP без 'unsafe-inline'. Инлайн <style>/<script>
        # дашборда разрешены одноразовым nonce (g.csp_nonce); у API-ответов
        # nonce нет — только 'self'.
        nonce = getattr(g, "csp_nonce", "")
        nonce_part = f" 'nonce-{nonce}'" if nonce else ""
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            f"style-src 'self'{nonce_part}; "
            f"script-src 'self'{nonce_part}; "
            "connect-src 'self'; "
            "img-src 'self' data:; "
            "frame-ancestors 'none'"
        )
        return response

    @app.after_request
    def log_request(response):
        """Журналирует каждый запрос: метод, путь, статус, длительность.

        DEBUG — обычный ход; INFO — медленные запросы; WARNING — 4xx;
        ERROR — 5xx. Аутентифицированный пользователь показывается
        меткой/ролью API-ключа (значения ключей не логируются).
        """
        started = getattr(g, "request_started", None)
        elapsed_ms = ((time.monotonic() - started) * 1000.0
                      if started is not None else -1.0)
        key_row = getattr(g, "api_key", None)
        actor = (key_row["label"] or key_row["role"]) if key_row else ""
        status = response.status_code
        if status >= 500:
            logger.error(
                "Запрос %s %s завершён ошибкой %s за %.1f мс (ключ: %s)",
                request.method, request.path, status, elapsed_ms,
                actor or "—",
            )
        elif status >= 400:
            logger.warning(
                "Запрос %s %s отклонён (%s) за %.1f мс (ключ: %s)",
                request.method, request.path, status, elapsed_ms,
                actor or "—",
            )
        elif elapsed_ms >= _SLOW_REQUEST_SECONDS * 1000.0:
            logger.info(
                "Медленный запрос %s %s -> %s за %.1f мс (ключ: %s)",
                request.method, request.path, status, elapsed_ms,
                actor or "—",
            )
        else:
            logger.debug(
                "Запрос %s %s -> %s за %.1f мс (ключ: %s)",
                request.method, request.path, status, elapsed_ms,
                actor or "—",
            )
        return response

    def _audit(actor, action, details="", ip=""):
        """Запись аудита без падения основного запроса при ошибке БД."""
        conn = connect()
        try:
            auth.record_audit(conn, actor=actor, action=action,
                              details=details, ip=ip)
        except Exception:
            logger.exception("Журнал аудита: не удалось записать %s", action)
        finally:
            conn.close()

    def _min_role_for(path):
        for prefix, role in ROLE_BY_PATH_PREFIX:
            if path.startswith(prefix):
                return role
        return "viewer"

    def _require_role(required):
        """Проверка роли для маршрутов, где мало viewer (ack событий).

        При ``auth_required = false`` пропускает всех (старая модель).
        Возвращает ответ с ошибкой или None.
        """
        if not auth_required:
            return None
        key_row = getattr(g, "api_key", None)
        if key_row is None or not auth.role_at_least(key_row["role"],
                                                     required):
            _audit(
                actor=(key_row["label"] if key_row is not None else "") or "?",
                action="access_denied",
                details=f"{request.method} {request.path} needs {required}",
                ip=request.remote_addr or "",
            )
            return _error(
                f"Недостаточно прав: для запроса нужна роль {required}", 403
            )
        return None

    def _actor_name():
        """Метка текущего API-ключа; без аутентификации — ``local``."""
        key_row = getattr(g, "api_key", None)
        if key_row is not None:
            return key_row["label"] or key_row["role"]
        return "local"

    @app.before_request
    def require_api_key():
        """Аутентификация /api/* API-ключами RBAC (этап 4.1, R26).

        Без ключа или с неизвестным/истёкшим/отозванным — 401; с ключом
        недостаточной роли — 403. Неудачи пишутся в журнал аудита.
        """
        g.request_started = time.monotonic()
        path = request.path
        # Rate limiting (4.2) — до аутентификации: дешёвая защита всей
        # поверхности /api/*, включая саму проверку ключей.
        if (api_limiter is not None and path.startswith("/api/")
                and path not in PUBLIC_API_PATHS):
            allowed, retry_after = api_limiter.allow(
                request.remote_addr or "?"
            )
            if not allowed:
                return _rate_limited(retry_after)
        if not auth_required:
            return None
        if not path.startswith("/api/"):
            return None  # дашборд и статика — публичная оболочка
        if path in PUBLIC_API_PATHS or path.startswith(AGENT_API_PREFIX):
            return None
        remote_ip = request.remote_addr or ""
        token = _bearer_token()
        conn = connect()
        try:
            key_row = auth.authenticate_api_key(conn, token)
            if key_row is None:
                # Пункт 4.8: cookie-сессия дашборда — дополнительный
                # канал аутентификации (заголовочный ключ продолжает
                # работать: обратная совместимость для API-клиентов и
                # скриптов). Сессия хранит только id ключа: отзыв или
                # истечение ключа в БД немедленно делает сессию
                # недействительной.
                session_row = sessions.get(
                    request.cookies.get(SESSION_COOKIE_NAME, "")
                )
                if session_row is not None:
                    key_row = auth.key_row_active(
                        conn, session_row["key_id"]
                    )
                    if key_row is not None:
                        g.session = session_row
                        sessions.touch(session_row)
        finally:
            conn.close()
        if key_row is None:
            _audit(actor=(token or "")[:16], action="auth_failed",
                   details=f"{request.method} {path}", ip=remote_ip)
            logger.warning(
                "Отказ доступа: %s %s с IP %s — ключ отсутствует, "
                "неизвестен или истёк", request.method, path, remote_ip,
            )
            return _error(
                "Требуется аутентификация: укажите выпущенный API-ключ "
                "в заголовке Authorization: Bearer <ключ>", 401
            )
        required = _min_role_for(path)
        if not auth.role_at_least(key_row["role"], required):
            _audit(actor=key_row["label"] or key_row["role"],
                   action="access_denied",
                   details=f"{request.method} {path} needs {required}",
                   ip=remote_ip)
            logger.warning(
                "Отказ RBAC: пользователь «%s» (роль %s) попытался "
                "%s %s с IP %s, нужна роль %s",
                key_row["label"] or key_row["role"], key_row["role"],
                request.method, path, remote_ip, required,
            )
            return _error(
                f"Недостаточно прав: для запроса нужна роль {required}", 403
            )
        g.api_key = key_row
        return None

    @app.get("/")
    def dashboard():
        if not include_dashboard:
            return Response(
                "Веб-дашборд отключён (server.dashboard_enabled = false "
                "или --no-dashboard); доступен только API.",
                status=404, mimetype="text/plain",
            )
        try:
            html = dashboard_file.read_text(encoding="utf-8")
        except OSError:
            logger.exception("Не найден файл дашборда: %s", dashboard_file)
            return Response(
                "Файл веб-дашборда не найден", status=500,
                mimetype="text/plain",
            )
        # Этап 4.3: одноразовый nonce для инлайн-<style>/<script> — CSP
        # без 'unsafe-inline'. Placeholder в шаблоне безвреден при прямом
        # открытии файла и в статических снимках (там CSP нет).
        nonce = secrets.token_urlsafe(16)
        html = html.replace("__CSP_NONCE__", nonce)
        g.csp_nonce = nonce
        return Response(html, mimetype="text/html")

    @app.get("/favicon.ico")
    def favicon():
        if not include_dashboard:
            return Response(status=404)
        return Response(status=204)

    @app.get("/api/health")
    def health():
        return jsonify({
            "ok": True,
            "status": "ok",
            "version": __version__,
            "time": store.iso_utc(store.utc_now()),
        })

    @app.post("/api/login")
    def login():
        """Вход по API-ключу: создаёт серверную сессию (пункт 4.8).

        Тело: ``{"api_key": "nk_..."}``. При успехе — httpOnly-cookie
        сессия и состояние роли/метки; при ошибке — 401. Неудачи
        учитываются счётчиком по IP (LoginFailureGuard): после
        ``LOGIN_MAX_FAILURES`` неудач за окно — 429 с Retry-After.
        Сырой ключ в сессию не сохраняется.
        """
        ip = request.remote_addr or ""
        retry_after = login_guard.blocked(ip)
        if retry_after:
            logger.warning(
                "Превышен лимит неудачных входов /api/login с IP %s: "
                "повтор через ~%s с", ip, retry_after,
            )
            return _rate_limited(retry_after)
        data = request.get_json(silent=True)
        raw_key = str((data or {}).get("api_key") or "")
        conn = connect()
        try:
            key_row = auth.authenticate_api_key(conn, raw_key)
        finally:
            conn.close()
        if key_row is None:
            login_guard.register_failure(ip)
            _audit(actor=(raw_key[:16] or "?"), action="login_failed",
                   details="POST /api/login", ip=ip)
            logger.warning(
                "Неудачный вход: POST /api/login с IP %s — ключ "
                "отсутствует, неизвестен или недействителен", ip,
            )
            return _error("Неверный API-ключ", 401)
        login_guard.reset(ip)
        session_row = sessions.create(key_row, ip=ip)
        _audit(actor=key_row["label"] or key_row["role"], action="login",
               details=f"role={key_row['role']}", ip=ip)
        response = jsonify({
            "ok": True,
            "authenticated": True,
            "role": key_row["role"],
            "label": key_row["label"] or "",
            "expires_at": session_row["expires_at"],
            "auth_required": bool(auth_required),
        })
        return _set_session_cookie(
            response, session_row["id"], sessions.ttl_seconds
        )

    @app.post("/api/logout")
    def logout():
        """Завершение серверной сессии (пункт 4.8). Идемпотентно: без
        сессии просто гасит cookie и отвечает ``authenticated: false``.
        """
        session_id = request.cookies.get(SESSION_COOKIE_NAME, "")
        session_row = sessions.get(session_id)
        if session_row is not None:
            _audit(actor=session_row["label"] or session_row["role"],
                   action="logout",
                   details=f"key_id={session_row['key_id']}",
                   ip=request.remote_addr or "")
        sessions.destroy(session_id)
        response = jsonify({"ok": True, "authenticated": False})
        return _clear_session_cookie(response)

    @app.get("/api/session")
    def session_state():
        """Состояние текущей сессии для дашборда (пункт 4.8).

        Публичный эндпоинт: без валидной сессии отвечает
        ``authenticated: false`` (не 401), чтобы дашборд мог отрисовать
        форму входа. При ``auth_required = false`` — ``auth_required:
        false`` (вход не нужен).
        """
        session_row = sessions.get(
            request.cookies.get(SESSION_COOKIE_NAME, "")
        )
        if session_row is not None:
            conn = connect()
            try:
                key_row = auth.key_row_active(conn, session_row["key_id"])
            finally:
                conn.close()
            if key_row is not None:
                sessions.touch(session_row)
                return jsonify({
                    "ok": True,
                    "authenticated": True,
                    "role": key_row["role"],
                    "label": key_row["label"] or "",
                    "expires_at": session_row["expires_at"],
                    "auth_required": bool(auth_required),
                })
        return jsonify({
            "ok": True,
            "authenticated": False,
            "role": "",
            "label": "",
            "expires_at": None,
            "auth_required": bool(auth_required),
        })
    @app.get("/metrics")
    def prometheus_metrics():
        """Публичные агрегированные метрики Prometheus (направление 3, п. 3.2).

        Эндпоинт намеренно публичный (как ``/api/health``): Prometheus
        скрапит его без API-ключа. Метрики — только агрегированные
        счётчики (числа сканов/ошибок/доставок, аптайм, число устройств):
        ни IP, ни имён хостов, ни ключей в них нет. Формат — text
        exposition 0.0.4 (см. ``ncheck/metrics.py``); решение по
        аутентификации задокументировано в ``docs/api.md``.
        """
        conn = connect()
        try:
            metrics.DEVICES_TOTAL.set(store.count_devices(conn))
        except Exception:
            logger.debug("Не удалось прочитать число устройств для /metrics",
                         exc_info=True)
        finally:
            conn.close()
        return Response(metrics.render(), mimetype=metrics.CONTENT_TYPE)

    @app.get("/api/health-stats")
    def health_stats():
        """JSON-сводка метрик для виджета «Здоровье сервера» (п. 3.2).

        Читается дашбордом наряду с ``/api/overview``; требует
        аутентификацию как обычный ``/api/*`` (достаточно роли viewer).
        """
        conn = connect()
        try:
            devices_total = store.count_devices(conn)
        finally:
            conn.close()
        return jsonify(metrics.snapshot(devices_total=devices_total))

    @app.get("/api/overview")
    def overview():
        conn = connect()
        try:
            return jsonify(store.build_overview(
                conn, stale_after_seconds=stale_after_seconds
            ))
        finally:
            conn.close()

    @app.get("/api/stats")
    def stats():
        """Данные вкладки «Аналитика»: динамика сканов, распределения,
        активность событий."""
        conn = connect()
        try:
            return jsonify(store.build_stats(conn))
        finally:
            conn.close()

    @app.get("/api/monthly-stats")
    def monthly_stats():
        """Месячные агрегаты (направление 3, п. 3.4): online%, число
        устройств и событий по месяцам — для трендов.

        Месяца сортируются от свежих к старым; фильтры ``from_month`` /
        ``to_month`` (``YYYY-MM``), пагинация — стандартный контракт
        ``{items, total, limit, offset}``. Роль — viewer. Агрегаты
        переживают сжатие scan_devices (retention): история не теряется.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
                from_month = _month_arg("from_month")
                to_month = _month_arg("to_month")
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = retention.list_monthly_stats(
                conn, limit=limit, offset=offset,
                from_month=from_month, to_month=to_month,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/subnet-trend")
    def subnet_trend():
        """Тренд занятости подсетей по месяцам (направление 1, п. 1.1).

        Плоский список ``{items: [{month, subnet, scans_total,
        observations_total, observations_online, busy_pct, computed_at}]}``
        от старых месяцев к новым. Параметры: ``months`` — окно последних
        N месяцев (по умолчанию 12), ``subnet`` — точный фильтр,
        ``from_month``/``to_month`` (``YYYY-MM``). Агрегат переживает
        сжатие scan_devices (retention).
        """
        conn = connect()
        try:
            try:
                months = int(request.args.get("months") or 12)
                from_month = _month_arg("from_month")
                to_month = _month_arg("to_month")
                items = retention.list_subnet_trend(
                    conn, months=months,
                    subnet=request.args.get("subnet") or None,
                    from_month=from_month, to_month=to_month,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            return jsonify({"items": items, "count": len(items)})
        finally:
            conn.close()

    @app.get("/api/devices/<int:device_id>")
    def device_detail(device_id):
        """Карточка устройства: данные, история сканов, изменения, события."""
        conn = connect()
        try:
            data = store.device_detail(conn, device_id)
        finally:
            conn.close()
        if data is None:
            return _error(f"Устройство {device_id} не найдено", 404)
        return jsonify(data)

    @app.get("/api/agents")
    def agents():
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = store.query_agents(
                conn,
                status=request.args.get("status") or None,
                limit=limit,
                offset=offset,
                stale_after_seconds=stale_after_seconds,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/devices")
    def devices():
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            query = (request.args.get("q") or "")[:200]
            has_ports_raw = (request.args.get("has_ports") or "").strip().lower()
            try:
                items, total = store.query_devices(
                    conn,
                    status=request.args.get("status") or None,
                    q=query or None,
                    sort=request.args.get("sort") or None,
                    limit=limit,
                    offset=offset,
                    availability_below=(
                        request.args.get("availability_below") or None
                    ),
                    availability_days=(
                        request.args.get("availability_days") or None
                    ),
                    has_ports=(has_ports_raw in ("1", "true", "yes", "on")),
                    port=request.args.get("port") or None,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/enrichment-gaps")
    def enrichment_gaps():
        """Пробелы обогащения (пункт 2.7): заполненность полей
        карточки по сети и устройства с наименьшей полнотой.
        """
        conn = connect()
        try:
            return jsonify(store.enrichment_gaps(
                conn, status=request.args.get("status") or None
            ))
        finally:
            conn.close()

    @app.get("/api/assets/inventory")
    def assets_inventory():
        """Инвентаризационный отчёт (пункт 5.4 плана развития):
        активы, купленные или списанные за период.

        Параметры: kind=purchased|decommissioned, from/to — ISO-даты
        (границы периода включительно), limit/offset — пагинация.
        Контракт ответа: {items, total, limit, offset}.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            try:
                items, total = assets_mod.inventory_report(
                    conn,
                    kind=request.args.get("kind") or "purchased",
                    date_from=request.args.get("from"),
                    date_to=request.args.get("to"),
                    limit=limit,
                    offset=offset,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/topology/switches")
    def topology_switches():
        """Список управляемых коммутаторов (пункт 5.3 плана развития).

        Контракт ответа: {items, total, limit, offset}.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = topology_mod.list_switches(
                conn, limit=limit, offset=offset,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/topology/uplinks")
    def topology_uplinks():
        """Привязки устройств к портам коммутаторов (пункт 5.3).

        Параметры: switch_ip — фильтр по коммутатору; limit/offset —
        пагинация. Контракт ответа: {items, total, limit, offset}.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = topology_mod.list_uplinks(
                conn,
                switch_ip=request.args.get("switch_ip") or None,
                limit=limit,
                offset=offset,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/scans")
    def scans():
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or 20,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = store.query_scan_runs(
                conn, limit=limit, offset=offset
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/scan-dispatch")
    def scan_dispatch_list():
        """Назначения сегментов агентам (пункт 5.1, роль viewer+).

        Фильтры: status (assigned|completed|failed|revoked), agent_id,
        subnet; пагинация limit/offset. Контракт ответа:
        ``{enabled, items, total, limit, offset}`` — статусы и прогресс
        распределённого сканирования.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
                items, total = store.list_scan_assignments(
                    conn,
                    status=request.args.get("status") or None,
                    agent_id=request.args.get("agent_id") or None,
                    subnet=request.args.get("subnet") or None,
                    limit=limit,
                    offset=offset,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
        finally:
            conn.close()
        return jsonify({
            "enabled": bool(scan_dispatch_enabled),
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        })

    @app.get("/api/scans/compare")
    def scans_compare():
        """Сравнение двух сканов: ``a`` — более старый, ``b`` — новее.

        Источник вкладки «История сканов»: новые и исчезнувшие устройства,
        изменения статуса/имени/MAC и других полей. Неизвестный id — 404.
        """
        try:
            run_a = int(request.args.get("a") or 0)
            run_b = int(request.args.get("b") or 0)
        except ValueError:
            return _error("Параметры a и b должны быть целыми id сканов", 400)
        if run_a <= 0 or run_b <= 0:
            return _error("Укажите оба скана: ?a=<id>&b=<id>", 400)
        conn = connect()
        try:
            result = store.compare_scans(conn, run_a, run_b)
        finally:
            conn.close()
        if result is None:
            return _error("Один из сканов не найден", 404)
        return jsonify(result)

    @app.get("/api/scans/compare/export")
    def scans_compare_export():
        """Выгрузка сравнения двух сканов: csv|json|xlsx (роль operator).

        Параметры ``a``/``b`` — те же, что у /api/scans/compare. CSV:
        плоская таблица всех групп; XLSX: «Сводка» + листы групп;
        JSON: полная структура сравнения. Каждая выгрузка пишется
        в журнал аудита.
        """
        try:
            run_a = int(request.args.get("a") or 0)
            run_b = int(request.args.get("b") or 0)
        except ValueError:
            return _error("Параметры a и b должны быть целыми id сканов", 400)
        if run_a <= 0 or run_b <= 0:
            return _error("Укажите оба скана: ?a=<id>&b=<id>", 400)
        fmt = (request.args.get("format") or "").strip().lower()
        if fmt not in ("csv", "json", "xlsx"):
            return _error("format должен быть csv, json или xlsx", 400)
        conn = connect()
        try:
            result = store.compare_scans(conn, run_a, run_b)
        finally:
            conn.close()
        if result is None:
            return _error("Один из сканов не найден", 404)
        if fmt == "csv":
            body = reports.build_compare_csv_bytes(result)
            mimetype = "text/csv; charset=utf-8"
        elif fmt == "json":
            body = reports.build_compare_json_bytes(result)
            mimetype = "application/json; charset=utf-8"
        else:
            body = reports.build_compare_xlsx_bytes(result)
            mimetype = (
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        filename = f"compare-{run_a}-{run_b}-{stamp}.{fmt}"
        response = Response(body, mimetype=mimetype)
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{filename}"'
        )
        _audit(actor=_actor_name(), action="export_compare_scans",
               details=f"a={run_a},b={run_b},format={fmt}",
               ip=request.remote_addr or "")
        return response

    @app.get("/api/free-ips")
    def free_ips():
        """Отчёт о свободных IP-адресах (роль viewer и выше).

        Честные статусы адреса: ``occupied`` — подтверждён последним
        сканом подсети, ``suspect`` — есть в реестре, но сканом не
        подтверждён (возможна статика или выключенное устройство),
        ``reserved`` — из ``free_ips.reserved``, ``free`` — кандидат на
        назначение (не гарантия). Параметр ``subnet`` можно повторять;
        без него берутся подсети из конфигурации. Пустая БД или подсеть
        крупнее /16 — 400 с понятным сообщением.
        """
        subnets = request.args.getlist("subnet") or None
        try:
            report = freeips.build_report(subnets=subnets,
                                          db_path=store_path)
        except (freeips.FreeIpError, ValueError) as exc:
            return _error(str(exc), 400)
        return jsonify(report)

    @app.get("/api/device-changes")
    def device_changes():
        """История изменений полей устройств (направление 2, п. 2.1).

        Материализованные сравнения сканов: IP, hostname, friendly_name,
        MAC, статус, ОС, порты. Фильтры: ``device_id``, ``field``;
        пагинация в общем контракте ``{items,total,limit,offset}``.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            device_id = None
            raw_device_id = request.args.get("device_id") or ""
            if raw_device_id:
                try:
                    device_id = int(raw_device_id)
                except ValueError:
                    return _error("device_id должен быть целым числом", 400)
            items, total = db.query_device_changes(
                conn,
                device_id=device_id,
                field=request.args.get("field") or None,
                limit=limit,
                offset=offset,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/dedup-suggestions")
    def dedup_suggestions():
        """Предложения дедупликации (план развития, п. 2.8).

        Группы записей реестра, которые «возможно, одно устройство»:
        общий hostname, пересечение открытых портов, совпадение SSH
        host key. DHCP учтён: IP сигналом не является. Пагинация в
        общем контракте ``{items,total,limit,offset}``.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = store.query_dedup_suggestions(
                conn, limit=limit, offset=offset
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/events")
    def events():
        """События (IP_CONFLICT, DEVICE_NEW, DEVICE_OFFLINE, ...) с
        пагинацией и фильтром по типу — источник вкладки «События/алерты»
        и уведомлений (этап 3.2/3.3)."""
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = store.query_events(
                conn,
                event_type=request.args.get("event_type") or None,
                state=request.args.get("state") or None,
                limit=limit,
                offset=offset,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.post("/api/events/<int:event_id>/state")
    def set_event_state(event_id):
        """Workflow ack/resolve для событий (вкладка «События» дашборда).

        Тело запроса: ``{"state": "open" | "ack" | "resolved"}``.
        Роль — operator и выше; действие попадает в журнал аудита.
        """
        denied = _require_role("operator")
        if denied is not None:
            return denied
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _error('Ожидается JSON-тело запроса: {"state": ...}', 400)
        state = str(body.get("state") or "").strip()
        if state not in store.EVENT_STATES:
            return _error(
                "state должен быть одним из: " + ", ".join(store.EVENT_STATES),
                400,
            )
        conn = connect()
        try:
            key_row = getattr(g, "api_key", None)
            actor = (key_row["label"] if key_row is not None else "") or "local"
            try:
                result = store.set_event_state(conn, event_id, state,
                                               actor=actor)
            except ValueError as exc:
                return _error(str(exc), 400)
        finally:
            conn.close()
        if result is None:
            return _error(f"Событие {event_id} не найдено", 404)
        _audit(actor=actor, action="event_state_changed",
               details=f"event {event_id} -> {state}")
        return jsonify(result)

    @app.get("/api/changes")
    def changes_feed():
        """Единая лента изменений сети (направление 1, п. 1.2).

        Одна хронология инвентарных изменений: события изменения
        (DEVICE_NEW/DEVICE_OFFLINE/DEVICE_ONLINE/IP_CONFLICT/
        UPLINK_CHANGED/CERT_EXPIRING), пополевиные изменения
        (FIELD_CHANGE) и новые регистрации агентов (AGENT_REGISTERED).
        Параметры: ``from``/``to`` — ISO-метки времени (границы
        включительно), ``device`` — id устройства либо IP,
        ``event_type`` — точный тип, ``limit``/``offset`` — пагинация.
        Свежие записи — первыми.
        """
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
                ts_from = _time_arg("from")
                ts_to = _time_arg("to", end_of_day=True)
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = store.query_changes(
                conn,
                event_type=request.args.get("event_type") or None,
                device=request.args.get("device") or None,
                ts_from=ts_from, ts_to=ts_to,
                limit=limit, offset=offset,
            )
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    def _export_response(items, columns, base_name):
        """Общий ответ выгрузки: format=csv|json|xlsx + имя файла (3.4)."""
        fmt = (request.args.get("format") or "csv").strip().lower()
        if fmt not in ("csv", "json", "xlsx"):
            return _error("format должен быть csv, json или xlsx", 400)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        filename = f"{base_name}-{stamp}.{fmt}"
        if fmt == "csv":
            body = reports.rows_to_csv_bytes(items, columns)
            mimetype = "text/csv; charset=utf-8"
        elif fmt == "json":
            body = reports.rows_to_json_bytes(items, columns)
            mimetype = "application/json; charset=utf-8"
        else:
            body = reports.rows_to_xlsx_bytes(items, columns)
            mimetype = (
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        response = Response(body, mimetype=mimetype)
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{filename}"'
        )
        actor = ""
        key_row = getattr(g, "api_key", None)
        if key_row is not None:
            actor = key_row["label"] or key_row["role"]
        _audit(actor=actor, action=f"export_{base_name}",
               details=f"format={fmt}", ip=request.remote_addr or "")
        return response

    @app.get("/api/export/devices")
    def export_devices():
        """Устройства и активы с фильтрами /api/devices: CSV/JSON/XLSX.

        Фильтры status/q/sort/availability_below/availability_days/
        has_ports/port — те же, что у /api/devices; неизвестное поле sort
        или некорректная доступность дают 400. Выгрузка без пагинации
        (limit=None).
        """
        conn = connect()
        try:
            query = (request.args.get("q") or "")[:200]
            has_ports_raw = (request.args.get("has_ports") or "").strip().lower()
            try:
                items, _total = store.query_devices(
                    conn,
                    status=request.args.get("status") or None,
                    q=query or None,
                    sort=request.args.get("sort") or None,
                    limit=None,
                    availability_below=(
                        request.args.get("availability_below") or None
                    ),
                    availability_days=(
                        request.args.get("availability_days") or None
                    ),
                    has_ports=(has_ports_raw in ("1", "true", "yes", "on")),
                    port=request.args.get("port") or None,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            # Колонка «Открытые порты» выгрузки — компактная строка (как в
            # отчёте по скану: «80(http), 443(https)»).
            from ncheck.discovery import format_ports
            for item in items:
                item["open_ports"] = format_ports(item.get("open_ports"))
            return _export_response(
                items, reports.EXPORT_DEVICE_COLUMNS, "devices"
            )
        finally:
            conn.close()

    @app.get("/api/export/events")
    def export_events():
        """События с фильтром event_type: CSV/JSON/XLSX (этап 3.4)."""
        conn = connect()
        try:
            items, _total = store.query_events(
                conn,
                event_type=request.args.get("event_type") or None,
                limit=None,
            )
            return _export_response(
                items, reports.EXPORT_EVENT_COLUMNS, "events"
            )
        finally:
            conn.close()

    @app.get("/api/export/free-ips")
    def export_free_ips():
        """Выгрузка отчёта о свободных IP: CSV/JSON/XLSX (направление 1).

        Параметр ``subnet`` можно повторять (по умолчанию — подсети из
        конфигурации), ``format`` — csv|json|xlsx. CSV — сводка занятости
        по подсетям; XLSX — листы «Сводка», «Свободные блоки»,
        «Подозрительные»; JSON — полная структура /api/free-ips.
        Пустая БД или подсеть крупнее /16 — 400 с понятным сообщением.
        """
        fmt = (request.args.get("format") or "csv").strip().lower()
        if fmt not in ("csv", "json", "xlsx"):
            return _error("format должен быть csv, json или xlsx", 400)
        subnets = request.args.getlist("subnet") or None
        try:
            report = freeips.build_report(subnets=subnets,
                                          db_path=store_path)
        except (freeips.FreeIpError, ValueError) as exc:
            return _error(str(exc), 400)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        filename = f"free-ips-{stamp}.{fmt}"
        if fmt == "csv":
            body = reports.build_freeips_csv_bytes(report)
            mimetype = "text/csv; charset=utf-8"
        elif fmt == "json":
            body = reports.build_freeips_json_bytes(report)
            mimetype = "application/json; charset=utf-8"
        else:
            body = reports.build_freeips_xlsx_bytes(report)
            mimetype = (
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        response = Response(body, mimetype=mimetype)
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{filename}"'
        )
        _audit(actor=_actor_name(), action="export_free_ips",
               details=(f"format={fmt}, "
                        f"subnets={len(report.get('subnets') or [])}"),
               ip=request.remote_addr or "")
        return response

    @app.get("/api/audit")
    def audit():
        """Журнал аудита действий (только роль admin, этап 4.1)."""
        conn = connect()
        try:
            try:
                limit, offset = store.clamp_page_limit(
                    request.args.get("limit") or store.DEFAULT_PAGE_LIMIT,
                    request.args.get("offset") or 0,
                )
            except ValueError as exc:
                return _error(str(exc), 400)
            items, total = auth.query_audit(conn, limit=limit, offset=offset)
            return jsonify({"items": items, "total": total,
                            "limit": limit, "offset": offset})
        finally:
            conn.close()

    @app.get("/api/notifications")
    def notifications_status():
        """Состояние каналов уведомлений и статистика доставки.

        Роль operator (префикс в ROLE_BY_PATH_PREFIX). Секреты (токены,
        пароли, query-параметры URL) не возвращаются: детали канала
        маскируются. Дополнительно отдаются ошибки валидации конфигурации
        и число событий, ожидающих доставки.
        """
        cfg = notifications.get_settings()
        configured = [name for name, _ in notifications.iter_channels(cfg)]
        conn = connect()
        try:
            log_rows = {
                row["channel"]: dict(row)
                for row in conn.execute(
                    """
                    SELECT channel, COUNT(*) AS delivered,
                           MAX(sent_at) AS last_sent_at
                    FROM notification_log GROUP BY channel
                    """
                ).fetchall()
            }
            pending = (
                len(notifications.fetch_unnotified_events(
                    conn, configured, limit=500
                ))
                if configured else 0
            )
        finally:
            conn.close()

        def masked_webhook_url():
            if not cfg["webhook_url"]:
                return ""
            parsed = urlparse(cfg["webhook_url"])
            masked = f"{parsed.scheme}://{parsed.netloc}"
            if parsed.path and parsed.path != "/":
                masked += parsed.path[:40]
            if parsed.query or parsed.fragment:
                masked += "…"
            return masked

        def channel_row(name, title, configured_flag, detail, hint):
            stats = log_rows.get(
                name, {"delivered": 0, "last_sent_at": None}
            )
            return {
                "name": name,
                "title": title,
                "configured": bool(configured_flag),
                "detail": detail,
                "hint": hint,
                "delivered": stats["delivered"],
                "last_sent_at": stats["last_sent_at"],
            }

        channels = [
            channel_row(
                "webhook", "Webhook", cfg["webhook_url"],
                masked_webhook_url(),
                "Укажите notifications.webhook_url в config.toml.",
            ),
            channel_row(
                "email", "E-mail (SMTP)",
                bool(cfg["smtp_host"] and cfg["smtp_from"]
                     and cfg["smtp_to_list"]),
                (f"{cfg['smtp_host']}:{cfg['smtp_port']} → "
                 f"{cfg['smtp_to']}") if cfg["smtp_host"] else "",
                "Заполните notifications.smtp_host/smtp_from/smtp_to.",
            ),
            channel_row(
                "telegram", "Telegram",
                bool(cfg["telegram_bot_token"] and cfg["telegram_chat_id"]),
                (f"chat {cfg['telegram_chat_id']}"
                 if cfg["telegram_chat_id"] else ""),
                "Задайте telegram_bot_token и telegram_chat_id вместе.",
            ),
        ]
        return jsonify({
            "enabled": bool(cfg["enabled"]),
            "dedup_window_hours": cfg["dedup_window_hours"],
            "event_types": sorted(cfg["event_types"]),
            "channels": channels,
            "pending_events": pending,
            "config_errors": notifications.validate_config(),
        })

    @app.post("/api/notifications/test")
    def notifications_test():
        """Тестовая доставка через настроенный канал (роль operator).

        Тело: ``{"channel": "webhook" | "email" | "telegram"}``. Канал
        должен быть настроен в config.toml; текст письма фиксированный.
        Результат пишется в журнал аудита; секреты нигде не раскрываются.
        """
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _error('Ожидается JSON-тело запроса: {"channel": ...}', 400)
        channel = str(body.get("channel") or "").strip().lower()
        if channel not in ("webhook", "email", "telegram"):
            return _error(
                "channel должен быть одним из: webhook, email, telegram", 400
            )
        cfg = notifications.get_settings()
        sender = None
        for name, send in notifications.iter_channels(cfg):
            if name == channel:
                sender = send
                break
        if sender is None:
            return _error(
                f"Канал {channel} не настроен: заполните секцию "
                "[notifications] в config.toml и повторите", 409
            )
        subject = "[NetworkCheck] Тестовое уведомление"
        text = (
            "[NetworkCheck] Тестовое уведомление\n"
            f"Время: {store.iso_utc(store.utc_now())}\n"
            "Канал проверен из дашборда — если вы это видите, "
            "доставка работает."
        )
        try:
            sender({"event_type": "TEST"}, subject, text)
        except Exception as exc:
            logger.warning("Тест канала %s не удался: %s", channel, exc)
            _audit(actor=_actor_name(), action="notification_test_failed",
                   details=f"{channel}: {str(exc)[:160]}",
                   ip=request.remote_addr or "")
            return _error(f"Канал {channel} не ответил: {exc}", 502)
        _audit(actor=_actor_name(), action="notification_test",
               details=channel, ip=request.remote_addr or "")
        logger.info("Тест канала %s выполнен успешно", channel)
        return jsonify({"ok": True, "channel": channel})

    @app.get("/api/reports/download")
    def reports_download():
        """Отчёт по скану: html-снимок, Excel, JSON или PDF (роль operator).

        Параметры: ``scan_id`` (обязательный) и ``format`` —
        html|xlsx|json|pdf. HTML повторяет живой дашборд статическим
        снимком; Excel/JSON/PDF включают сравнение с предыдущим сканом,
        если он есть. Каждая генерация пишется в журнал аудита.
        """
        fmt = (request.args.get("format") or "").strip().lower()
        if fmt not in ("html", "xlsx", "json", "pdf"):
            return _error(
                "format должен быть html, xlsx, json или pdf", 400
            )
        try:
            scan_id = int(request.args.get("scan_id") or 0)
        except ValueError:
            return _error("scan_id должен быть целым id скана", 400)
        if scan_id <= 0:
            return _error("Укажите скан: ?scan_id=<id>&format=<fmt>", 400)
        conn = connect()
        try:
            snapshot = store.get_scan_snapshot(conn, scan_id)
            if snapshot is None:
                return _error(f"Скан {scan_id} не найден", 404)
            previous = store.previous_scan_snapshot(conn, scan_id)
            # Тренд занятости подсетей (пункт 1.1) — в Excel и PDF.
            subnet_trend = None
            if fmt in ("xlsx", "pdf"):
                try:
                    subnet_trend = retention.list_subnet_trend(
                        conn, months=12
                    ) or None
                except Exception:
                    logger.warning(
                        "Не удалось получить тренд подсетей для отчёта",
                        exc_info=True,
                    )
            # Изменения сети за период (пункт 1.2) — в Excel и PDF.
            # Окно заканчивается моментом скана; ``changes_days`` — ширина
            # окна в днях (0 отключает секцию).
            changes = None
            changes_total = 0
            if fmt in ("xlsx", "pdf"):
                try:
                    changes_days = int(request.args.get("changes_days") or 30)
                    if changes_days > 0:
                        end_dt = (
                            store.parse_time(snapshot.get("timestamp"))
                            if snapshot.get("timestamp")
                            else store.utc_now()
                        )
                        changes, changes_total = store.query_changes(
                            conn,
                            ts_from=store.iso_utc(
                                end_dt - timedelta(days=changes_days)),
                            ts_to=store.iso_utc(end_dt),
                            limit=1000,
                        )
                except Exception:
                    logger.warning(
                        "Не удалось получить изменения сети для отчёта",
                        exc_info=True,
                    )
                    changes = None
            if fmt == "html":
                history = store.list_scan_snapshots_upto(conn, scan_id)
                body = reports.build_html_report_bytes(
                    snapshot, history[:-1] if history else None
                )
                mimetype = "text/html; charset=utf-8"
                suffix = "html"
            elif fmt == "xlsx":
                body = reports.build_excel_report_bytes(
                    snapshot, previous, subnet_trend=subnet_trend,
                    changes=changes, changes_total=changes_total
                )
                mimetype = (
                    "application/vnd.openxmlformats-officedocument."
                    "spreadsheetml.sheet"
                )
                suffix = "xlsx"
            elif fmt == "pdf":
                body = reports.build_pdf_report_bytes(
                    snapshot, previous, subnet_trend=subnet_trend,
                    changes=changes, changes_total=changes_total
                )
                mimetype = "application/pdf"
                suffix = "pdf"
            else:
                body = reports.build_json_report_bytes(snapshot, previous)
                mimetype = "application/json; charset=utf-8"
                suffix = "json"
        finally:
            conn.close()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        filename = f"report-scan-{scan_id}-{stamp}.{suffix}"
        response = Response(body, mimetype=mimetype)
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{filename}"'
        )
        _audit(actor=_actor_name(), action=f"report_{suffix}_scan",
               details=f"scan_id={scan_id}", ip=request.remote_addr or "")
        logger.info("Отчёт %s по скану %s сформирован (%d байт)",
                    suffix, scan_id, len(body))
        return response

    @app.post("/api/v1/agents/enroll")
    def enroll():
        """Создаёт заявку на регистрацию агента (одобрение — на сервере).

        Агент передаёт request_id (UUID), имя компьютера и ОС; сервер
        создаёт pending-заявку и возвращает её состояние. Администратор
        одобряет заявку через CLI (``ncheck-server agent approve``);
        постоянный токен агент получает опросом
        ``GET /api/v1/agents/enroll/<request_id>``.
        """
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return _error("Ожидался JSON-объект", 400)
        request_id = data.get("request_id")
        hostname = data.get("hostname", "")
        os_info = data.get("os_info", "")
        if not isinstance(request_id, str) or not request_id.strip():
            return _error("Поле request_id должно быть непустой строкой", 400)
        if not isinstance(hostname, str) or not isinstance(os_info, str):
            return _error("Поля hostname/os_info должны быть строками", 400)
        # Усиленный лимит попыток регистрации на IP (этап 4.2).
        if enroll_limiter is not None:
            allowed, retry_after = enroll_limiter.allow(
                request.remote_addr or "?"
            )
            if not allowed:
                return _rate_limited(retry_after)

        conn = connect()
        try:
            result = store.create_enroll_request(
                conn, request_id.strip(), hostname=hostname,
                os_info=os_info,
                remote_ip=request.remote_addr or "",
                ttl_hours=enroll_request_ttl_hours,
            )
        except store.EnrollmentError as exc:
            logger.warning(
                "Заявка на регистрацию отклонена: %s, IP=%s, имя=%s",
                exc, request.remote_addr or "?", str(hostname)[:64] or "—",
            )
            return _error(str(exc), 409)
        except ValueError as exc:
            # Некорректная конфигурация (ttl_hours <= 0): видимая ошибка 500.
            logger.error("Ошибка конфигурации регистрации: %s", exc)
            return _error(str(exc), 500)
        finally:
            conn.close()
        logger.info(
            "Заявка на регистрацию создана: request_id=%s, имя=%s, ОС=%s, "
            "IP=%s",
            result["request_id"], str(hostname)[:64] or "—",
            str(os_info)[:64] or "—", request.remote_addr or "?",
        )
        return jsonify(result), 200

    @app.get("/api/v1/agents/enroll/<request_id>")
    def enroll_status(request_id):
        """Состояние заявки на регистрацию; агент опрашивает до одобрения.

        200: ``{"status": "pending"|"approved"|"rejected"|"expired", ...}``;
        для approved с невыданным токеном добавляется ``agent_token``
        (выдаётся ровно один раз). 404 — заявка не найдена.
        """
        conn = connect()
        try:
            result = store.get_enroll_request(conn, request_id)
        finally:
            conn.close()
        if result is None:
            logger.debug(
                "Опрос заявки: не найдена, request_id=%s, IP=%s",
                request_id, request.remote_addr or "?",
            )
            return _error("Заявка на регистрацию не найдена", 404)
        return jsonify(result), 200

    @app.post("/api/v1/agents/report")
    def report():
        token = _bearer_token()
        if not token:
            return _error("Требуется Authorization: Bearer <токен агента>", 401)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return _error("Ожидался JSON-объект", 400)

        conn = connect()
        try:
            # Точный статус токена (этап 4.2): отозванному/истёкшему
            # объясняем повторную регистрацию, неизвестному — отказ.
            status = store.agent_token_status(conn, token)
            if status == "unknown":
                logger.warning(
                    "Отчёт агента отклонён: неизвестный токен, IP=%s",
                    request.remote_addr or "?",
                )
                return _error("Неизвестный токен агента", 401)
            if status != "ok":
                logger.warning(
                    "Отчёт агента отклонён: токен %s, требуется повторная "
                    "регистрация, IP=%s", status,
                    request.remote_addr or "?",
                )
                return _error(
                    "Токен агента отозван или истёк: требуется повторная "
                    "регистрация — выполните ncheck-agent enroll --force, "
                    "затем администратор одобряет заявку "
                    "(ncheck-server agent pending / approve)",
                    401,
                )
            agent = store.authenticate_agent(conn, token)
            if agent is None:
                return _error("Неизвестный токен агента", 401)
            result = store.record_agent_report(
                conn,
                agent,
                data,
                remote_ip=request.remote_addr or "",
                history_limit=history_limit,
            )
        except ReportValidationError as exc:
            logger.warning("Некорректный отчёт агента: %s", exc)
            return _error(str(exc), 400)
        finally:
            conn.close()
        logger.debug(
            "Отчёт агента принят: agent_id=%s, collected_at=%s, IP=%s",
            agent["agent_id"], data.get("collected_at"),
            request.remote_addr or "?",
        )
        result["ok"] = True
        return jsonify(result), 200

    @app.get("/api/v1/agents/config")
    def agent_config():
        """Актуальная конфигурация агента с сервера (направление 6.2).

        Агент опрашивает endpoint каждый цикл и применяет интервал
        отчётов на лету (client.run_agent). 200: ``{"ok": true,
        "config": {"report_interval_seconds": N, "auto_update": bool,
        "force_update": bool, "build": {...}|null}}`` (направление 6.3:
        целевая сборка для обновления и признак разрешённых
        автообновлений; force_update — push-триггер обновления,
        направление 6.4 фаза 2); 401 — токен
        агента отсутствует, неизвестен, отозван или истёк.
        """
        token = _bearer_token()
        if not token:
            return _error(
                "Требуется Authorization: Bearer <токен агента>", 401
            )
        conn = connect()
        try:
            status = store.agent_token_status(conn, token)
            if status == "unknown":
                return _error("Неизвестный токен агента", 401)
            if status != "ok":
                return _error(
                    "Токен агента отозван или истёк: требуется повторная "
                    "регистрация — выполните ncheck-agent enroll --force, "
                    "затем администратор одобряет заявку "
                    "(ncheck-server agent pending / approve)",
                    401,
                )
            agent = store.authenticate_agent(conn, token)
            if agent is None:
                return _error("Неизвестный токен агента", 401)
            config = store.effective_agent_config(
                conn,
                agent["agent_id"],
                defaults={
                    "report_interval_seconds": int(
                        agent_report_interval_seconds
                    ),
                    "auto_update": True,
                    "force_update": False,
                },
            )
            target = store.get_target_build(conn)
        finally:
            conn.close()
        if target is not None:
            config["build"] = {
                "version": target["version"],
                "sha256": target["sha256"],
                "size_bytes": target["size_bytes"],
                "filename": target["filename"],
                "download": "/api/v1/agents/builds/download",
            }
        else:
            config["build"] = None
        logger.debug(
            "Конфигурация агента выдана: agent_id=%s, интервал=%s с, IP=%s",
            agent["agent_id"], config.get("report_interval_seconds"),
            request.remote_addr or "?",
        )
        return jsonify({"ok": True, "config": config}), 200

    @app.get("/api/v1/agents/builds/download")
    def agent_build_download():
        """Целевая сборка агента для скачивания (направление 6.3).

        Bearer-токен агента; 200 — zip-архив (application/zip),
        404 — целевая сборка не назначена, 410 — файл удалён с диска,
        401 — токен агента отсутствует, неизвестен, отозван или истёк.
        """
        token = _bearer_token()
        if not token:
            return _error(
                "Требуется Authorization: Bearer <токен агента>", 401
            )
        conn = connect()
        try:
            status = store.agent_token_status(conn, token)
            if status == "unknown":
                return _error("Неизвестный токен агента", 401)
            if status != "ok":
                return _error(
                    "Токен агента отозван или истёк: требуется повторная "
                    "регистрация — выполните ncheck-agent enroll --force, "
                    "затем администратор одобряет заявку "
                    "(ncheck-server agent pending / approve)",
                    401,
                )
            agent = store.authenticate_agent(conn, token)
            if agent is None:
                return _error("Неизвестный токен агента", 401)
            target = store.get_target_build(conn)
        finally:
            conn.close()
        if target is None:
            return _error("Целевая сборка агента не назначена", 404)
        path = os.path.join(
            store.builds_dir(store_path), f"build-{target['id']}.zip"
        )
        if not os.path.isfile(path):
            logger.error(
                "Файл сборки отсутствует на диске: id=%s, путь=%s",
                target["id"], path,
            )
            return _error("Файл сборки повреждён или удалён с диска", 410)
        logger.debug(
            "Выдана сборка агента: версия=%s, агент_id=%s, IP=%s",
            target["version"], agent["agent_id"], request.remote_addr or "?",
        )
        return send_file(
            path, mimetype="application/zip", as_attachment=True,
            download_name=target["filename"],
        )

    @app.post("/api/v1/agents/update-status")
    def agent_update_status():
        """Отчёт агента о результате обновления (направление 6.3).

        Тело: ``{"status": "applied"|"failed"|"rolled_back"|"skipped",
        "detail": "..."}``. Сохраняется в карточке агента для
        администратора (CLI/дашборд/клиент-администратор). 400 — некорректное
        тело или статус; 401 — токен агента отсутствует, неизвестен,
        отозван или истёк.
        """
        token = _bearer_token()
        if not token:
            return _error(
                "Требуется Authorization: Bearer <токен агента>", 401
            )
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return _error("Ожидался JSON-объект", 400)
        conn = connect()
        try:
            status = store.agent_token_status(conn, token)
            if status == "unknown":
                return _error("Неизвестный токен агента", 401)
            if status != "ok":
                return _error(
                    "Токен агента отозван или истёк: требуется повторная "
                    "регистрация — выполните ncheck-agent enroll --force, "
                    "затем администратор одобряет заявку "
                    "(ncheck-server agent pending / approve)",
                    401,
                )
            agent = store.authenticate_agent(conn, token)
            if agent is None:
                return _error("Неизвестный токен агента", 401)
            result = store.record_agent_update_status(
                conn,
                agent["id"],
                data.get("status"),
                detail=data.get("detail") or "",
            )
            # Push-триггер израсходован: агент отчитался о результате
            # обновления (направление 6.4, фаза 2).
            store.clear_agent_update_trigger(
                conn, agent["agent_id"], actor="agent"
            )
        except ValueError as exc:
            return _error(str(exc), 400)
        finally:
            conn.close()
        logger.debug(
            "Статус обновления принят: агент_id=%s, статус=%s",
            agent["agent_id"], result["status"],
        )
        return jsonify({"ok": True, "update": result}), 200

    @app.get("/api/v1/agent-builds")
    def agent_builds_list():
        """Список сборок агентов на сервере (направление 6.3).

        Чтение доступно любому аутентифицированному API-ключу; управление
        загрузкой и назначением целевой сборки — CLI ``ncheck-server agent
        build`` (загрузка по HTTP появится вместе с клиентом-администратором,
        направление 6.4).
        """
        conn = connect()
        try:
            items = store.list_agent_builds(conn)
        finally:
            conn.close()
        return jsonify({"items": items, "total": len(items)}), 200

    # --- Распределённое сканирование агентами (пункт 5.1) ----------------
    # Контур агентов: задачи (назначенные сегменты) и приём результатов
    # сканов. Аутентификация — постоянным токеном агента (как report/
    # config); маршруты доступны и на отдельном агентском порте.

    def _authenticate_agent_request():
        """Токен агента для эндпоинтов распределённого сканирования.

        Возвращает пару ``(agent, None)`` при успехе или
        ``(None, ответ_ошибки)``: 401 при отсутствии/неизвестном/
        отозванном/истёкшем токене (та же механика, что у отчётов).
        """
        token = _bearer_token()
        if not token:
            return None, _error(
                "Требуется Authorization: Bearer <токен агента>", 401
            )
        conn = connect()
        try:
            status = store.agent_token_status(conn, token)
            if status == "unknown":
                return None, _error("Неизвестный токен агента", 401)
            if status != "ok":
                return None, _error(
                    "Токен агента отозван или истёк: требуется повторная "
                    "регистрация — выполните ncheck-agent enroll --force, "
                    "затем администратор одобряет заявку "
                    "(ncheck-server agent pending / approve)",
                    401,
                )
            agent = store.authenticate_agent(conn, token)
        finally:
            conn.close()
        if agent is None:
            return None, _error("Неизвестный токен агента", 401)
        return agent, None

    @app.get("/api/v1/agents/scan-tasks")
    def agent_scan_tasks():
        """Назначенные агенту сегменты для сканирования (пункт 5.1).

        Агент опрашивает эндпоинт в своём цикле (как конфигурацию
        направление 6.2). При ``scan_dispatch.enabled = false`` —
        пустой список задач (функция выключена). Назначение заявляется
        за агентом; просроченные заявки возвращаются в очередь
        (``scan_dispatch.claim_ttl_seconds``). 200: ``{"ok": true,
        "enabled": bool, "tasks": [{assignment_id, subnet, ...}]}``;
        401 — токен агента отсутствует, неизвестен, отозван или истёк.
        """
        agent, denied = _authenticate_agent_request()
        if denied is not None:
            return denied
        conn = connect()
        try:
            if not scan_dispatch_enabled:
                return jsonify(
                    {"ok": True, "enabled": False, "tasks": []}
                ), 200
            tasks = store.fetch_scan_tasks(
                conn,
                agent["agent_id"],
                claim_ttl_seconds=scan_dispatch_claim_ttl_seconds,
            )
        finally:
            conn.close()
        logger.debug(
            "Задачи скана выданы: агент_id=%s, задач=%d, IP=%s",
            agent["agent_id"], len(tasks), request.remote_addr or "?",
        )
        return jsonify({"ok": True, "enabled": True, "tasks": tasks}), 200

    @app.post("/api/v1/agents/scan-results")
    def agent_scan_results():
        """Результат скана назначенного сегмента (пункт 5.1).

        Тело: ``{"assignment_id": N, "subnet": "...", "collected_at":
        "...", "ports_scanned": bool, "devices": [...]}`` либо отчёт об
        ошибке ``{"assignment_id": N, "status": "failed", "error":
        "..."}``. Сервер сохраняет снимок (mode='agent_scan',
        scan_runs.source_agent_id) и помечает назначение завершённым;
        повторный отчёт по завершённому назначению отклоняется (409 —
        защита от дублей). 400 — некорректное тело; 404 — назначение
        не найдено; 401 — токен агента недействителен.
        """
        agent, denied = _authenticate_agent_request()
        if denied is not None:
            return denied
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return _error("Ожидался JSON-объект", 400)
        conn = connect()
        try:
            result = store.record_agent_scan_result(
                conn,
                agent,
                data,
                db_path=store_path,
                remote_ip=request.remote_addr or "",
                history_limit=history_limit,
            )
        except store.DispatchNotFound as exc:
            logger.warning(
                "Результат скана отклонён: %s, IP=%s",
                exc, request.remote_addr or "?",
            )
            return _error(str(exc), 404)
        except store.DispatchConflict as exc:
            logger.warning(
                "Результат скана отклонён: %s, IP=%s",
                exc, request.remote_addr or "?",
            )
            return _error(str(exc), 409)
        except store.DispatchError as exc:
            logger.warning(
                "Некорректный результат скана: %s, IP=%s",
                exc, request.remote_addr or "?",
            )
            return _error(str(exc), 400)
        finally:
            conn.close()
        return jsonify({"ok": True, "result": result}), 200

    # --- Управленческий API (направление 6.4, PR-A) ----------------------
    # HTTP-зеркала операций CLI ``ncheck-server`` (одобрение/отклонение
    # заявок, ротация и отзыв агентов, настройки, API-ключи, целевая
    # сборка), чтобы их вызывали GUI-клиенты и скрипты через
    # ``ncheck.apiclient.ApiClient``. Все маршруты требуют роль admin
    # (префикс в ROLE_BY_PATH_PREFIX); изменяющие операции пишутся в
    # журнал аудита. Маршруты живут только на основном порту: слушатель
    # контура агентов (server.agents_port) пропускает лишь
    # /api/v1/agents/*.

    def _admin_body():
        """JSON-тело запроса как словарь (пустой, если нет/не JSON)."""
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    def _interval_defaults():
        """Значения по умолчанию для эффективной конфигурации агентов."""
        try:
            interval = int(agent_report_interval_seconds)
        except (TypeError, ValueError):
            return {}
        return {"report_interval_seconds": interval}

    @app.get("/api/admin/v1/enrollments")
    def admin_enrollments_list():
        """Заявки на регистрацию в ожидании (аналог ``agent pending``)."""
        conn = connect()
        try:
            rows = store.list_enroll_requests(conn)
        finally:
            conn.close()
        return jsonify(
            {"ok": True, "enrollments": rows, "total": len(rows)}
        ), 200

    @app.post("/api/admin/v1/enrollments/<request_id>/approve")
    def admin_enrollments_approve(request_id):
        """Одобрить заявку (аналог ``agent approve <id>``)."""
        label = str(_admin_body().get("label") or "")
        conn = connect()
        try:
            result = store.approve_enroll_request(
                conn, request_id.strip(), label=label,
                actor=_actor_name(), token_ttl_days=agent_token_ttl_days,
            )
        except store.EnrollmentError as exc:
            status = (
                400 if "Некорректный идентификатор" in str(exc) else 404
            )
            return _error(str(exc), status)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="agent_approve",
            details=f"{request_id} -> {result['agent_id']}",
        )
        logger.info(
            "Заявка одобрена через API: %s -> агент %s",
            request_id, result["agent_id"],
        )
        return jsonify({"ok": True, **result}), 200

    @app.post("/api/admin/v1/enrollments/<request_id>/reject")
    def admin_enrollments_reject(request_id):
        """Отклонить pending-заявку (аналог ``agent reject <id>``)."""
        conn = connect()
        try:
            handled = store.reject_enroll_request(
                conn, request_id.strip(), actor=_actor_name()
            )
        finally:
            conn.close()
        if not handled:
            return _error("Заявка не найдена или уже обработана", 404)
        _audit(
            actor=_actor_name(), action="agent_reject",
            details=request_id,
        )
        return jsonify({"ok": True, "request_id": request_id.strip()}), 200

    @app.post("/api/admin/v1/agents/<agent_id>/rotate-token")
    def admin_agents_rotate_token(agent_id):
        """Ротация токена агента (аналог ``agent rotate <id>``)."""
        conn = connect()
        try:
            raw_token, rotated_at = store.rotate_agent_token(conn, agent_id)
        except ValueError as exc:
            return _error(str(exc), 404)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="agent_token_rotate",
            details=agent_id,
        )
        return jsonify({
            "ok": True, "agent_id": agent_id,
            "token": raw_token, "rotated_at": rotated_at,
        }), 200

    @app.post("/api/admin/v1/agents/<agent_id>/revoke")
    def admin_agents_revoke(agent_id):
        """Отзыв агента (аналог ``agent revoke <id>``)."""
        conn = connect()
        try:
            revoked = store.revoke_agent(conn, agent_id)
        finally:
            conn.close()
        if not revoked:
            return _error(
                f"Агент не найден или уже отозван: {agent_id}", 404
            )
        _audit(actor=_actor_name(), action="agent_revoke", details=agent_id)
        return jsonify({"ok": True, "agent_id": agent_id}), 200

    @app.post("/api/admin/v1/agents/<agent_id>/trigger-update")
    def admin_agents_trigger_update(agent_id):
        """Push-триггер: срочное обновление до целевой сборки.

        Устанавливает агентскую настройку ``force_update=true``; агент
        получит её при следующем опросе конфигурации и подготовит
        обновление, минуя сравнение версий и кулдаун. Флаг снимается,
        когда агент отчитается о результате (POST
        /api/v1/agents/update-status). 404 — агент не найден.
        """
        conn = connect()
        try:
            setting = store.trigger_agent_update(
                conn, agent_id.strip(), actor=_actor_name()
            )
        except ValueError as exc:
            return _error(str(exc), 404)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="agent_update_trigger",
            details=agent_id,
        )
        logger.info(
            "Push-триггер обновления выдан через API: agent_id=%s",
            agent_id,
        )
        return jsonify({
            "ok": True, "agent_id": agent_id, "setting": setting,
        }), 200

    @app.get("/api/admin/v1/settings")
    def admin_settings_list():
        """Настройки и эффективная конфигурация области (``config show``).

        Параметр ``agent`` — идентификатор агента; без него область
        глобальная. Возвращаются строки хранилища и итоговая конфигурация.
        """
        agent_arg = (request.args.get("agent") or "").strip()
        conn = connect()
        try:
            rows = store.list_agent_settings(conn, agent_arg or None)
            effective = store.effective_agent_config(
                conn, agent_arg, defaults=_interval_defaults()
            )
        finally:
            conn.close()
        return jsonify({
            "ok": True,
            "scope": agent_arg or "(глобально)",
            "settings": rows,
            "effective": effective,
        }), 200

    @app.put("/api/admin/v1/settings")
    def admin_settings_set():
        """Сохранить настройку (аналог ``config set <key> <value>``)."""
        data = _admin_body()
        key = str(data.get("key") or "").strip()
        value = data.get("value")
        agent_arg = str(data.get("agent") or "").strip()
        if not key:
            return _error("Не задано поле key", 400)
        conn = connect()
        try:
            record = store.set_agent_setting(
                conn, agent_arg, key, value, actor=_actor_name()
            )
        except ValueError as exc:
            return _error(str(exc), 400)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="agent_setting_set",
            details=(
                f"{record['key']}={record['value']} "
                f"scope={record['agent_id'] or '(глобально)'}"
            ),
        )
        return jsonify({"ok": True, "setting": record}), 200

    @app.delete("/api/admin/v1/settings")
    def admin_settings_unset():
        """Сбросить настройку области (аналог ``config reset``)."""
        key = (request.args.get("key") or "").strip()
        agent_arg = (request.args.get("agent") or "").strip()
        if not key:
            return _error("Не задан параметр key", 400)
        conn = connect()
        try:
            removed = store.unset_agent_setting(
                conn, agent_arg, key, actor=_actor_name()
            )
        finally:
            conn.close()
        if not removed:
            return _error(f"Настройка {key} не найдена", 404)
        _audit(
            actor=_actor_name(), action="agent_setting_reset",
            details=f"{key} scope={agent_arg or '(глобально)'}",
        )
        return jsonify({
            "ok": True, "key": key, "scope": agent_arg or "(глобально)",
        }), 200

    @app.get("/api/admin/v1/keys")
    def admin_keys_list():
        """Список API-ключей (аналог ``key list``; хеши никогда не уходят)."""
        conn = connect()
        try:
            keys = auth.list_api_keys(conn)
        finally:
            conn.close()
        return jsonify({"ok": True, "keys": keys, "total": len(keys)}), 200

    @app.post("/api/admin/v1/keys")
    def admin_keys_create():
        """Выпуск API-ключа (аналог ``key create``); ключ — один раз."""
        data = _admin_body()
        role = str(data.get("role") or "").strip()
        label = str(data.get("label") or "").strip()
        ttl_days = data.get("ttl_days")
        if ttl_days is not None:
            try:
                ttl_days = int(ttl_days)
            except (TypeError, ValueError):
                return _error("Поле ttl_days должно быть целым числом", 400)
        conn = connect()
        try:
            raw_key, expires_at = auth.create_api_key(
                conn, role=role, label=label, ttl_days=ttl_days
            )
        except auth.AuthError as exc:
            return _error(str(exc), 400)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="api_key_create",
            details=f"role={role} label={label or '—'}",
        )
        return jsonify({
            "ok": True, "key": raw_key, "role": role,
            "label": label, "expires_at": expires_at,
        }), 201

    @app.post("/api/admin/v1/keys/<int:key_id>/revoke")
    def admin_keys_revoke(key_id):
        """Отзыв API-ключа (аналог ``key revoke <id>``)."""
        conn = connect()
        try:
            revoked = auth.revoke_api_key(conn, key_id)
        finally:
            conn.close()
        if not revoked:
            return _error(
                f"Ключ {key_id} не найден или уже отозван", 404
            )
        _audit(
            actor=_actor_name(), action="api_key_revoke",
            details=f"key_id={key_id}",
        )
        return jsonify({"ok": True, "key_id": key_id}), 200

    @app.post("/api/admin/v1/builds")
    def admin_builds_upload():
        """Загрузка сборки агента по HTTP (направление 6.4, фаза 2).

        ``multipart/form-data``: поле ``file`` — zip-архив, поля
        ``version`` (обязательное), ``notes``, ``promote`` ("true" —
        сразу назначить целевой сборкой). Архив сохраняется во
        временный файл и регистрируется через ``store.add_agent_build``
        (SHA256 и размер считает сервер). 400 — нет файла, нет версии,
        не ZIP или дубликат версии; 413 — тело больше лимита.
        """
        upload = request.files.get("file")
        if upload is None or not (upload.filename or "").strip():
            return _error("Поле 'file' с zip-архивом обязательно", 400)
        version = str(request.form.get("version") or "").strip()
        if not version:
            return _error("Поле 'version' обязательно", 400)
        notes = str(request.form.get("notes") or "")
        promote = str(request.form.get("promote") or "").lower() in (
            "true", "1", "yes", "on"
        )
        safe_name = os.path.basename(str(upload.filename or "build.zip"))
        tmp_dir = tempfile.mkdtemp(prefix="ncheck-build-")
        tmp_path = os.path.join(tmp_dir, safe_name)
        try:
            upload.save(tmp_path)
            conn = connect()
            try:
                build = store.add_agent_build(
                    conn, store_path, tmp_path, version,
                    notes=notes, actor=_actor_name(),
                )
                if promote:
                    build = store.set_target_build(
                        conn, build["id"], actor=_actor_name()
                    )
            finally:
                conn.close()
        except ValueError as exc:
            return _error(str(exc), 400)
        except OSError as exc:
            logger.error("Не удалось сохранить загруженную сборку: %s", exc)
            return _error("Не удалось сохранить файл сборки", 500)
        finally:
            try:
                os.remove(tmp_path)
                os.rmdir(tmp_dir)
            except OSError:
                pass
        _audit(
            actor=_actor_name(), action="agent_build_upload_http",
            details=(f"id={build['id']} version={build['version']} "
                     f"promote={promote}"),
        )
        logger.info(
            "Сборка загружена через API: версия=%s, id=%d",
            build["version"], build["id"],
        )
        return jsonify({"ok": True, "build": build}), 200

    @app.post("/api/admin/v1/builds/<int:build_id>/promote")
    def admin_builds_promote(build_id):
        """Назначить сборку целевой (аналог ``agent build promote``)."""
        conn = connect()
        try:
            build = store.set_target_build(
                conn, build_id, actor=_actor_name()
            )
        except ValueError as exc:
            return _error(str(exc), 404)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="agent_build_promote",
            details=f"build_id={build_id}",
        )
        return jsonify({"ok": True, "build": build}), 200

    @app.delete("/api/admin/v1/builds/<int:build_id>")
    def admin_builds_delete(build_id):
        """Удалить сборку: файл и запись (аналог ``agent build delete``)."""
        conn = connect()
        try:
            deleted = store.delete_agent_build(
                conn, build_id, db_path=store_path, actor=_actor_name()
            )
        finally:
            conn.close()
        if not deleted:
            return _error(f"Сборка {build_id} не найдена", 404)
        _audit(
            actor=_actor_name(), action="agent_build_delete",
            details=f"build_id={build_id}",
        )
        return jsonify({"ok": True, "build_id": build_id}), 200

    @app.post("/api/admin/v1/builds/sync")
    def admin_builds_sync():
        """Синхронизация сборок агентов из репозитория (план 4.5).

        Источник — GitHub Releases репозитория из конфига
        ``agent-updates.source_repo`` (переопределяется телом
        ``{"repo": "owner/name"}``). Asset-ы агентов
        ``ncheck-agent-win64-*.zip`` скачиваются, получают SHA256 и
        регистрируются в ``agent_builds`` (дедупликация по версии;
        ``is_target=0`` — promote остаётся ручной операцией). 400 —
        репозиторий не задан/некорректен; 502 — ошибка GitHub
        (токен/сеть). Операция пишется в журнал аудита.
        """
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = {}
        repo = str(data.get("repo") or "").strip() or str(
            settings.get("agent-updates.source_repo") or "").strip()
        if not repo:
            return _error(
                "Репозиторий-источник не настроен: заполните "
                "agent-updates.source_repo в config.toml или передайте "
                "{\"repo\": \"owner/name\"} в теле запроса", 400
            )
        token = build_sync.get_token(
            settings.get("agent-updates.token_env"))
        conn = connect()
        try:
            try:
                result = build_sync.sync_builds(conn, store_path, repo,
                                                token=token)
            except build_sync.GitHubSyncError as exc:
                logger.warning(
                    "Синхронизация сборок из %s не выполнена: %s", repo, exc)
                return _error(f"Ошибка синхронизации: {exc}", 502)
            except ValueError as exc:
                return _error(str(exc), 400)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="agent_build_sync",
            details=(f"repo={repo} found={result['found']} "
                     f"registered={result['registered']} "
                     f"skipped={result['skipped']}"),
        )
        return jsonify({"ok": True, "sync": result}), 200

    @app.post("/api/admin/v1/scan-dispatch/assignments")
    def admin_scan_dispatch_assign():
        """Назначить сегмент агенту (пункт 5.1, роль admin).

        Тело: ``{"subnet": "10.0.0.0/24", "agent_id": "...", "note":
        "..."}``. Один активный сегмент не может быть назначен двум
        агентам (409 при конфликте). Операция пишется в журнал аудита.
        """
        data = _admin_body()
        subnet = data.get("subnet")
        agent_id = data.get("agent_id")
        if not isinstance(subnet, str) or not subnet.strip():
            return _error(
                "Поле subnet должно быть непустой строкой (CIDR)", 400
            )
        if not isinstance(agent_id, str) or not agent_id.strip():
            return _error(
                "Поле agent_id должно быть непустой строкой", 400
            )
        conn = connect()
        try:
            assignment = store.create_scan_assignment(
                conn, subnet, agent_id,
                actor=_actor_name(),
                note=str(data.get("note") or "")[:500],
            )
        except store.DispatchNotFound as exc:
            return _error(str(exc), 404)
        except store.DispatchConflict as exc:
            return _error(str(exc), 409)
        except store.DispatchError as exc:
            return _error(str(exc), 400)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="scan_dispatch_assign",
            details=(f"assignment_id={assignment['id']} "
                     f"subnet={assignment['subnet']} "
                     f"agent_id={agent_id}"),
            ip=request.remote_addr or "",
        )
        logger.info(
            "Сегмент назначен агенту через API: subnet=%s, agent_id=%s",
            assignment["subnet"], agent_id,
        )
        return jsonify({"ok": True, "assignment": assignment}), 200

    @app.post("/api/admin/v1/scan-dispatch/assignments/<int:assignment_id>/revoke")
    def admin_scan_dispatch_revoke(assignment_id):
        """Отозвать активное назначение (пункт 5.1, роль admin).

        Сегмент возвращается в нераспределённые и может быть назначен
        другому агенту. 404 — назначение не найдено; 409 — назначение
        уже завершено/отозвано. Операция пишется в журнал аудита.
        """
        conn = connect()
        try:
            assignment = store.revoke_scan_assignment(
                conn, assignment_id, actor=_actor_name()
            )
        except store.DispatchNotFound as exc:
            return _error(str(exc), 404)
        except store.DispatchError as exc:
            return _error(str(exc), 409)
        finally:
            conn.close()
        _audit(
            actor=_actor_name(), action="scan_dispatch_revoke",
            details=f"assignment_id={assignment_id} "
                    f"subnet={assignment['subnet']}",
            ip=request.remote_addr or "",
        )
        logger.info(
            "Назначение отозвано через API: id=%d, subnet=%s",
            assignment_id, assignment["subnet"],
        )
        return jsonify({"ok": True, "assignment": assignment}), 200

    @app.errorhandler(404)
    def not_found(_exc):
        if request.path.startswith("/api/"):
            return _error("Маршрут API не найден", 404)
        return Response("Не найдено", status=404, mimetype="text/plain")

    @app.errorhandler(405)
    def method_not_allowed(_exc):
        if request.path.startswith("/api/"):
            return _error("Метод не поддерживается", 405)
        return Response("Метод не поддерживается", status=405,
                        mimetype="text/plain")

    @app.errorhandler(413)
    def too_large(_exc):
        return _error("Запрос слишком большой (лимит 64 МБ)", 413)

    return app
