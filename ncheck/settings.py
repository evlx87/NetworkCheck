#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkCheck — загрузка конфигурации.

Поддерживаются:
• встроенные значения по умолчанию;
• файл config.toml;
• переменные окружения;
• явное указание файла конфигурации через NCHECK_CONFIG.

Приоритет:
    встроенные значения -> config.toml -> переменные окружения

Аргументы CLI имеют приоритет над конфигурацией, так как передаются
в argparse отдельно.

Уровень логирования можно задать переменной окружения NCHECK_LOG_LEVEL
(имя уровня или целое число); см. :func:`env_log_level`. Значение не
входит в DEFAULT_CONFIG и на sync-тест config.toml.example не влияет.
"""

import copy
import logging
import os
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None

logger = logging.getLogger(__name__)


DEFAULT_CONFIG = {
    "scan": {
        "subnet": "172.30.96.0/20",
        # Список подсетей для скана (этап 3.5). Пустой список — сканируется
        # scan.subnet. Значения проверяются как CIDR, дубликаты отсеиваются.
        "subnets": [],
        "passive_timeout": 0,
        "ports": "1-1000",
        "nmap_args": "-T4 -sS",
        "inspect_ports": "1-65535",
        "enrich_mode": "fast",
    },
    "storage": {
        "history_file": "scan_history.json",
        "known_devices_file": "known_devices.json",
        "logs_dir": "logs",
        "database": "ncheck.db",
    },
    "reports": {
        "default_excel": "network_report.xlsx",
    },
    # Резервное копирование базы данных (направление 3, п. 3.3).
    "backup": {
        # Периодическое копирование БД в фоне сервера (serve).
        "enabled": False,
        # Периодичность копий, часы.
        "interval_hours": 24,
        # Сколько последних копий хранить (ротация старых).
        "keep": 7,
        # Каталог копий; пусто — <каталог БД>/backups.
        "dir": "",
        # Проверять PRAGMA integrity_check до и после копии.
        "integrity_check": True,
    },
    # Распределённое сканирование агентами (пункт 5.1 плана развития):
    # сервер назначает подсети enrolled-агентам, агенты сканируют свои
    # сегменты и отправляют результаты на сервер. Выключено по умолчанию.
    "scan_dispatch": {
        # Главный переключатель: false — сервер не выдаёт агентам
        # сегменты (назначения можно создавать, но задачи не выдаются).
        "enabled": False,
        # Время жизни заявки сегмента на агента, секунды: если результат
        # не пришёл за этот срок, назначение может быть выдано снова
        # (агент мог упасть между получением задачи и отправкой отчёта).
        "claim_ttl_seconds": 3600,
    },
    "server": {
        "host": "127.0.0.1",
        "port": 8080,
        # Второй слушатель только для эндпоинтов агентов
        # (/api/v1/agents/*) — сетевая изоляция контура агентов от
        # дашборда/API. 0 — выключено (один порт, как раньше); при
        # включении serve поднимает второй слушатель с фильтром путей.
        # Переопределяется флагом serve --agents-port и переменной
        # окружения NCHECK_SERVER_AGENTS_PORT.
        "agents_port": 0,
        "scan_interval_seconds": 600,
        "agent_stale_after_seconds": 900,
        # Интервал отчётов агента по умолчанию, секунды (направление
        # 6.2). Сервер отдаёт его агенту через GET /api/v1/agents/config;
        # переопределение — в БД: ncheck-server agent config set.
        "agent_report_interval_seconds": 300,
        "auto_scan": True,
        # Сканировать ли открытые порты в фоновых сканах сервера
        # (serve/scheduler). Результат виден в дашборде: колонка «Порты»
        # в активах, карточка устройства и отчёты по скану. Требует nmap;
        # переопределяется флагом --enable-ports.
        "auto_scan_ports": False,
        # Включать ли веб-дашборд («/») вместе с API. False — режим
        # «только API»: страница дашборда не отдаётся (404), работают
        # только /api/*. Переопределяется флагом serve --no-dashboard;
        # переменная окружения: NCHECK_SERVER_DASHBOARD.
        "dashboard_enabled": True,
        "report_history_limit": 100,
        # Аутентификация /api/* API-ключами RBAC (этап 4.1, R26).
        # False оставляет API открытым (прежняя модель) — только для
        # доверенной локальной сети.
        "auth_required": True,
        # Хранение записей журнала аудита в днях; 0 — не удалять.
        "audit_retention_days": 90,
        # Rate limiting /api/* и регистрации (этап 4.2, R26): при
        # превышении — 429 с заголовком Retry-After.
        "rate_limit_enabled": True,
        "api_rate_limit_per_minute": 300,
        "enroll_attempts": 10,
        "enroll_window_minutes": 15,
        # Срок действия заявки на регистрацию (часы): сколько
        # времени у администратора есть на её одобрение.
        "enroll_request_ttl_hours": 24,
        # Срок жизни постоянного токена агента в днях; 0 — бессрочно.
        "agent_token_ttl_days": 0,
        # mTLS для агентов (направление 4, п. 4.2): клиентский ЦС,
        # которым сервер проверяет сертификаты агентов. Применяется
        # встроенным TLS-сервером (waitress TLS не терминирует — см.
        # docs/deployment.md, раздел «mTLS для агентов»).
        "ssl": {
            "client_ca_file": "",
            "require_client_cert": False,
        },
        # Срок жизни серверной сессии дашборда в часах (пункт 4.8):
        # вход по API-ключу (POST /api/login) создаёт сессию с
        # httpOnly-cookie; срок продлевается по активности.
        "session_ttl_hours": 12,
    },
    "retention": {
        "known_retention_days": 90,
        # Направление 3, п. 3.4 «Retention/rollup»: месячные агрегаты
        # (monthly_stats) и сжатие старых строк scan_devices.
        # Общий выключатель периодической задачи сервера (serve):
        # False — роллап и сжатие по расписанию не выполняются
        # (консервативный дефолт: ничего не удаляется, пока явно не
        # включено). Ручной запуск — CLI `ncheck db retention`.
        "enabled": False,
        # Считать/поддерживать месячные агрегаты monthly_stats
        # (идемпотентный пересчёт/добор месяцев).
        "rollup": True,
        # Сколько месяцев истории scan_devices хранить; 0 — не удалять.
        # Перед удалением агрегаты за удаляемые месяцы пересчитываются
        # и сохраняются в monthly_stats (тренды не теряются).
        "scan_devices_keep_months": 0,
        # Периодичность задачи ретенции в фоне сервера, часы.
        "interval_hours": 24,
    },
    # Топология и локация (направление 5, п. 5.3): SNMP-опрос
    # управляемых коммутаторов (ifTable + FDB-таблица моста) и
    # привязка устройств к портам.
    "topology": {
        # Опрос коммутаторов после серверного скана (serve/scheduler).
        # Ручной запуск (ncheck topology poll) от флага не зависит.
        "enabled": False,
        # IP управляемых коммутаторов для опроса.
        "switches": [],
        # Community SNMP v2c, перебираются по очереди.
        "communities": ["public"],
        # Таймаут SNMP-запроса, секунды.
        "timeout": 2,
    },
    # Отчёт о свободных IP-адресах (направление 1 плана развития).
    "free_ips": {
        # Адреса, исключаемые из «свободных»: шлюзы, DHCP-пулы, серверное
        # оборудование. Форматы: «10.0.0.1», «10.0.0.0/28»,
        # «10.0.0.10-10.0.0.20». Применяются ко всем подсетям отчёта.
        "reserved": [],
        # Порог занятости подсети (доля 0..1): при превышении после
        # скана пишется событие SUBNET_BUSY (входит в список
        # уведомлений по умолчанию); <= 0 — проверка отключена.
        "notify_threshold": 0.85,
    },
    "certificates": {
        # Направление 2, п. 2.3: порог предупреждения об истечении
        # TLS-сертификатов, дни. Если сертификат истекает в пределах этого
        # срока (или уже истёк), пишется событие CERT_EXPIRING (с
        # дедупликацией по notifications.dedup_window_hours).
        "warn_days": 30,
    },
    # Подгрузка сборок агентов из репозитория (план v2.4.x, п. 4.5):
    # дополнительный источник сборок agent_builds — GitHub Releases
    # указанного репозитория (asset-ы ncheck-agent-win64-*.zip).
    # Pull-модель агентов не меняется: сервер по-прежнему выдаёт
    # целевую сборку сам; promotion (is_target) остаётся ручной операцией.
    "agent-updates": {
        # Репозиторий в формате "owner/name" (например,
        # "evlx87/NetworkCheck"); пусто — синхронизация выключена.
        "source_repo": "",
        # Имя переменной окружения с GitHub-токеном: нужен для
        # приватных репозиториев и обхода лимитов API. Сам токен в
        # конфиг не хранится; пустое имя/значение — анонимные запросы.
        "token_env": "",
        # Фоновая синхронизация вместе с сервером (serve); по
        # умолчанию выключена (ручной запуск — ncheck-server agent
        # build sync, кнопка «Сборки» GUI или POST
        # /api/admin/v1/builds/sync).
        "auto_sync": False,
        # Периодичность фоновой синхронизации, часы.
        "interval_hours": 24,
    },
    "notifications": {
        # Доставка уведомлений о сетевых событиях (этап 3.3, R24).
        "enabled": True,
        # Типы событий для уведомления (таблица events); SUBNET_BUSY —
        # заполнение подсети выше free_ips.notify_threshold,
        # CERT_EXPIRING — истекающие TLS-сертификаты (п. 2.3),
        # SSH_KEY_CHANGED — сменился SSH host-key устройства (п. 2.4),
        # API_KEY_EXPIRING — истекающие API-ключи (п. 4.4).
        "events": ["IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE",
                   "SUBNET_BUSY", "CERT_EXPIRING",
                   "SSH_KEY_CHANGED", "API_KEY_EXPIRING"],
        # Окно дедупликации событий, часы: повторное то же состояние
        # не создаёт новое событие чаще, чем раз в окно.
        "dedup_window_hours": 24,
        # Webhook: POST JSON на URL.
        "webhook_url": "",
        "webhook_timeout_seconds": 10,
        # E-mail через SMTP.
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "smtp_from": "",
        "smtp_to": "",
        "smtp_starttls": True,
        "smtp_ssl": False,
        # Telegram Bot API.
        "telegram_bot_token": "",
        "telegram_chat_id": "",
    },
    "limits": {
        "chunk_size": 64,
        "chunk_timeout": 1.0,
        "hostname_timeout": 1,
        "netbios_max_workers": 20,
        "arp_workers": 4,
        "enrich_max_concurrent": 32,
    },
}


_CONFIG = None
_CONFIG_PATH = None


def _merge(base, override):
    """Рекурсивно объединяет словари.

    Значения из override заменяют значения из base.
    Вложенные словари объединяются.
    """
    result = copy.deepcopy(base)

    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)

    return result


def _set_nested(cfg, path, value):
    """Устанавливает значение во вложенном словаре.

    Пример:
        _set_nested(cfg, ("scan", "subnet"), "10.0.0.0/24")
    """
    node = cfg

    for key in path[:-1]:
        node = node.setdefault(key, {})

    node[path[-1]] = value


def _to_bool(value):
    """Преобразует строку из переменной окружения в bool."""
    return str(value).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
        "y",
    }


def _split_list(value):
    """Строка через запятую -> список строк (NCHECK_SUBNETS и аналоги)."""
    return [part.strip() for part in str(value).split(",") if part.strip()]


# Подстроки имени ключа, по которым значение считается секретом
# (пароль, токен, ключ API...). Используется только для маскировки
# сводки конфигурации в логах.
_SECRET_KEY_PARTS = ("password", "token", "secret", "key")


def _masked_summary(cfg):
    """Структура конфигурации для логов: непустые секреты заменены на '***'.

    Секретным считается ключ, содержащий одну из подстрок
    :data:`_SECRET_KEY_PARTS` (регистронезависимо). Пустые значения
    остаются как есть — секрета в них нет. Уровня вложенности и
    содержимого URL-значений (например, token внутри webhook_url)
    маскировка по имени ключа не касается.
    """
    if isinstance(cfg, dict):
        result = {}
        for key, value in cfg.items():
            if (isinstance(value, str) and value
                    and any(part in str(key).lower()
                            for part in _SECRET_KEY_PARTS)):
                result[key] = "***"
            else:
                result[key] = _masked_summary(value)
        return result
    return cfg


def env_log_level(default=None):
    """Уровень логирования из переменной окружения ``NCHECK_LOG_LEVEL``.

    Принимает имя уровня (debug/info/warning/error/critical, регистр
    не важен) или целое число. Возвращает ``default``, если переменная
    не задана, пуста или некорректна (тогда пишется предупреждение).
    """
    raw = os.environ.get("NCHECK_LOG_LEVEL", "").strip()
    if not raw:
        return default

    named = {
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warning": logging.WARNING,
        "error": logging.ERROR,
        "critical": logging.CRITICAL,
    }
    level = named.get(raw.lower())
    if level is not None:
        return level

    try:
        return int(raw)
    except ValueError:
        logger.warning(
            "NCHECK_LOG_LEVEL имеет некорректное значение %r — "
            "используется уровень по умолчанию", raw,
        )
        return default


def _apply_env(cfg):
    """Применяет переменные окружения к конфигурации."""
    mapping = {
        "NCHECK_SUBNET": (("scan", "subnet"), str),
        "NCHECK_SUBNETS": (("scan", "subnets"), _split_list),
        "NCHECK_PASSIVE_TIMEOUT": (("scan", "passive_timeout"), int),
        "NCHECK_PORTS": (("scan", "ports"), str),
        "NCHECK_NMAP_ARGS": (("scan", "nmap_args"), str),
        "NCHECK_INSPECT_PORTS": (("scan", "inspect_ports"), str),
        "NCHECK_ENRICH_MODE": (("scan", "enrich_mode"), str),

        "NCHECK_HISTORY_FILE": (("storage", "history_file"), str),
        "NCHECK_KNOWN_FILE": (("storage", "known_devices_file"), str),
        "NCHECK_LOGS_DIR": (("storage", "logs_dir"), str),
        "NCHECK_DB": (("storage", "database"), str),

        "NCHECK_DEFAULT_REPORT": (("reports", "default_excel"), str),

        "NCHECK_SCAN_DISPATCH_ENABLED": (
            ("scan_dispatch", "enabled"), _to_bool
        ),
        "NCHECK_SCAN_DISPATCH_CLAIM_TTL": (
            ("scan_dispatch", "claim_ttl_seconds"), int
        ),

        "NCHECK_SERVER_HOST": (("server", "host"), str),
        "NCHECK_SERVER_PORT": (("server", "port"), int),
        "NCHECK_SERVER_AGENTS_PORT": (
            ("server", "agents_port"), int
        ),
        "NCHECK_SERVER_SCAN_INTERVAL": (
            ("server", "scan_interval_seconds"), int
        ),
        "NCHECK_SERVER_AGENT_STALE_AFTER": (
            ("server", "agent_stale_after_seconds"), int
        ),
        "NCHECK_SERVER_AUTO_SCAN": (("server", "auto_scan"), _to_bool),
        "NCHECK_SERVER_AUTO_SCAN_PORTS": (
            ("server", "auto_scan_ports"), _to_bool
        ),
        "NCHECK_SERVER_DASHBOARD": (
            ("server", "dashboard_enabled"), _to_bool
        ),
        "NCHECK_SERVER_AUTH_REQUIRED": (("server", "auth_required"), _to_bool),
        "NCHECK_SERVER_AUDIT_RETENTION_DAYS": (
            ("server", "audit_retention_days"), int
        ),
        "NCHECK_SERVER_REPORT_HISTORY_LIMIT": (
            ("server", "report_history_limit"), int
        ),
        "NCHECK_SERVER_RATE_LIMIT_ENABLED": (
            ("server", "rate_limit_enabled"), _to_bool
        ),
        "NCHECK_SERVER_API_RATE_LIMIT_PER_MIN": (
            ("server", "api_rate_limit_per_minute"), int
        ),
        "NCHECK_SERVER_ENROLL_ATTEMPTS": (
            ("server", "enroll_attempts"), int
        ),
        "NCHECK_SERVER_ENROLL_WINDOW_MINUTES": (
            ("server", "enroll_window_minutes"), int
        ),
        "NCHECK_SERVER_ENROLL_REQUEST_TTL_HOURS": (
            ("server", "enroll_request_ttl_hours"), int
        ),
        "NCHECK_SERVER_AGENT_TOKEN_TTL_DAYS": (
            ("server", "agent_token_ttl_days"), int
        ),
        "NCHECK_SERVER_CLIENT_CA": (
            ("server", "ssl", "client_ca_file"), str
        ),
        "NCHECK_SERVER_REQUIRE_CLIENT_CERT": (
            ("server", "ssl", "require_client_cert"), _to_bool
        ),
        "NCHECK_SERVER_SESSION_TTL_HOURS": (
            ("server", "session_ttl_hours"), int
        ),

        "NCHECK_RETENTION_DAYS": (("retention", "known_retention_days"), int),
        "NCHECK_CERT_WARN_DAYS": (("certificates", "warn_days"), int),

        "NCHECK_NOTIFY_ENABLED": (("notifications", "enabled"), _to_bool),
        "NCHECK_NOTIFY_WEBHOOK_URL": (("notifications", "webhook_url"), str),
        "NCHECK_NOTIFY_DEDUP_HOURS": (
            ("notifications", "dedup_window_hours"), float
        ),
        "NCHECK_NOTIFY_SMTP_HOST": (("notifications", "smtp_host"), str),
        "NCHECK_NOTIFY_SMTP_PORT": (("notifications", "smtp_port"), int),
        "NCHECK_NOTIFY_SMTP_FROM": (("notifications", "smtp_from"), str),
        "NCHECK_NOTIFY_SMTP_TO": (("notifications", "smtp_to"), str),
        "NCHECK_NOTIFY_TELEGRAM_TOKEN": (
            ("notifications", "telegram_bot_token"), str
        ),
        "NCHECK_NOTIFY_TELEGRAM_CHAT": (
            ("notifications", "telegram_chat_id"), str
        ),

        "NCHECK_CHUNK_SIZE": (("limits", "chunk_size"), int),
        "NCHECK_CHUNK_TIMEOUT": (("limits", "chunk_timeout"), float),
        "NCHECK_HOSTNAME_TIMEOUT": (("limits", "hostname_timeout"), int),
        "NCHECK_NETBIOS_MAX_WORKERS": (("limits", "netbios_max_workers"), int),
        "NCHECK_ARP_WORKERS": (("limits", "arp_workers"), int),
        "NCHECK_ENRICH_MAX_CONCURRENT": (
            ("limits", "enrich_max_concurrent"), int
        ),
    }

    for env_name, mapping_item in mapping.items():
        if env_name not in os.environ:
            continue

        raw_value = os.environ[env_name]

        if raw_value == "":
            continue

        path, caster = mapping_item

        try:
            value = caster(raw_value)
        except Exception as e:
            logger.error(
                "Переменная окружения %s имеет некорректное значение: %r",
                env_name, raw_value,
            )
            raise ValueError(
                f"Переменная окружения {env_name} имеет некорректное значение: {raw_value!r}"
            ) from e

        _set_nested(cfg, path, value)

    return cfg


#: Системный конфигурационный файл установки ``deploy/setup_ubuntu.sh``.
#: Проверяется последним, чтобы явный путь, ``NCHECK_CONFIG`` и локальные
#: файлы имели приоритет над системным.
SYSTEM_CONFIG_PATH = Path("/etc/ncheck/config.toml")


def find_config_file(explicit=None):
    """Ищет файл конфигурации.

    Порядок поиска:
    1. Явно указанный путь.
    2. Переменная окружения NCHECK_CONFIG.
    3. ./config.toml
    4. $CWD/config.toml
    5. ~/.config/ncheck/config.toml
    6. /etc/ncheck/config.toml (системная установка deploy/setup_ubuntu.sh)

    Возвращает Path или None.
    Если explicit указан, но файл не найден — бросает FileNotFoundError.
    """
    # Явно переданный путь — не просто первый кандидат в цепочке fallback:
    # пользователь ожидает ошибку, а не загрузку совсем другого конфига.
    if explicit:
        candidate = Path(explicit).expanduser()
        try:
            candidate = candidate.resolve()
        except Exception:
            candidate = Path(candidate)
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"Файл конфигурации не найден: {explicit}")

    candidates = []

    env_path = os.getenv("NCHECK_CONFIG")
    if env_path:
        candidates.append(Path(env_path).expanduser())

    candidates.extend([
        Path("config.toml"),
        Path.cwd() / "config.toml",
        Path.home() / ".config" / "ncheck" / "config.toml",
    ])
    # Системная установка (/opt/ncheck + systemd): CLI по симлинку в
    # /usr/local/bin должен находить тот же конфиг, что и сервис.
    candidates.append(SYSTEM_CONFIG_PATH)

    seen = set()

    for candidate in candidates:
        try:
            candidate = candidate.resolve()
        except Exception:
            candidate = Path(candidate)

        if candidate in seen:
            continue

        seen.add(candidate)

        if candidate.is_file():
            return candidate

    return None


def load_config(path=None, force=False):
    """Загружает конфигурацию.

    Если конфигурация уже загружена и force=False, возвращает кэш.
    """
    global _CONFIG
    global _CONFIG_PATH

    if _CONFIG is not None and not force:
        return _CONFIG

    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg_path = find_config_file(path)

    if cfg_path is not None:
        if tomllib is None:
            raise RuntimeError(
                "Не найден модуль для чтения TOML. "
                "Для Python < 3.11 установите: pip install tomli"
            )

        try:
            with open(cfg_path, "rb") as fh:
                file_cfg = tomllib.load(fh)
        except Exception as e:
            logger.error(
                "Не удалось разобрать файл конфигурации %s: %s", cfg_path, e
            )
            raise RuntimeError(
                f"Не удалось разобрать файл конфигурации {cfg_path}: {e}"
            ) from e

        cfg = _merge(cfg, file_cfg)
        _CONFIG_PATH = str(cfg_path)
    else:
        _CONFIG_PATH = None

    cfg = _apply_env(cfg)

    if logger.isEnabledFor(logging.DEBUG):
        logger.debug(
            "Конфигурация загружена: файл %s; активные значения: %s",
            _CONFIG_PATH or "отсутствует (дефолты + окружение)",
            _masked_summary(cfg),
        )

    _CONFIG = cfg
    return cfg


def get_config():
    """Возвращает текущую конфигурацию."""
    return load_config()


def reset_settings():
    """Сбрасывает кэш конфигурации.

    Нужен тестам и смене NCHECK_CONFIG во время работы процесса:
    следующий get_config() перечитает файл заново.
    """
    global _CONFIG
    global _CONFIG_PATH

    _CONFIG = None
    _CONFIG_PATH = None
    return load_config(force=True)


def config_path():
    """Возвращает путь к использованному файлу конфигурации или None."""
    if _CONFIG is None:
        load_config()

    return _CONFIG_PATH


def _lookup_default(dotted):
    """Ищет путь в ``DEFAULT_CONFIG``. Возвращает ``(значение, найден)``."""
    node = DEFAULT_CONFIG

    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None, False

        node = node[part]

    return copy.deepcopy(node), True


def get(dotted, default=None):
    """Достаёт значение по строке вида 'scan.subnet'.

    Единственный источник дефолтов — ``DEFAULT_CONFIG`` (R10): если
    пути нет в загруженной конфигурации, значение берётся оттуда;
    только если там тоже нет — возвращается ``default``. Вызовы не
    должны дублировать дефолты литералами.
    """
    cfg = get_config()
    node = cfg

    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            value, found = _lookup_default(dotted)
            return value if found else default

        node = node[part]

    return node


def get_scan_subnets():
    """Список подсетей для сканирования (этап 3.5, мультиподсети).

    Приоритет: ``scan.subnets`` (список CIDR); если список пуст —
    ``scan.subnet``. Значения нормализуются через ``ipaddress``
    (строгое совпадение не требуется), дубликаты отсеиваются, порядок
    сохраняется. Некорректный CIDR вызывает ``ValueError`` с именем
    проблемы. Переменная окружения ``NCHECK_SUBNETS`` — список через
    запятую.
    """
    import ipaddress

    subnets = get("scan.subnets") or []
    if isinstance(subnets, str):
        subnets = _split_list(subnets)
    if not subnets:
        subnets = [get("scan.subnet")]

    result = []
    seen = set()
    for raw in subnets:
        subnet = str(raw).strip()
        if not subnet:
            continue
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Некорректная подсеть {subnet!r}: {exc}"
            ) from exc
        canonical = str(network)
        if canonical in seen:
            continue
        seen.add(canonical)
        result.append(canonical)

    if not result:
        raise ValueError(
            "Не задана ни одна подсеть: заполните scan.subnet или "
            "scan.subnets (или NCHECK_SUBNETS)"
        )
    return result


def as_dict():
    """Возвращает копию текущей конфигурации."""
    return copy.deepcopy(get_config())


# ---------- Быстрая самопроверка ----------
if __name__ == "__main__":
    import json

    cfg = load_config(force=True)

    print(f"Config file: {config_path() or 'built-in defaults'}")
    print(json.dumps(cfg, ensure_ascii=False, indent=2))
