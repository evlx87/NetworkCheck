#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Генерация config.toml.example и сниппета README из DEFAULT_CONFIG (R10).

Единственный источник дефолтов — ``ncheck.settings.DEFAULT_CONFIG``.
Комментарии живут в этом скрипте (карта ``COMMENTS``), поэтому
править файлы нужно только через генератор:

    .venv/bin/python scripts/gen_config_example.py          # перезаписать
    .venv/bin/python scripts/gen_config_example.py --check  # проверка (CI)

Рассинхрон дополнительно ловит тест ``tests/test_config_sync.py``.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ncheck.settings import DEFAULT_CONFIG  # noqa: E402

EXAMPLE_PATH = ROOT / "config.toml.example"
README_PATH = ROOT / "README.md"

MARKER_START = "<!-- NETWORKCHECK:CONFIG-SNIPPET:START -->"
MARKER_END = "<!-- NETWORKCHECK:CONFIG-SNIPPET:END -->"

EXAMPLE_HEADER = """\
# ============================================================
# NetworkCheck — пример конфигурации
# ============================================================
# Файл ГЕНЕРИРУЕТСЯ автоматически из settings.DEFAULT_CONFIG
# скриптом scripts/gen_config_example.py — не правьте его вручную:
# изменения будут перезаписаны. Меняйте дефолты в коде или карту
# комментариев в скрипте, затем пересоздавайте файл:
#
#   .venv/bin/python scripts/gen_config_example.py
#
# Скопируйте файл в config.toml:
#
#   cp config.toml.example config.toml
#
# Приоритет настроек:
# 1. Встроенные значения по умолчанию
# 2. Файл config.toml
# 3. Переменные окружения
# 4. Аргументы командной строки
# ============================================================"""

# Карта комментариев: section -> key -> {"pre": [...], "post": [...]}.
# Строки добавляются перед/после пары ключ=значение с префиксом "# ".
COMMENTS = {
    "scan": {
        "subnet": {"pre": ["Целевая подсеть для сканирования"], "post": []},
        "subnets": {
            "pre": [
                "Список подсетей для сканирования (этап 3.5). Если заполнен — сканируются",
                "все перечисленные сети (по отдельности, данные не смешиваются); при пустом",
                "списке используется subnet. Переменная окружения: NCHECK_SUBNETS (через",
                "запятую). Идентификация устройств общая: сначала по MAC, затем по IP.",
            ],
            "post": [
                'subnets = ["172.30.96.0/20", "192.168.50.0/24"]',
                "IPv6-подсети тоже допустимы (этап 3.6): обнаружение пассивное —",
                "по NDP/mDNS-трафику за passive_timeout секунд; при 0 используется 15 с.",
                'subnets = ["2001:db8::/64"]',
            ],
        },
        "passive_timeout": {
            "pre": ["Пассивное наблюдение в секундах.", "0 — отключено."],
            "post": [],
        },
        "ports": {"pre": ["Диапазон портов для обычного скана"], "post": []},
        "nmap_args": {"pre": ["Аргументы для nmap"], "post": []},
        "inspect_ports": {
            "pre": ["Диапазон портов для режима инспекции --ip"],
            "post": [],
        },
        "enrich_mode": {
            "pre": ["Режим обогащения: fast | normal | deep"],
            "post": [],
        },
    },
    "storage": {
        "history_file": {
            "pre": ["Файл истории сканирований", "(legacy: только для миграции в SQLite)"],
            "post": [],
        },
        "known_devices_file": {
            "pre": ["Файл известных устройств", "(legacy: только для миграции в SQLite)"],
            "post": [],
        },
        "logs_dir": {"pre": ["Каталог журналов"], "post": []},
        "database": {
            "pre": ["Файл базы данных SQLite — единый источник истины"],
            "post": [],
        },
    },
    "reports": {
        "default_excel": {"pre": ["Отчёт Excel по умолчанию"], "post": []},
    },
    "backup": {
        "enabled": {
            "pre": [
                "Периодическое резервное копирование базы данных",
                "(направление 3, п. 3.3): копия через SQLite backup API в",
                "каталог backup.dir с проверкой PRAGMA integrity_check до и",
                "после копии и ротацией (хранится keep последних копий).",
                "Запускается вместе с сервером (serve); ручной запуск —",
                "ncheck db backup (пригодится и для cron).",
            ],
            "post": [],
        },
        "interval_hours": {
            "pre": ["Периодичность резервных копий, часы."],
            "post": [],
        },
        "keep": {
            "pre": [
                "Сколько последних копий хранить; старые при ротации",
                "удаляются (сортировка по времени в имени файла).",
            ],
            "post": [],
        },
        "dir": {
            "pre": [
                "Каталог резервных копий; пусто — каталог backups рядом с",
                "файлом базы (storage.database).",
            ],
            "post": [],
        },
        "integrity_check": {
            "pre": [
                "Проверка PRAGMA integrity_check перед копированием и после",
                "создания копии: при проблеме исходной базы копия не",
                "создаётся, неудачная копия удаляется.",
            ],
            "post": [],
        },
    },
    "scan_dispatch": {
        "enabled": {
            "pre": [
                "Распределённое сканирование агентами (пункт 5.1 плана",
                "развития): сервер назначает подсети enrolled-агентам,",
                "агенты сканируют свои сегменты и отправляют результаты",
                "на сервер (GET /api/v1/agents/scan-tasks и POST",
                "/api/v1/agents/scan-results). Назначения — через",
                "ncheck-server scan-dispatch или API /api/admin/v1/",
                "scan-dispatch/assignments. false — сервер не выдаёт",
                "агентам сегменты (функция выключена по умолчанию).",
            ],
            "post": [],
        },
        "claim_ttl_seconds": {
            "pre": [
                "Время жизни заявки сегмента на агента, секунды: если",
                "результат не пришёл за этот срок, назначение может быть",
                "выдано снова (агент мог упасть между получением задачи",
                "и отправкой отчёта). Переменная окружения:",
                "NCHECK_SCAN_DISPATCH_CLAIM_TTL.",
            ],
            "post": [],
        },
    },
    "server": {
        "host": {
            "pre": [
                "Адрес и порт встроенного HTTP-сервера.",
                "127.0.0.1 — только локально; 0.0.0.0 — принимать агентов из сети.",
            ],
            "post": [],
        },
        "dashboard_enabled": {
            "pre": [
                "Включать ли веб-дашборд («/») вместе с API.",
                "false — режим «только API»: страница дашборда не отдаётся",
                "(404), работают только /api/*. Переменная окружения:",
                "NCHECK_SERVER_DASHBOARD; флаг команды serve --no-dashboard.",
            ],
            "post": [],
        },
        "port": {"pre": [], "post": []},
        "agents_port": {
            "pre": [
                "Отдельный порт только для эндпоинтов агентов",
                "(/api/v1/agents/*) — сетевая изоляция контура агентов",
                "от дашборда/API. 0 — выключено (один порт, как раньше).",
                "При включении serve поднимает второй слушатель: в файрволе",
                "открывайте его только для сегмента агентов. Флаг:",
                "serve --agents-port N; окружение NCHECK_SERVER_AGENTS_PORT.",
            ],
            "post": [],
        },
        "scan_interval_seconds": {
            "pre": ["Периодичность фонового сетевого скана сервера, секунды."],
            "post": [],
        },
        "agent_stale_after_seconds": {
            "pre": ["Через сколько секунд без отчёта агент считается offline."],
            "post": [],
        },
        "agent_report_interval_seconds": {
            "pre": [
                "Интервал отчётов агента по умолчанию, секунды",
                "(направление 6.2). Сервер отдаёт его агенту через",
                "GET /api/v1/agents/config; переопределение — в БД:",
                "ncheck-server agent config set report_interval_seconds N",
                "[--agent ID].",
            ],
            "post": [],
        },
        "auto_scan": {
            "pre": [
                "Запускать ли фоновый сетевой скан вместе с сервером.",
                "false — скан можно вынести в автономный планировщик",
                "ncheck-server scheduler (служба/cron, аренда — R12).",
            ],
            "post": [],
        },
        "auto_scan_ports": {
            "pre": [
                "Сканировать ли открытые порты в фоновых сканах сервера",
                "(serve/scheduler). Результат виден в дашборде: колонка",
                "«Порты» в активах, карточка устройства, отчёты по скану.",
                "Требует установленный nmap; переопределяется флагом",
                "--enable-ports. Переменная окружения:",
                "NCHECK_SERVER_AUTO_SCAN_PORTS.",
            ],
            "post": [],
        },
        "report_history_limit": {
            "pre": ["Сколько последних отчётов агента хранить в agent_reports."],
            "post": [],
        },
        "auth_required": {
            "pre": [
                "Требовать ли API-ключ (RBAC) для чтения /api/* (этап 4.1).",
                "Ключи выпускаются командой ncheck-server key create; дашборд",
                "спрашивает ключ в форме входа (п. 4.8: серверная сессия,",
                "ключ в браузере не хранится). Токены агентов",
                "(/api/v1/agents/*) — отдельный контур, к ним не относится.",
                "false — открытая модель, только для доверенной сети.",
            ],
            "post": [],
        },
        "session_ttl_hours": {
            "pre": [
                "Срок жизни серверной сессии дашборда в часах (пункт 4.8):",
                "вход по API-ключу (POST /api/login) создаёт сессию с",
                "httpOnly-cookie; срок продлевается по активности.",
            ],
            "post": [],
        },
        "audit_retention_days": {
            "pre": [
                "Срок хранения журнала аудита в днях: неудачные аутентификации,",
                "выпуск/отзыв ключей, экспорты данных. 0 — записи не удалять.",
            ],
            "post": [],
        },
        "rate_limit_enabled": {
            "pre": [
                "Rate limiting /api/* и регистрации (этап 4.2): при превышении — 429",
                "с заголовком Retry-After. Лимиты считаются по IP в рамках процесса.",
            ],
            "post": [],
        },
        "api_rate_limit_per_minute": {"pre": [], "post": []},
        "enroll_attempts": {"pre": [], "post": []},
        "enroll_window_minutes": {"pre": [], "post": []},
        "agent_token_ttl_days": {
            "pre": [
                "Срок жизни постоянного токена агента в днях; 0 — бессрочно (этап 4.2).",
                "Ротация и отзыв: ncheck-server agent rotate/revoke.",
            ],
            "post": [],
        },
        "ssl": {
            "pre": [
                "mTLS для агентов (направление 4, п. 4.2): клиентский ЦС,",
                "которым сервер проверяет сертификаты агентов. Применяется",
                "встроенным TLS-сервером: waitress TLS не терминирует —",
                "в продакшене TLS можно терминировать reverse proxy",
                "(пример с ssl_verify_client — docs/deployment.md,",
                "раздел «mTLS для агентов»).",
            ],
            "keys": {
                "client_ca_file": {
                    "pre": [
                        "PEM-файл клиентского ЦС (проверка сертификатов",
                        "агентов). Пустая строка — проверка выключена.",
                        "Флаг: serve --client-ca FILE; окружение:",
                        "NCHECK_SERVER_CLIENT_CA.",
                    ],
                    "post": [
                        'client_ca_file = "/etc/ncheck/agent-ca.pem"'
                        " (абсолютный путь на машине сервера)",
                    ],
                },
                "require_client_cert": {
                    "pre": [
                        "true — клиентский сертификат агента обязателен",
                        "(строгий mTLS, CERT_REQUIRED; без client_ca_file",
                        "сервер не стартует). false + client_ca_file —",
                        "переходный режим: проверяем предъявленный",
                        "сертификат, но не блокируем агентов без него.",
                        "Флаг: serve --require-client-cert; окружение:",
                        "NCHECK_SERVER_REQUIRE_CLIENT_CERT.",
                    ],
                    "post": [],
                },
            },
        },
    },
    "retention": {
        "known_retention_days": {
            "pre": [
                "Сколько дней хранить запись об устройстве, если оно не появлялось",
                "в сети; более давние записи отсеиваются при чтении реестра.",
            ],
            "post": [],
        },
        "enabled": {
            "pre": [
                "Направление 3, п. 3.4 «Retention/rollup»: общий выключатель",
                "периодической задачи ретенции в фоне сервера (serve) — роллапа",
                "месячных агрегатов (monthly_stats) и сжатия старых строк",
                "scan_devices. False (по умолчанию) — по расписанию ничего не",
                "выполняется и ничего не удаляется; ручной запуск — CLI",
                "`ncheck db retention`.",
            ],
            "post": [],
        },
        "rollup": {
            "pre": [
                "Считать/поддерживать месячные агрегаты monthly_stats",
                "(идемпотентный пересчёт/добор месяцев). При выключенном rollup",
                "агрегаты за удаляемые сжатием месяцы всё равно пересчитываются",
                "перед удалением строк — тренды не теряются.",
            ],
            "post": [],
        },
        "scan_devices_keep_months": {
            "pre": [
                "Сколько месяцев истории scan_devices хранить; 0 — не удалять",
                "(консервативный дефолт). Строки сканов старше срока удаляются",
                "после пересчёта агрегатов за эти месяцы; scan_runs сохраняется.",
            ],
            "post": [],
        },
        "interval_hours": {
            "pre": [
                "Периодичность задачи ретенции в фоне сервера, часы.",
            ],
            "post": [],
        },
    },
    "topology": {
        "enabled": {
            "pre": [
                "Топология и локация (направление 5, п. 5.3): SNMP-опрос",
                "управляемых коммутаторов (ifTable + FDB-таблица моста) после",
                "серверного скана и привязка устройств к портам коммутаторов.",
                "false (по умолчанию) — опрос только вручную:",
                "ncheck topology poll.",
            ],
            "post": [],
        },
        "switches": {
            "pre": [
                "IP управляемых коммутаторов для опроса (списком).",
                'switches = ["10.0.0.1", "10.0.0.2"]',
            ],
            "post": [],
        },
        "communities": {
            "pre": ["Community SNMP v2c; перебираются по очереди."],
            "post": [],
        },
        "timeout": {
            "pre": ["Таймаут SNMP-запроса, секунды."],
            "post": [],
        },
    },
    "free_ips": {
        "reserved": {
            "pre": [
                "Адреса, исключаемые из «свободных» в отчёте free-ips: шлюзы,",
                "DHCP-пулы, серверное оборудование. Форматы: одиночный адрес",
                "(«10.0.0.1»), CIDR («10.0.0.0/28») и диапазон через дефис",
                "(«10.0.0.10-10.0.0.20»). Применяются ко всем подсетям.",
            ],
            "post": [],
        },
        "notify_threshold": {
            "pre": [
                "Порог занятости подсети (доля 0..1): при превышении",
                "после скана фиксируется событие SUBNET_BUSY и",
                "отправляется уведомление; <= 0 — проверка отключена.",
            ],
            "post": [],
        },
    },
    "certificates": {
        "warn_days": {
            "pre": [
                "Направление 2, п. 2.3: порог предупреждения об истечении",
                "TLS-сертификатов, дни. Если сертификат истекает в пределах этого",
                "срока (или уже истёк), пишется событие CERT_EXPIRING",
                "(дедупликация — notifications.dedup_window_hours).",
                "Переменная окружения: NCHECK_CERT_WARN_DAYS.",
            ],
            "post": [],
        },
    },
    "agent-updates": {
        "source_repo": {
            "pre": [
                "Подгрузка сборок агентов из репозитория (план v2.4.x,",
                "п. 4.5): дополнительный источник сборок agent_builds —",
                "GitHub Releases репозитория (asset-ы",
                "ncheck-agent-win64-*.zip). Формат \"owner/name\";",
                "пусто — синхронизация выключена. Ручной запуск —",
                "ncheck-server agent build sync, кнопка «Сборки»",
                "клиент-администратора или POST /api/admin/v1/builds/sync.",
            ],
            "post": [],
        },
        "token_env": {
            "pre": [
                "Имя переменной окружения с GitHub-токеном: для",
                "приватных репозиториев и обхода лимитов API. Токен в",
                "конфиг не хранится; пусто — анонимные запросы.",
            ],
            "post": [],
        },
        "auto_sync": {
            "pre": [
                "Фоновая синхронизация вместе с сервером (serve); по",
                "умолчанию выключена. Аренда db-build-sync исключает",
                "дубли между процессами сервера.",
            ],
            "post": [],
        },
        "interval_hours": {
            "pre": ["Периодичность фоновой синхронизации, часы."],
            "post": [],
        },
    },
    "notifications": {
        "enabled": {
            "pre": [
                "Уведомления о сетевых событиях (этап 3.3): конфликты IP, новые",
                "устройства, уход в offline, заполнение подсети (SUBNET_BUSY),",
                "истекающие TLS-сертификаты (п. 2.3).",
                "События берутся из таблицы events; доставка дедуплицируется.",
                "Канал включается заполнением полей ниже.",
            ],
            "post": [],
        },
        "events": {
            "pre": [
                "Типы событий, о которых уведомляем; SUBNET_BUSY —",
                "заполнение подсети выше free_ips.notify_threshold,",
                "CERT_EXPIRING — истекающие TLS-сертификаты.",
            ],
            "post": [],
        },
        "dedup_window_hours": {
            "pre": [
                "Окно дедупликации событий, часы: повторное то же состояние не создаёт",
                "новое событие чаще, чем раз в окно.",
            ],
            "post": [],
        },
        "webhook_url": {
            "pre": ['Webhook: POST JSON {"source", "subject", "text", "event"} на URL.'],
            "post": [],
        },
        "webhook_timeout_seconds": {
            "pre": ["Таймаут вебхука, секунды."],
            "post": [],
        },
        "smtp_host": {
            "pre": [
                "E-mail через SMTP. Канал включается, если заполнены все поля.",
                "smtp_to — списком через запятую.",
            ],
            "post": [],
        },
        "smtp_port": {"pre": [], "post": []},
        "smtp_user": {"pre": [], "post": []},
        "smtp_password": {"pre": [], "post": []},
        "smtp_from": {"pre": [], "post": []},
        "smtp_to": {"pre": [], "post": []},
        "smtp_starttls": {"pre": [], "post": []},
        "smtp_ssl": {"pre": [], "post": []},
        "telegram_bot_token": {
            "pre": ["Telegram: токен бота и chat id задаются только вместе."],
            "post": [],
        },
        "telegram_chat_id": {"pre": [], "post": []},
    },
    "limits": {
        "chunk_size": {"pre": ["Размер чанка для ARP-сканирования"], "post": []},
        "chunk_timeout": {"pre": ["Таймаут ARP-чанка, секунды"], "post": []},
        "hostname_timeout": {"pre": ["Таймаут резолвинга hostname, секунды"], "post": []},
        "netbios_max_workers": {
            "pre": ["Максимум потоков для NetBIOS-резолвинга"],
            "post": [],
        },
        "arp_workers": {
            "pre": ["Воркеры для параллельного ARP-сканирования по чанкам (1 — последовательно)"],
            "post": [],
        },
        "enrich_max_concurrent": {
            "pre": ["Максимум одновременных hostlens-запросов при батч-обогащении"],
            "post": [],
        },
    },
}


def _render_value(value):
    """Значение Python -> литерал TOML."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        items = ", ".join(_render_value(item) for item in value)
        return f"[{items}]"
    raise TypeError(f"Неизвестный тип значения: {type(value)!r}")


def render_example_body():
    """Тело config.toml: секции и ключи в порядке DEFAULT_CONFIG.

    Вложенные словари рендерятся под-таблицами ``[секция.ключ]`` после
    скалярных ключей своей секции — иначе последующие TOML-ключи попали
    бы в под-таблицу. Комментарии под-таблиц: ``pre``/``keys``.
    """
    lines = []

    for section, values in DEFAULT_CONFIG.items():
        section_comments = COMMENTS.get(section, {})
        lines.append(f"[{section}]")

        for key, value in values.items():
            if isinstance(value, dict):
                continue  # под-таблицы рендерим после скалярных ключей
            entry = section_comments.get(key, {"pre": [], "post": []})
            for comment in entry["pre"]:
                lines.append(f"# {comment}")
            lines.append(f"{key} = {_render_value(value)}")
            for comment in entry["post"]:
                lines.append(f"# {comment}")

        for key, value in values.items():
            if not isinstance(value, dict):
                continue
            table_comments = section_comments.get(key, {})
            for comment in table_comments.get("pre", []):
                lines.append(f"# {comment}")
            lines.append(f"[{section}.{key}]")
            key_comments = table_comments.get("keys", {})
            for subkey, subvalue in value.items():
                entry = key_comments.get(subkey, {"pre": [], "post": []})
                for comment in entry["pre"]:
                    lines.append(f"# {comment}")
                lines.append(f"{subkey} = {_render_value(subvalue)}")
                for comment in entry["post"]:
                    lines.append(f"# {comment}")

        lines.append("")

    while lines and lines[-1] == "":
        lines.pop()

    return "\n".join(lines) + "\n"


def render_example():
    """Полное содержимое config.toml.example."""
    return EXAMPLE_HEADER + "\n\n" + render_example_body()


def render_readme_region():
    """Блок README между маркерами (включая маркеры и завершающий перевод строки)."""
    body = render_example_body()

    return (
        MARKER_START
        + "\n"
        + "Пример `config.toml` — синхронизирован с `settings.DEFAULT_CONFIG`\n"
        + "(генератор: `scripts/gen_config_example.py`; правьте дефолты в коде\n"
        + "или карту комментариев в скрипте, но не этот блок вручную):\n"
        + "\n"
        + "```toml\n"
        + body
        + "```\n"
        + MARKER_END
        + "\n"
    )


def update_readme(text):
    """Заменяет сниппет между маркерами; при первом запуске оборачивает старый блок.

    Обе ветки нормализуют хвост одинаково (``region + "\\n" + хвост``),
    поэтому повторный запуск на уже обновлённом файле — fixed point.
    """
    region = render_readme_region()

    if MARKER_START in text and MARKER_END in text:
        start = text.index(MARKER_START)
        end = text.index(MARKER_END)
        tail = text[end + len(MARKER_END):].lstrip("\n")
        return text[:start] + region + "\n" + tail

    anchor = "Пример `config.toml`:"
    pos = text.index(anchor)
    fence = text.index("```toml", pos)
    close = text.index("\n```", fence + len("```toml"))
    after = text[close + 4:].lstrip("\n")

    return text[:pos] + region + "\n" + after


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Генерирует config.toml.example и сниппет README из DEFAULT_CONFIG."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="не записывать файлы; код 1 при рассинхроне",
    )
    args = parser.parse_args(argv)

    example_text = render_example()
    readme_text = README_PATH.read_text(encoding="utf-8")
    new_readme = update_readme(readme_text)

    if args.check:
        problems = []
        if EXAMPLE_PATH.read_text(encoding="utf-8") != example_text:
            problems.append(str(EXAMPLE_PATH.relative_to(ROOT)))
        if new_readme != readme_text:
            problems.append(str(README_PATH.relative_to(ROOT)))
        if problems:
            print("РАССИНХРОН: файлы не соответствуют DEFAULT_CONFIG:")
            for problem in problems:
                print(f"  {problem}")
            print("Исправление: .venv/bin/python scripts/gen_config_example.py")
            return 1
        print("OK: config.toml.example и сниппет README соответствуют DEFAULT_CONFIG")
        return 0

    EXAMPLE_PATH.write_text(example_text, encoding="utf-8", newline="\n")
    README_PATH.write_text(new_readme, encoding="utf-8", newline="\n")
    print(f"Записано: {EXAMPLE_PATH.relative_to(ROOT)}")
    print("Обновлён сниппет README между маркерами CONFIG-SNIPPET")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
