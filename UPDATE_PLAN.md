# NetworkCheck — план развития

> Составлено по состоянию репозитория на 2026-12-19; **актуализировано 2026-12-26** после слияния PR #1–#5 в `main`.
> Версия в коде: `ncheck/__init__.py` → `2.1.0.dev1`; метаданные установленного пакета синхронизированы — `2.1.0.dev1` (R13 закрыт в Этапе 0).
> Прогон тестов: `.venv/bin/python -m unittest discover -s tests -v` → **53 теста, OK (~1.0 с)**; `ruff check .` → **0 замечаний** (полный набор PEP8 `E/W/F`, длина строки 100); `compileall` — OK.
> Git-репозиторий (`origin` → `git@github.com:evlx87/NetworkCheck.git`, ветка `main`, базовый коммит `d539e4d`). CI-пайплайн: `.github/workflows/ci.yml` (Linux 3.11–3.13 + Windows 3.12). Push настроен; изменения идут через pull request.
> Слиянные PR: **#1** `fix/test-regressions` — корректные утверждения трёх регрессионных тестов; **#2** `feature/pep8` — полное соответствие PEP8 (ruff `E/W/F`); **#3** `feature/project-structure` — удалён `run.py`, единая точка входа `ncheck`, README; **#4** `feature/deploy-ubuntu` — `deploy/setup_ubuntu.sh` (развёртывание на Ubuntu Server, systemd); **#5** `chore/plan-sync-agent-extra` — синхронизация UPDATE_PLAN.md и фикс extras `[agent]` (requests).

---

## 1. Краткая оценка текущего состояния

NetworkCheck — это сканер локальной сети с инвентаризацией, мониторингом изменений и отчётами. Проект уже прошёл путь от одиночного скрипта до пакета `ncheck` с богатым функционалом:

- **CLI-скан подсети** (ARP → пассивное обнаружение → обогащение → порты → баннеры → SNMP/SMB/LLMNR → классификация → Excel/JSON/HTML), инспекция одного или нескольких IP, диагностика.
- **SQLite-хранилище** (`ncheck.db`): устройства, MAC-адреса, активы, метки, события, история сканов.
- **Сервер** (`ncheck-server`): Flask-приложение, REST API, дашборд `ncheck/web/dashboard.html`, планировщик периодических сканов.
- **Агент** (`ncheck-agent`): сбор инвентаря Linux/Windows, привязка к серверу, периодическая отправка отчётов.

Это работоспособный продукт для энтузиаста/небольшой сети, но в нём накопился заметный технический долг: мёртвый legacy-каталог `server/`, двойное хранение состояния (JSON + SQLite), naive/aware-время в одной БД, отсутствие миграций, `print` вместо логирования, последовательное обогащение, смесь языков/статусов в данных. Дальнейшее развитие без стабилизации будет умножать расходы на поддержку. На 1.4 закрыты логирование, ленивый конфиг и наивное время (все метки, которые пишет библиотека, — UTC с `+00:00`). После составления плана закрыты также: миграции схемы (1.5), статусы-коды с локализацией (1.6), WSGI через waitress (4.4), полное соответствие PEP8, чистка структуры и удаление `run.py` (R25), скрипт развёртывания на Ubuntu Server (R22, частично), единый источник истины SQLite (1.3 — все P0 закрыты).

### 1.1. Карта модулей

| Модуль | Строк | Назначение | Здоровье |
|---|---:|---|---|
| `ncheck/__init__.py` | 6 | версия `2.1.0.dev1` | ок |
| `ncheck/cli.py` | 390 | основной CLI `ncheck` (argparse), логирование через `configure_logging` (`-v/--quiet/--log`), итоговый отчёт — `print` | ок (1.2) |
| `ncheck/settings.py` | 312 | чтение `config.toml`, env, дефолты `DEFAULT_CONFIG` | ок, но кэш `_CONFIG` |
| `ncheck/config.py` | ~80 | ленивый фасад над `settings` (PEP 562 `__getattr__`), русские статусы | ок (1.1) |
| `ncheck/excel_styles.py` | 20 | стили Excel, вынесены из `config.py` | ок (1.1) |
| `ncheck/scanner.py` | 338 | `build_snapshot()` — оркестрация всех фаз скана | `logging`, `asyncio.run` в цикле, UTC `now_iso()` |
| `ncheck/discovery.py` | 277 | ARP-скан, пассивное обнаружение, порты | последовательные чанки |
| `ncheck/enrichment.py` | 866 | обогащение (hostlens, OUI, DNS, NetBIOS, баннеры, SNMP, SMB, LLMNR) | `asyncio.run` на хост, опциональные зависимости |
| `ncheck/classifier.py` | 141 | классификация устройств по эвристикам | ок |
| `ncheck/state.py` | 296 | `known_devices.json`, `scan_history.json`, обновление реестра | двойное хранение; retention через `parse_time(naive="local")` |
| `ncheck/logging_config.py` | 77 | единая настройка логгера `ncheck`: stderr-хендлер + `FileHandler` для `--log`, `reset_logging()` | ок (1.2) |
| `ncheck/timeutil.py` | 54 | единые UTC-функции: `utc_now()`, `now_iso()`, `iso_utc()`, `parse_time(value, naive=...)` | ок (1.4), без print/логгера |
| `ncheck/utils.py` | 242 | WSL-детект, интерфейсы, signal handler, прогресс (`Tee` удалён) | ок (1.2) |
| `ncheck/diagnose.py` | 143 | диагностика сети и окружения | `logging` |
| `ncheck/inspect.py` | 307 | инспекция отдельных IP | `logging`, UTC `now_iso()` |
| `ncheck/agent_schema.py` | 138 | ручная валидация отчётов агента, `REPORT_SCHEMA_VERSION = 1` | ок |
| `ncheck/assets.py` | 318 | управление активами | ок |
| `ncheck/admin_cli.py` | 432 | администрирование БД/активов/экспорт, `db fix-time` | ок |
| `ncheck/db.py` | 675 | SQLite: схема, `upsert_device`, `save_snapshot_to_db`, `migrate_timestamps_to_utc` | пишет UTC; нет версионирования схемы (1.5) |
| `ncheck/reports.py` | 941 | Excel (сводка, текущие, сравнение, статистика, инспекция), JSON, HTML-дашборд с SVG | ок, второй UI |
| `ncheck/web/dashboard.html` | 569 | автономный JS-дашборд (fetch к `/api/*`) | inline JS/CSS, клиентская фильтрация |
| **Итого ядро `ncheck/`** | **~7568 (весь пакет с server/agent)** | | |

| Подсистема | Модули | Назначение | Здоровье |
|---|---|---|---|
| `ncheck/server/` | `store.py` (476), `app.py` (204), `cli.py` (177), `scan_service.py` (68), `scheduler.py` (49) | Flask API, SQLite сервера, планировщик, серверный скан | `app.run` в проде, нет пагинации/auth чтения, `unsafe-inline` CSP; время из общего `timeutil` |
| `ncheck/agent/` | `client.py` (193), `cli.py` (126), `collector.py` (472) | агент: сбор инвентаря, enroll, периодическая отправка | ок |
| `tests/` | `tests/test_regressions.py` | 53 юнит-теста (unittest), включая `LoggingTests`, `TimeTests`, `SchemaMigrationTests`, `DbSourceTests` | узкое покрытие, только регрессии |
| **`server/` (корень)** | ~15 файлов | **legacy-прототип на FastAPI/SQLAlchemy/Alembic/Celery/Redis/Mongo/MySQL** | **нерабочий, импорт падает; удалить** |

### 1.2. Потоки данных

**1) CLI-скан (`ncheck`, `python -m ncheck`):**
```
config.toml / env / DEFAULT_CONFIG
        │ (settings.py → config.py, импорт-сайд-эффекты)
        ▼
cli.py ──► scanner.build_snapshot(subnet, known, …)
        │      ├─ discovery.arp_scan (чанки 64, timeout 1.0 с)
        │      ├─ discovery.passive_discovery (опционально)
        │      ├─ enrichment.enrich_device × N (asyncio.run на каждый хост)
        │      ├─ discovery.scan_ports_batch (nmap)
        │      ├─ gather_banners / snmp_probe / smb_probe / llmnr_probe (ThreadPool, O(n²))
        │      └─ classifier.classify_device
        ▼ current: dict (timestamp = now_iso(), UTC +00:00)
        ├─► state.update_known_devices → known_devices.json
        ├─► db.save_snapshot_to_db → ncheck.db (scan_runs, scan_devices, events, upsert devices)
        ├─► reports.write_excel_report → network_report.xlsx
        └─► write_json_report / write_html_dashboard (опционально)
        ▼
state.save_snapshot → scan_history.json (последние 100 снимков)
```
При `--no-save`: ни БД, ни JSON-реестр, ни история не обновляются (отчёты пишутся).

**2) Серверный скан (`ncheck-server scan-once` или планировщик с `scan_interval = 600`):**
```
NetworkScanScheduler (thread, lock от перекрытия)
        └─► run_network_scan()
              known_devices.json → cleanup → scan_history.json (previous)
              → build_snapshot(...)
              → update/save known_devices.json + save_snapshot(scan_history.json)
              → save_snapshot_to_db(mode="server_scan") → ncheck.db
              → write_excel_report (опционально --report)
```
Планировщик живёт в том же процессе, что и Flask dev-сервер (`app.run`).

**3) Агент (`ncheck-agent`):**
```
collector.collect_inventory()  → hardware_id (SHA-256), ОС, CPU, RAM, диски, сеть
        └─► build_report(...)  (REPORT_SCHEMA_VERSION=1)
agent/client.run_agent():
   enroll  → POST /api/v1/agents/enroll (enrollment token → Bearer agent_token)
   цикл (interval=300 с): POST /api/v1/agents/report (Bearer)
              ▼ server/store.record_agent_report
              валидация → upsert_device → agents.last_report_id/last_seen → agent_reports
              retention: DELETE старых отчётов по report_history_limit (100)
Сервер: GET /api/overview | /api/agents | /api/devices | /api/scans?limit=20 | /api/health
         служит dashboard.html
```
Статусы агента: `pending` / `online` / `offline` (по `agent_stale_after_seconds = 900`); статусы устройств в API — русские (`занят`, `конфликт`, `не в сети`).

---

## 2. Сильные стороны (что сохраняем и развиваем)

1. **Реальная функциональность end-to-end**: скан → хранение → отчёты → сервер → агент → дашборд; продукт можно показывать и использовать уже сейчас.
2. **Хорошая производственная база тестов**: 53 регрессионных теста покрывают критические инварианты (hostlens-режимы, SSDP, таймауты сокетов, экранирование HTML, таймлайн, offline только своей подсети, aware/naive и `max_entries` в state, uid при смене MAC, `--show-config`, проброс аргументов CLI, логирование: чистота stdout, `assertLogs`, `--log`, идемпотентность настройки, время: UTC-запись `now_iso`/`iso_utc`, `parse_time` naive/aware, retention, миграция `fix-time` и её идемпотентность, миграции схемы `user_version`/`db upgrade`/`db status`, реестр и история из SQLite (1.3)).
3. **Единая конфигурация** `config.toml` + env + дефолты (`settings.py`), понятный `config.toml.example`.
4. **Опциональность внешних зависимостей**: `scapy`, `nmap`, `hostlens`, `impacket`, `mac-vendor-lookup`, `zeroconf`, `snmpget` подключаются мягко — без них сканер не падает.
5. **Безопасность заложена в сервере**: enroll-токены хранятся в виде SHA-256-хэша, сырой токен выдаётся один раз; атомарная запись состояния агента (0600/0700); WAL и `busy_timeout` в SQLite; security-заголовки; лимит тела запроса 1 МБ; проверка IPv4; retention.
6. **Автономные отчёты**: Excel с несколькими листами и SVG-диаграммами, JSON, самодостаточный HTML без внешних CDN.
7. **Хорошая документация**: README (593 строк) описывает установку, CLI, БД, архитектуру, ограничения и направления развития.
8. **Чёткое разделение зависимостей по ролям**: сканер, сервер, агент — разные точки входа и разные потребности (агент обходится `requests` + `platformdirs`).
9. **Продуманная валидация** отчётов агента (ручная, с явными ошибками `ReportValidationError`).
10. **Аккуратные мелочи**: `platformdirs` для путей состояния агента, signal handler, чанки ARP, прогресс-бар, классификатор эвристик, `diagnose` для WSL.

---

## 3. Риски и технический долг

Приоритеты: **P0** — ломает корректность/поддерживаемость прямо сейчас; **P1** — архитектурные ограничения, мешающие развитию и производительности; **P2** — продуктовое качество и эксплуатация.

### P0 — стабилизация (делать первым)

| ID | Проблема | Где | Влияние |
|---|---|---|---|
| R1 | ~~**Нет git-репозитория**~~ **Решено в Этапе 0**: репозиторий есть, базовый коммит `d539e4d`, CI добавлен | корень | история, ветки, откат, code review обеспечены |
| R2 | ~~**Legacy-каталог `server/`**~~ **Решено в Этапе 0**: каталог удалён через `git rm -r server/` (ранее — нерабочий FastAPI/SQLAlchemy/Alembic/Celery-прототип, конфликтовал с `ncheck/server/`) | `server/` | путал новичков, конфликтовал с `ncheck/server/`, тянул тяжёлый стек в репозиторий |
| R3 | ~~**Двойное хранение состояния**~~ **Решено (этап 1.3)**: реестр и история сканов читаются из SQLite (`db.load_known_devices_from_db`, `db.load_previous_snapshot_from_db`, `db.load_history_from_db`); JSON-реестр и JSON-история — только для миграции (`db.migrate_data_to_db` при инициализации БД, `ncheck db migrate`) | `ncheck/db.py`, `ncheck/cli.py`, `ncheck/server/scan_service.py`, `ncheck/state.py` | — |
| R4 | ~~**Смешение naive/aware времени**~~ **Решено в 1.4**: единый `ncheck/timeutil.py`; `db`, `scanner`, `inspect`, `assets` и `server/store` пишут UTC с `+00:00`; `events.created_at` заполняется явно; retention реестра трактует старые naive-записи как локальные; существующие БД переводятся `ncheck db fix-time` | `ncheck/timeutil.py`, `ncheck/db.py`, `ncheck/scanner.py`, `ncheck/inspect.py`, `ncheck/state.py`, `ncheck/server/store.py`, `ncheck/admin_cli.py` | — |
| R5 | ~~**Нет миграций схемы**~~ **Решено (commit `f3288cd`)**: `MIGRATIONS` + `PRAGMA user_version` в `ncheck/db.py`; серверная версия — в таблице `schema_meta` (`ncheck/server/store.py`); CLI: `ncheck db upgrade`, `ncheck db status`; тесты `SchemaMigrationTests` | `ncheck/db.py`, `ncheck/server/store.py`, `ncheck/admin_cli.py` | — |
| R6 | ~~**В основном CLI нет `--version`**~~ **Решено в Этапе 0**: добавлен `--version` (`%(prog)s {__version__}`), покрыт тестом; все три entrypoint печатают `2.1.0.dev1` | `ncheck/cli.py` | скрипты и README согласованы |

### P1 — архитектура и производительность

| ID | Проблема | Где | Влияние |
|---|---|---|---|
| R7 | ~~**`print` вместо `logging`**, `Tee` подменяет `sys.stdout/sys.stderr`~~ — **закрыто в 1.2**: единый логгер `ncheck` в stderr, `Tee` удалён, `--log` через `FileHandler`, `-v/--verbose` (DEBUG) и `-q/--quiet` (WARNING); `print` остался только в CLI-слое (итог скана, самопроверки `__main__`, `run_agent` с инъекцией `stream`) | `ncheck/logging_config.py`, `utils.py`, библиотечные модули | — |
| R8 | ~~**Последовательное обогащение**: `for ip in ips_sorted: enrich_device(...)` и `asyncio.run(_HostLens().identify(...))` на каждый хост~~ — **закрыто в 2.2**: батч `enrich_devices(ips)` — hostlens в одном event loop с семафором (`limits.enrich_max_concurrent`, дефолт 32); 27.5× на 200 хостах | `ncheck/enrichment.py`, `ncheck/scanner.py` (фаза 2) | — |
| R9 | ~~**Сайд-эффект на импорте** `config.py`~~ — **закрыто в 1.1**: ленивый фасад + `reset_settings()` + `excel_styles.py` | `ncheck/config.py`, `ncheck/settings.py`, `ncheck/excel_styles.py` | — |
| R10 | **Дефолты продублированы**: `settings.DEFAULT_CONFIG`, `config.toml.example`, README | несколько файлов | рассинхрон значений |
| R11 | ~~**Русские статусы захардкожены в SQL и данных**~~ **Решено (commits `c785f59`, `bd1aa1f`, `3b3727a`)**: в БД/API/данных — коды (`occupied`/`conflict`/`offline`, коды типов устройств); русские подписи — только `STATUS_RU`/`DEVICE_TYPE_RU` в `ncheck/config.py` на уровне представления (дашборд, Excel) | `ncheck/server/store.py`, `ncheck/config.py`, `ncheck/state.py`, `ncheck/web/dashboard.html` | — |
| R12 | **Планировщик в том же процессе, что и сервер** — частично решено (commit `9612dfc`): в проде WSGI через waitress (extras `[server]`), `app.run` только для локальной отладки; у планировщика есть `--no-scheduler` и graceful `stop()` | `ncheck/server/cli.py`, `ncheck/server/app.py` | дубли планировщика при нескольких воркерах (лечится `--no-scheduler` или выносом в отдельный сервис) |
| R13 | ~~**Рассинхрон метаданных установленного пакета**~~ **Решено в Этапе 0**: `pip install -e ".[dev]"` → Version `2.1.0.dev1`; в `.venv/bin` появились `ncheck-server` и `ncheck-agent`, все три печатают `2.1.0.dev1` | `.venv`, `ncheck.egg-info` | версии синхронизированы, dev-зависимости (`ruff==0.17.8`) объявлены в `[project.optional-dependencies]` |
| R14 | **API без пагинации/фильтров/сортировки**: `/api/devices`, `/api/agents` возвращают всё, клиент фильтрует в памяти | `ncheck/server/app.py`, `ncheck/web/dashboard.html` | тормоза на больших сетях, нет API-контракта для роста |
| R15 | **CSP с `'unsafe-inline'`** для `script` и `style` (инлайн HTML-дашборда) | `ncheck/server/app.py` | ослабленная защита от XSS |
| R16 | ~~**O(n²) поиск устройств** в фазах 3b/3c: `for dev in online_devices` внутри цикла по результатам~~ — **закрыто в 2.3**: индекс `by_ip = {ip: устройство}`, получение за O(1) | `ncheck/scanner.py` | — |
| R17 | ~~**Последовательный ARP по чанкам** (`chunk_size=64`, `chunk_timeout=1.0`) — `for` без параллелизма~~ — **закрыто в 2.1**: `ThreadPoolExecutor` по чанкам, `limits.arp_workers` (дефолт 4; `srp` создаёт свой сокет на вызов); 3.9× на `/20` | `ncheck/discovery.py:arp_scan` | — |

### P2 — продукт, качество и эксплуатация

| ID | Проблема | Где | Влияние |
|---|---|---|---|
| R18 | **Тесты только в `tests/test_regressions.py`** (53 шт., unittest); нет pytest, coverage, mypy. CI и ruff уже есть: workflow на push/PR, ruff с полным PEP8-набором `E/W/F` | `tests/`, `pyproject.toml` | узкое покрытие; регрессии ловятся поздно |
| R19 | **Базовые зависимости — `requirements.txt` (64 строки)** со всеми транзитивными зависимостями; extras `[server]`/`[agent]`/`[dev]` введены (commit `9d627de`, waitress вынесен из базы), но ядро по-прежнему ставит весь стек сразу | `requirements.txt`, `pyproject.toml` | тяжёлая установка, неясные границы ролей |
| R20 | **Похоже неиспользуемые прямые зависимости**: `numpy`, `pandas`, `ldap3`, `ldapdomaindump`, `etherlyzer` (в `ncheck/` не импортируются; `cryptography` используется в `enrichment.py`) | `requirements.txt` | вес, поверхность атаки, время установки |
| R21 | **Нет IPv6 и мультиподсетей**; распознавание сервисов ограничено фиксированными портами | `ncheck/scanner.py`, `ncheck/discovery.py` | функциональные ограничения |
| R22 | **Нет упаковки/релизов**: нет CHANGELOG, LICENSE, Docker/Windows-службы, wheel/sdist, скрипта установки агента. Частично решено (PR #4, commit `9d627de`): `deploy/setup_ubuntu.sh` — развёртывание на Ubuntu Server (venv, `pip install ".[server]"`, systemd-юнит с `CAP_NET_RAW`, первый скан); extras `[server]`/`[agent]` | корень, `deploy/` | сложное развёртывание (для Linux-сервера снято) |
| R23 | **Два независимых HTML-дашборда**: `ncheck/web/dashboard.html` (живой, через API) и генератор статического HTML в `reports.py` | `ncheck/reports.py`, `ncheck/web/` | дублирование UI |
| R24 | **Нет уведомлений/алертов**: таблица `events` пишется (`IP_CONFLICT`), но нигде не читается | `ncheck/db.py`, `ncheck/server/` | события не доходят до пользователя |
| R25 | ~~**`run.py` дублирует console script**~~ **Решено (PR #3)**: `run.py` удалён, единая точка входа — `ncheck`/`ncheck-server`/`ncheck-agent`; `ncheck.egg-info/` игнорируется git | корень | — |
| R26 | **Нет rate limiting, аудита действий, RBAC**; чтение API без аутентификации; токены агентов без срока жизни/ротации | `ncheck/server/app.py`, `ncheck/server/store.py` | риск для использования вне доверенной сети |

---

## 4. Поэтапный роадмап

Оценки — в человеко-днях одного разработчика, ориентировочно; приоритеты соответствуют разделам выше.

### Этап 0 — Стабилизация основы (P0)

**Цель:** зафиксировать текущее рабочее состояние, убрать мёртвый код и защитить его тестами/CI.

**0.1. Инициализация git и базовый коммит** — ✅ выполнено
- `git init`, ветка `main`; дополнить `.gitignore`: `ncheck.egg-info/`, `*.db-wal`, `*.db-shm`, `__pycache__/`, `*.pyc`.
- Проверить, что `config.toml`, `ncheck.db`, `known_devices.json`, `scan_history.json`, `logs/`, `reports/` не попадут в индекс.
- Первый коммит «Baseline: working scanner + server + agent».
- **Файлы:** `.gitignore`, корень.
- **Приёмка:** `git status` чистый; в истории нет секретов/БД/`.venv`.
- **Оценка:** 0.5 дня.

**0.2. Удалить legacy `server/`** — ✅ выполнено
- Убедиться, что никто не импортирует `server.*` (`grep` по проекту вне `server/`), затем `git rm -r server/`.
- **Файлы:** `server/` (~15 файлов).
- **Приёмка:** импорт `ncheck`, `ncheck.server`, `ncheck.agent` не задействует `server/`; `tests` зелёные.
- **Оценка:** 0.5 дня.

**0.3. `--version` в основном CLI** — ✅ выполнено
- Добавить `parser.add_argument("--version", action="version", version=f"ncheck {__version__}")` в `ncheck/cli.py` (и при желании в самопроверку `__main__`).
- **Файлы:** `ncheck/cli.py`.
- **Приёмка:** `ncheck --version` → `ncheck 2.1.0.dev1`, exit 0.
- **Оценка:** 0.25 дня.

**0.4. Синхронизировать установку и метаданные** — ✅ выполнено
- Переустановить пакет в `.venv` (`pip install -e .`), убедиться, что появились `ncheck-server` и `ncheck-agent`, а `pip show ncheck` показывает `2.1.0.dev1`.
- **Файлы:** `.venv`, `ncheck.egg-info` (генерируется).
- **Приёмка:** все три console script доступны, версии совпадают.
- **Оценка:** 0.25 дня.

**0.5. Базовый CI** — ✅ выполнено локально (workflow добавлен; прогон на GitHub — после push)
- GitHub Actions workflow (создан): Linux-матрица Python 3.11/3.12/3.13 + Windows 3.12 (job `windows-smoke`); шаги: `compileall -q ncheck tests`, `unittest discover -s tests -v`, `ruff check ncheck tests`, smoke `--version` всех entrypoint и `python -m ncheck --version`; зафиксировано 16 OK (добавлен тест `test_version_flag_prints_package_version`). Baseline ruff: `select=["E4","E7","E9","F"]`, `ignore=["E501"]`.
- **Файлы:** `.github/workflows/ci.yml`, при необходимости `pyproject.toml` (dev-зависимости).
- **Приёмка:** CI зелёный на коммите; локально те же команды проходят.
- **Оценка:** 0.5 дня.

**Итог этапа 0:** ✅ этап выполнен (2026-12-19): git-история и CI добавлены; legacy `server/` удалён; `--version` работает; установка синхронизирована (2.1.0.dev1, все 3 entrypoint); `requirements.txt` очищен от 9 неиспользуемых пакетов (70 → 61); `requires-python` поднят до `>=3.11`; 16 тестов OK, ruff 0. Осталось: ~~push в GitHub~~ — push настроен; PR #1–#4 слиты в `main` (2026-12-26), CI прогоняется на GitHub.

---

### Этап 1 — Архитектура и единый источник истины (P0–P1)

**Цель:** конфигурация без сайд-эффектов, логирование, SQLite как единственное хранилище, UTC, миграции, API-статусы.

**1.1. Ленивая конфигурация** — ✅ **выполнено**
- `ncheck/settings.py` — единственный владелец конфигурации: кэш `_CONFIG`, `load_config(path, force)`, `get()`, `as_dict()`, `config_path()` и новый `reset_settings()` для сброса кэша (тесты, смена `NCHECK_CONFIG`).
- `ncheck/config.py` переписан как ленивый фасад: словарь `_SETTING_PATHS` (имя → путь в конфиге) + PEP 562 `__getattr__`. Значения читаются при обращении, импорт модуля ничего не читает.
- Стили Excel (`FILL_*`, `BORDER`, `CENTER`, `LEFT`) вынесены в `ncheck/excel_styles.py`; `ncheck.config` больше не импортирует `openpyxl` (обращения к этим именам проксируются лениво — обратная совместимость сохранена).
- Все потребители переведены с «констант-на-импорте» на разрешение значений во время вызова: `discovery`, `state`, `scanner`, `enrichment`, `diagnose`, `db`, `server/scan_service`, `server/app`, `server/cli`, `admin_cli`, `cli`. Дефолты параметров стали `None` + разрешение внутри функции; argparse-defaults вычисляются в `build_parser()` (вызывается в runtime).
- **Файлы:** `ncheck/config.py`, `ncheck/settings.py`, `ncheck/excel_styles.py` (новый), перечисленные модули, `tests/test_regressions.py`.
- **Приёмка:** `import ncheck.config` не читает файл конфигурации и не импортирует `openpyxl` (проверено тестом в чистом процессе); `reset_settings()` подхватывает новый `NCHECK_CONFIG` без перезагрузки модулей; дефолты аргументов ленивые.
- **Тесты:** 16 → **19 OK** (`LazySettingsTests`: 3 теста). `ruff` — 0 замечаний, `compileall` — OK, smoke `--version`/`--show-config` для всех трёх точек входа — OK.

**1.2. `logging` вместо `print`** — ✅ **выполнено**
- Новый модуль `ncheck/logging_config.py`: `configure_logging(level=logging.INFO, log_file=None)` настраивает логгер `ncheck` (`propagate=False`): консольный хендлер в `sys.stderr` (`_DynamicStderrHandler` берёт актуальный поток при каждой записи — работает с `redirect_stderr`/моками) и `FileHandler(mode="w", encoding="utf-8")` при `--log`. Файл открывается до снятия старых хендлеров: при ошибке открытия прежняя конфигурация остаётся целой, а `cli._setup_logging` ловит `OSError`, продолжает с консолью и пишет предупреждение. Повторный вызов не плодит хендлеры (старые снимаются и закрываются). `reset_logging()` — для тестов.
- `Tee` удалён из `ncheck/utils.py`; `sys.stdout`/`sys.stderr` больше не подменяются.
- `print` → `logging` в `scanner.py` (фазы — `INFO`, построчные детали `[i/N]` — `DEBUG`, `[!]` — `WARNING`, offline-таблица — `INFO`), `discovery.py` (прогресс ARP — `DEBUG`, итоги ARP — `INFO`/`WARNING`), `enrichment.py`, `diagnose.py`, `inspect.py`, `state.py`, `cli.py` (служебные сообщения), `server/cli.py` (`logging.basicConfig` → `configure_logging`). Сообщения используют `%s`-параметры.
- `ncheck/cli.py`: флаги `-v/--verbose` (накопительный `count`, `DEBUG`) и `-q/--quiet` (`WARNING`), взаимоисключающая группа; по умолчанию `INFO`. `--log FILE` пишет лог в файл (имя без пути → `logs/`), больше не дублирует stdout. Итоговый отчёт скана (`Всего адресов`, `В сети`, `Конфликтов`, `Реестр обновлён` и т.д.) и `--show-config` намеренно остаются `print` — это CLI-слой; самопроверки в `__main__` тоже не трогались. `ncheck/agent/client.py::run_agent` оставлен с `print` — это CLI-цикл агента с публичным параметром `stream`.
- **Файлы:** `ncheck/logging_config.py` (новый), `ncheck/utils.py`, `ncheck/scanner.py`, `ncheck/discovery.py`, `ncheck/enrichment.py`, `ncheck/diagnose.py`, `ncheck/inspect.py`, `ncheck/state.py`, `ncheck/db.py`, `ncheck/cli.py`, `ncheck/server/cli.py`, `tests/test_regressions.py`, `README.md`, `UPDATE_PLAN.md`.
- **Тесты:** 19 → **26 OK** (`LoggingTests`: 7 тестов — чистота stdout сканера + `assertLogs`, AST-проверка отсутствия `print` вне `__main__` в библиотечных модулях, запись/фильтрация по уровню в файл и stderr, идемпотентность `configure_logging`, флаги `-v/-q` и взаимоисключение, создание лог-файла через `cli._setup_logging`, обработка недоступного пути). Старые `ScannerTests`/`StateTests` переведены на `assertLogs`, `CliTests` сбрасывают логгер. `ruff` — 0, `compileall` — OK. Smoke: `--check -q` → пустой stderr; `--check --log` → файл создан и заполнен; `--log scan.log` → `logs/scan.log`; `ncheck-server --version` — OK.
- **Оценка:** 2 дня.

**1.3. SQLite — единственный источник истины** — ✅ **выполнено**
- Реестр и история читаются из SQLite: `db.load_known_devices_from_db` (devices + mac_addresses + последний профиль из `scan_devices.raw_json`; формат как у JSON-реестра), `db.load_previous_snapshot_from_db` (сравнение отчётов), `db.load_history_from_db` (таймлайн HTML и статистика инспекции). `cli.py` и `server/scan_service.py` переведены на них; аргументы `-f/--history-file`, `-k/--known-file` и параметры `known_file/history_file` помечены устаревшими.
- Миграция JSON в БД: `db.migrate_data_to_db` при инициализации (если таблицы пусты — перенос реестра и истории) плюс явная команда `ncheck db migrate`.
- `state.py`: JSON-функции помечены legacy (остались для миграции и обратной совместимости); скан-путь не пишет и не читает JSON; чтение из БД не создаёт файл базы.
- **Файлы:** `ncheck/db.py`, `ncheck/cli.py`, `ncheck/server/scan_service.py`, `ncheck/state.py`, `tests/test_regressions.py`, `README.md`.
- **Тесты:** 49 → **53 OK** (`DbSourceTests`: отсутствие БД не создаёт файл; roundtrip реестра с offline-устройством и профилем из raw_json; `first_seen` сохраняется между сканами; previous/history из БД; CLI-тест: JSON-реестр не создаётся, реестр после скана читается из БД).
- **Оценка:** 3 дня.

**1.4. Время в UTC** — ✅ **выполнено**
- Новый модуль `ncheck/timeutil.py` (только `datetime`, без print/логгера): `utc_now()` (aware UTC без микросекунд), `now_iso()` (ISO 8601 с `+00:00`), `iso_utc(value)` (приводит aware datetime к UTC-строке), `parse_time(value, naive="utc"|"local")` (разбирает ISO-строку или datetime в aware UTC; понимает `Z`, смещения, `+00:00`; значения без пояса трактует как UTC либо как локальное время системы).
- Запись времени переведена на `now_iso()`: `ncheck/db.py` (импортирует `now_iso` из `timeutil` — имя осталось атрибутом `ncheck.db`, его использует `assets.py`; локальная функция `datetime.now()` удалена), `ncheck/scanner.py::build_snapshot` (timestamp снимка и `last_seen` online-устройств), `ncheck/inspect.py::inspect_one_ip`. `db.upsert_device`, `save_snapshot_to_db`, `migrate_known_devices_to_db` пишут UTC по умолчанию; явно переданные `timestamp`/`first_seen` сохраняются как есть. `save_snapshot_to_db` теперь явно заполняет `events.created_at` значением `now_iso()` (раньше был DEFAULT `datetime('now')` без пояса). `time.time()` для длительностей не трогали.
- `ncheck/state.py::cleanup_known_devices` разбирает `last_seen` через `parse_time(last, naive="local")`: старые naive-записи реестра считаются локальным временем, aware-значения с `Z`/смещением сравниваются корректно; нечитаемые значения пропускаются. `update_known_devices` копирует метки из `online_devices` без изменений.
- `ncheck/server/store.py`: локальные копии `utc_now`/`iso_utc`/`parse_time` удалены, они импортируются из `ncheck.timeutil` (публичные имена `store.utc_now/iso_utc/parse_time` сохранены); семантика naive → UTC прежняя. Локальная переменная `now_iso` в `enroll_agent`/`record_agent_report` переименована в `now_iso_value`, чтобы не затенять функцию.
- `ncheck/agent/client.py`, `ncheck/agent/collector.py` и лог в `ncheck/cli.py` уже использовали aware-время — не менялись. `ncheck/reports.py` и `ncheck/web/dashboard.html` не трогали: формат вывода прежний, JS дашборда сам показывает время в локальном поясе браузера.
- Миграция существующих данных: `db.migrate_timestamps_to_utc(db_path=None)` переводит метки в UTC с `+00:00` в `devices(first_seen, last_seen)`, `mac_addresses(first_seen, last_seen)`, `assets(updated_at)`, `scan_runs(started_at, finished_at)` (naive → локальное время) и `events(created_at)` (naive → UTC, т.к. писал SQLite `datetime('now')`); aware `Z`/смещения нормализуются; NULL, пустые и нечитаемые значения не изменяются. Неизменившиеся значения не перезаписываются → повторный запуск даёт нулевые счётчики; отсутствующий файл БД не создаётся. Возвращает `{таблица: число изменённых значений, total}`.
- CLI: `ncheck db fix-time` (`admin_cli.cmd_db_fix_time`) — печатает итог и счётчики по таблицам; если БД ещё не создана, сообщает об этом и файл не создаёт. Схема и `user_version` не менялись — версионирование схемы в 1.5.
- **Файлы:** `ncheck/timeutil.py` (новый), `ncheck/db.py`, `ncheck/scanner.py`, `ncheck/inspect.py`, `ncheck/state.py`, `ncheck/server/store.py`, `ncheck/admin_cli.py`, `tests/test_regressions.py`, `README.md`, `UPDATE_PLAN.md`.
- **Тесты:** 26 → **40 OK** (`TimeTests`: 14 тестов — aware UTC у `now_iso`/`utc_now`, конвертация смещений в `iso_utc`, `parse_time` по умолчанию UTC (`Z`, смещение, naive-datetime), локальная трактовка naive при `naive="local"`, отклонение неизвестного режима и нечитаемых значений, retention реестра с настоящими naive-строками, UTC-значения по умолчанию в `upsert_device`, UTC для `scan_runs`/`devices`/`mac_addresses`/`events` в `save_snapshot_to_db` включая fallback без timestamp, UTC у `scanner.build_snapshot` и `inspect.inspect_one_ip`, миграция naive/aware/мусора/NULL со счётчиками и идемпотентностью, отсутствующая БД не создаётся, вывод `admin_cli db fix-time` и повторный запуск, smoke `server/store` с `create_enrollment_token`/`enroll_agent`/`record_agent_report`/`list_agents`/`build_overview`; `timeutil` добавлен в AST-проверку отсутствия `print`). `ruff` — 0, `compileall` — OK. Smoke: `ncheck db fix-time --help` — OK; `ncheck db fix-time` на временной legacy-БД → 3 обновления, повторно → 0, рабочая `ncheck.db` не изменена; `python -m ncheck.db/state/reports` — OK; `--version` всех трёх entrypoint — `2.1.0.dev1`.
- **Оценка:** 1 день.

**1.5. Миграции схемы** — ✅ **выполнено** (commit `f3288cd`)
- `ncheck/db.py`: `MIGRATIONS = ((1, BASE_SCHEMA),)`, `SCHEMA_VERSION = MIGRATIONS[-1][0]`, `current_schema_version()`, `pending_migrations()`; `init_db`/`upgrade` применяют недостающие миграции, фиксируя `PRAGMA user_version` (прерванное обновление не оставляет базу в промежуточном состоянии); операторы идемпотентны (`IF NOT EXISTS`), база, созданная до появления `user_version`, обновляется без потери данных.
- `ncheck/server/store.py`: `PRAGMA user_version` одна на файл SQLite, поэтому серверная версия хранится в таблице `schema_meta` (ключ `server`): `SERVER_MIGRATIONS`, `SERVER_SCHEMA_VERSION`, `server_schema_version()`.
- CLI: `ncheck db upgrade` (применить недостающие миграции) и `ncheck db status` (клиентская и серверная версии схемы, подсказка об обновлении).
- **Тесты:** `SchemaMigrationTests` — новая БД получает версию, повторная инициализация — no-op, миграция с сохранением данных, статусы клиент/сервер.
- **Оценка:** 1.5 дня.

**1.6. Статусы: коды + локализация** — ✅ **выполнено** (commits `c785f59`, `bd1aa1f`, `3b3727a`)
- В БД/API/данных — коды статусов (`occupied`, `conflict`, `offline`) и типов устройств; русские подписи — только `STATUS_RU`/`DEVICE_TYPE_RU` в `ncheck/config.py`, применяются на уровне представления (дашборд, Excel, CLI-отчёт).
- Сортировка и выборки в SQL — по кодам; регрессионные тесты, утверждавшие русские строки в данных, переведены на коды (см. PR #1).
- **Оценка:** 1.5 дня.

**Итог этапа 1:** ✅ этап выполнен: ленивый конфиг, логирование, SQLite как единый источник истины (1.3), UTC, миграции схемы, статусы-коды. Все P0-риски (R1–R6) закрыты.

---

### Этап 2 — Производительность сканирования (P1)

**Цель:** кратно ускорить полный скан больших подсетей, сохранив корректность.

**2.1. Конкурентный ARP по чанкам** — ✅ выполнено
- Параллелить обработку чанков через `ThreadPoolExecutor` (осторожно с общим `scapy`/сокетом — открывать свой L3-сокет на воркер или использовать `AsyncSniffer`/`srp` с `inter=0` и разбиением по воркерам; проверить потокобезопасность).
- **Файлы:** `ncheck/discovery.py:arp_scan`, `ncheck/settings.py` (новый параметр `arp_workers`, дефолт консервативный).
- **Приёмка:** время ARP на `/20` сокращается минимум в 2 раза (при 4 воркерах) без роста ложных пропусков; тест с моком `srp`.
- **Оценка:** 1.5 дня.

**2.2. Один event loop для асинхронного обогащения** — ✅ выполнено
- Вынести `asyncio.run` из `_hl_identify`/`enrich_device`: батч-функция `enrich_devices(ips)` создаёт один loop и запускает задачи hostlens с семафором (лимит одновременных, например 32/64).
- **Файлы:** `ncheck/enrichment.py:49-55`, `ncheck/scanner.py` (фаза 2).
- **Приёмка:** N хостов обогащаются за один `asyncio.run`; юнит-тест с фейковым hostlens; нет `RuntimeError: asyncio.run() cannot be called from a running event loop` при использовании внутри async-контекста.
- **Оценка:** 1.5 дня.

**2.3. Устранить O(n²) и добавить кэш/батчи** — ✅ выполнено
- Построить `by_ip = {d["ip"]: d for d in online_devices}` один раз; фазы 3b/3c работают по индексу.
- Батчевые DNS/NetBIOS/LLMNR-резолвы с ограниченным параллелизмом и таймаутами.
- **Файлы:** `ncheck/scanner.py`, `ncheck/enrichment.py`.
- **Приёмка:** поиск устройств за O(1); тест-регрессия на состав результата при малом датасете; профилирование подтверждает.
- **Оценка:** 1 день.

**2.4. Прогресс и наблюдаемость** — ✅ выполнено
- Прогресс через `logging`/callback (вместо `\r`-печати), тайминги по фазам в debug-логе, сводка в конце.
- **Файлы:** `ncheck/scanner.py`, `ncheck/discovery.py`, `ncheck/cli.py`.
- **Приёмка:** в логе есть `phase=... duration=...`; вывод не ломает перенаправление stdout.
- **Оценка:** 0.5 дня.

**2.5. Бенчмарк** — ✅ выполнено
- Скрипт/тест-маркер, замеряющий `build_snapshot` на моках для `/20` (и/или на реальной сети с `--no-save`), зафиксировать базовую линию до и после.
- **Файлы:** `tests/` (benchmark/slow-тесты), опционально `scripts/bench.py`.
- **Приёмка:** зафиксированные числа в отчёте по этапу; цель — ≥2× ускорение на `/20`.
- **Оценка:** 0.5 дня.

**Итог этапа 2:** ✅ выполнено. Бенчмарк `scripts/bench.py` (моки, имитированная задержка I/O): ARP `/20` — **3.9×** (1.32 с → 0.34 с при 4 воркерах), обогащение 200 хостов — **27.5×** (2.11 с → 0.08 с, один event loop). Скан `/20` (4094 адреса) становится пригодным для регулярного мониторинга, а не «на ночь».

---

### Этап 3 — Продукт: API, UI, уведомления, сеть (P1–P2)

**Цель:** превратить инструмент в платформу мониторинга для команды.

**3.1. Пагинация, фильтры, сортировка API** — ✅ выполнено
- `/api/devices?limit=&offset=&status=&q=&sort=`; `/api/agents?status=`; `/api/scans?limit=&offset=`; единый формат `{items, total, limit, offset}`; валидация параметров, лимит по умолчанию/максимум.
- **Файлы:** `ncheck/server/app.py`, `ncheck/server/store.py`, `ncheck/web/dashboard.html`.
- **Приёмка:** контракт покрыт тестами; дашборд использует серверные фильтры.
- **Оценка:** 2 дня.
- **Реализовано:** единый контракт `{items,total,limit,offset}` — `store.query_devices/query_agents/query_scan_runs` + `clamp_page_limit` (default 100, max 1000), валидация в `app.py` (нечисловой limit/offset и неизвестное поле sort → 400); 14 pytest-тестов `tests/test_api.py`; дашборд читает `items` и показывает `total`. Серверные фильтры в UI и пагинация — этап 3.2.

**3.2. Единый веб-UI** — ✅ выполнено
- Выбрать один UI (живой `dashboard.html`), встроить его в `reports.py` (или наоборот — статический снимок как экспорт того же шаблона); добавить вкладки «Активы», «История сканов», «События/алерты», «Агенты».
- **Файлы:** `ncheck/web/`, `ncheck/reports.py`, `ncheck/server/app.py`.
- **Приёмка:** один набор компонентов/стилей; статический HTML генерируется из того же источника.
- **Оценка:** 3–4 дня.
- **Реализовано:** `dashboard.html` — единый источник живого UI и статического снимка: вкладки «Активы», «История сканов», «События/алерты», «Агенты»; серверные фильтры (q/status/sort у устройств, status у агентов и событий) и пагинация `{items,total,limit,offset}`; новый `/api/events` + `store.query_events` (LEFT JOIN с devices). `reports.write_html_dashboard` строит `build_dashboard_payload` и встраивает его в тот же шаблон (`window.NCHECK_EMBEDDED`, экранирование `<`, `>`, `&`, U+2028/2029). Тесты: `tests/test_web_ui.py` (9) + обновлены 2 регрессионных теста под новый снимок.

**3.3. Уведомления** — ✅ выполнено
- Читать таблицу `events` (`IP_CONFLICT`, новые устройства, уход в offline); правила и каналы: webhook, e-mail (SMTP), Telegram; настройки в `config.toml`; дедупликация.
- **Файлы:** новый `ncheck/server/notifications.py`, `ncheck/db.py`, `ncheck/server/scheduler.py`, `ncheck/settings.py`.
- **Приёмка:** событие из скана доставляется в тестовый webhook; повторно не дублируется; конфиг валидируется.
- **Оценка:** 2.5 дня.
- **Реализовано:** новый `ncheck/server/notifications.py` (webhook POST JSON, SMTP, Telegram Bot API; `validate_config`, `build_message`, `notify_pending_events`); миграция схемы v2 — `notification_log` (UNIQUE(event_id, channel)); `db.record_event` с окном дедупликации (`notifications.dedup_window_hours`, по умолчанию 24 ч) и события жизненного цикла DEVICE_NEW/DEVICE_OFFLINE/DEVICE_ONLINE в `save_snapshot_to_db`; рассылка после скана в `scan_service.run_network_scan` (планировщик вызывает его же — `scheduler.py` не менялся); секция `[notifications]` в конфиге и переменные `NCHECK_NOTIFY_*`; `ncheck-server notify-test` и валидация конфига при `serve`. Тесты: `tests/test_notifications.py` (13, включая доставку в локальный webhook-сервер и повторную недоставку).

**3.4. Экспорт из API** — ✅ выполнено
- CSV/JSON/XLSX для устройств/активов/событий с учётом фильтров.
- **Файлы:** `ncheck/server/app.py`, `ncheck/reports.py`.
- **Приёмка:** выгрузка совпадает с фильтром; тесты на content-type/имя файла.
- **Оценка:** 1 день.
- **Реализовано:** `/api/export/devices` (фильтры status/q/sort как у `/api/devices`, активы в тех же строках) и `/api/export/events` (фильтр event_type); форматы csv (UTF-8 BOM для Excel), json, xlsx (шапка, закреплённая строка, автоширина); `Content-Disposition: attachment; filename="<kind>-<UTC-штамп>.<ext>"`. Сериализаторы — `reports.rows_to_csv/json/xlsx_bytes`; пагинация отключена через `query_devices/query_events(limit=None)`. Ошибочный format/неизвестное поле sort → 400. Тесты: `tests/test_export.py` (10).

**3.5. Мультиподсети** — ✅ выполнено
- Список сетей в конфиге, независимые/объединённые снимки, идентификация устройств по MAC/IP с учётом пересечений, отчёты по каждой и сводно.
- **Файлы:** `ncheck/settings.py`, `ncheck/scanner.py`, `ncheck/db.py`, `ncheck/server/scan_service.py`, `ncheck/reports.py`.
- **Приёмка:** скан двух подсетей из одного конфига; данные не смешиваются; тесты на моках.
- **Оценка:** 3 дня.
- **Реализовано:** `scan.subnets` (список CIDR) + `NCHECK_SUBNETS`; `settings.get_scan_subnets()` (валидация через ipaddress, нормализация, дедупликация); `scan_service.run_network_scans()` — последовательный скан всех подсетей, каждая со своим `scan_runs`/`scan_devices` (данные не смешиваются), таблица `devices` общая: идентификация по MAC важнее IP (пересекающиеся подсети не плодят дубли); `report_path_for_subnet()` — отчёт на подсеть (`report_10-0-0-0_24.xlsx`) + сводная строка по каждой в `scan-once`; планировщик сервера сканирует все подсети за цикл. Снимки по-прежнему независимые (объединение — на уровне БД/API). Тесты: `tests/test_multi_subnet.py` (10, моки build_snapshot).

**3.6. IPv6** — ✅ выполнено
- Обнаружение через NDP/пассивный трафик, идентификация по link-local/глобальным адресам, отображение в отчётах; аккуратно с областями видимости.
- **Файлы:** `ncheck/discovery.py`, `ncheck/scanner.py`, `ncheck/db.py`, `ncheck/classifier.py`.
- **Приёмка:** IPv6-хосты обнаруживаются в тестовой среде (или задокументировано ограничение); существующий IPv4-функционал не регрессирует.
- **Оценка:** 4–5 дней (исследование + реализация).
- **Реализовано:** `discovery.ndp_passive_discovery(prefix)` — пассивное обнаружение по NDP (NS/NA/RS/RA/Redirect) и mDNS (UDP 5353), возвращает {адрес: MAC}; разбор пакетов вынесен в `_ndp_packet_source` (тестируется созданными scapy-пакетами). `scanner.build_snapshot` определяет семейство адресов: IPv6-ветка `_build_snapshot_ipv6` — без ARP и обогащения, `total_hosts=None` (число адресов /64 не имеет смысла), порты nmap с `-6` при `--enable-ports`, passive_timeout=0 заменяется окном 15 с. Отчёты: `_report_ip_sort_key` (IPv4+IPv6 в `compute_changes`), лист «Все IP» и сводка — без перебора адресов префикса; CLI-сводка и JSON — «не оценивается». `db.py`/`classifier.py` не потребовались (IP — TEXT, классификация по портам). Ограничение задокументировано: обнаружение только пассивное (активный NDP-перебор /64 невыполним). Тесты: `tests/test_ipv6.py` (10); IPv4-набор не тронут (129 тестов зелёные).

**Итог этапа 3:** ~12–14 дней.

---

### Этап 4 — Безопасность и эксплуатация (P2)

**Цель:** сделать продукт безопасным и удобным для постоянного развёртывания.

**4.1. Аутентификация и RBAC**
- Обязательная аутентификация чтения API (сессии/API-ключи), роли (viewer/operator/admin), аудит действий в отдельной таблице.
- **Файлы:** `ncheck/server/app.py`, `ncheck/server/store.py`, новый `auth.py`.
- **Приёмка:** без токена API отвечает 401; роли ограничивают действия; аудит пишется.
- **Оценка:** 3–4 дня.

**4.2. Управление токенами агентов**
- Срок жизни, ротация, revoke, лимит попыток enroll; rate limiting на API и enroll.
- **Файлы:** `ncheck/server/store.py`, `ncheck/server/app.py`, `ncheck/agent/cli.py`.
- **Приёмка:** истёкший/отозванный токен отклоняется; клиент умеет пере-enroll по инструкции; 429 при флуде.
- **Оценка:** 2 дня.

**4.3. Ужесточение CSP**
- Изъять `'unsafe-inline'`: вынести CSS/JS в отдельные файлы либо ввести nonce для скриптов/стилей.
- **Файлы:** `ncheck/server/app.py`, `ncheck/web/`.
- **Приёмка:** дашборд работает при `script-src 'self'`/nonce; CSP-тест в наборе.
- **Оценка:** 1 день.

**4.4. Продакшен-запуск** — ✅ **выполнено** (commit `9612dfc`)
- WSGI через waitress (`ncheck/server/cli.py`: `_use_waitress()`, extras `[server]`); `app.run` оставлен только для локальной отладки.
- Планировщик — в том же процессе, но с `--no-scheduler` и graceful `stop()` при завершении; вынос в отдельный сервис/cron — опциональное развитие.
- **Оценка:** 2 дня.

**4.5. Упаковка, релизы, развёртывание** — ◐ **частично выполнено**
- Выполнено: extras `[server]` (waitress) / `[agent]` (requests) / `[dev]` (commit `9d627de`); `deploy/setup_ubuntu.sh` — systemd-развёртывание на Ubuntu Server (PR #4); `run.py` удалён (PR #3); `requirements.txt` очищен от неиспользуемых пакетов (этап 0).
- Осталось: вынос агентских/сканерных зависимостей из базового `requirements.txt` (или `pyproject` + lock); CHANGELOG, LICENSE, теги, сборка wheel/sdist; Dockerfile/Compose; Windows-служба (NSSM/WinSW); скрипт установки агента; релиз v2.1.0.
- **Файлы:** `pyproject.toml`, `requirements.txt`, `Dockerfile`, `deploy/`, `CHANGELOG.md`, `LICENSE`, `.github/workflows/release.yml`.
- **Приёмка:** `pip install .[server]` поднимает только нужное; wheel ставится в чистый venv; есть релиз v2.1.0 с артефактами.
- **Оценка:** 3–4 дня.

**Итог этапа 4:** ~11–13 дней.

---

## 5. Быстрые победы (1–2 дня)

| Задача | Эффект | Время |
|---|---|---|
| `git init` + `.gitignore` + первый коммит | страховка изменений, база для CI | 0.5 дня |
| Удалить `server/` | минус ~15 мёртвых файлов и тяжёлый стек | 0.5 дня |
| `--version` в `ncheck/cli.py` | ожидаемое поведение CLI | 0.25 дня |
| Переустановить пакет (`pip install -e .`) | появятся `ncheck-server`/`ncheck-agent`, версия `2.1.0.dev1` | 0.25 дня |
| CI с `unittest` + `compileall` + `ruff` | регрессии ловятся автоматически | 0.5 дня |
| Убрать неиспользуемые зависимости из `requirements.txt` (после grep-проверки) | быстрее установка, меньше поверхность атаки | 0.5 дня |
| Заменить `O(n²)`-поиск на dict по IP в `scanner.py` | простой локальный выигрыш | 0.25–0.5 дня |
| `now_iso()`/`utc_now()` из `ncheck/timeutil.py` в местах записи времени | убирает сдвиг времени в БД | сделано в 1.4 |
| `asyncio.run` один раз на батч хостов | крупный выигрыш на фазе 2 за минимум изменений | 1–1.5 дня |

Итого «быстрые победы» первых двух дней: git, чистка legacy, `--version`, CI, синхронизация venv, удаление мусорных зависимостей — это уже заметный прогресс без рискованных переделок.

---

## 6. Метрики успеха

| Метрика | Текущее значение | Цель (после этапа) |
|---|---|---|
| Полное время скана `/20` (4094 адреса) | бенчмарк `scripts/bench.py` (моки, имитированная задержка): ARP `/20` **3.9×** (1.32 с → 0.34 с, 4 воркера), обогащение 200 хостов **27.5×** (2.11 с → 0.08 с) | **≥2× ускорение** — выполнено (этап 2) |
| Покрытие тестами критических модулей | 53 теста, только `test_regressions.py` (unittest) | ≥70% строк по `ncheck/` (coverage.py), pytest, тесты для scanner/db/state/server-API/agent |
| Количество открытых P0-рисков (R1–R6) | 0 из 6 — все P0 закрыты (R3 — этап 1.3) | **0** после этапа 1 |
| P1-рисков (R7–R17) | открыто 2 полноценных (R10, R15) + R12 частично; закрыто 8: R7 (1.2), R8 (2.2), R9 (1.1), R11, R13 (этап 0), R14 (3.1), R16 (2.3), R17 (2.1) | ≤3 после этапа 2 — выполнено; R14 закрыт в 3.1 |
| Наивные timestamp в БД | 0 (1.4): библиотека пишет UTC с `+00:00`, старые БД переводятся `db fix-time` | **0** после этапа 1.4 |
| Параллельно пишущиеся хранилища (JSON + SQLite) | 1 (SQLite): JSON-реестр и история не пишутся и не читаются сканом (этап 1.3) | **1 (SQLite)** после этапа 1.3 |
| Миграции схемы | есть: `PRAGMA user_version` + `ncheck db upgrade`/`db status` (1.5) | версионирование `user_version` с тестом миграции |
| CI | есть (`.github/workflows/ci.yml`), прогон на push/PR | зелёный на каждый PR |
| Установка агента | вручную | extras `[agent]` (2 пакета) + инструкция/скрипт |
| Время до первого ответа API на 1000 устройствах | пагинация/фильтры в API (3.1): default limit=100, max=1000 | пагинация по умолчанию ≤100, ответ < 200 мс |

---

## 7. Стратегия тестирования

1. **Фреймворк:** переход на `pytest` (unittest-тесты запускаются как есть); добавить `pytest-cov`, `pytest-asyncio` для batched-обогащения.
2. **Изоляция внешних зависимостей:**
   - Scapy: моки `srp`, `sniff`/`AsyncSniffer`, `get_if_list`; фиктивные ответы ARP/SSDP.
   - nmap: мок `nmap.PortScanner`; проверка сборки аргументов.
   - hostlens: фейковый `HostLens.identify` (async) — проверка режимов и батч-запуска.
   - Сеть/HTTP: `responses`/`requests-mock` или собственный мок-сервер; для сервера — Flask `test_client`.
   - OS-вызовы (`snmpget`, `nmblookup`, PowerShell): monkeypatch `subprocess.run`.
3. **Фикстуры `tmp_path`:** временные БД, конфиги, JSON-состояние; никогда не трогать реальные `ncheck.db`, `config.toml`, `known_devices.json`.
4. **Обязательные новые тесты:**
   - время: UTC-запись, `parse_time` naive/aware, retention через границу суток;
   - миграции БД с версии N на N+1;
   - конкурентный ARP (порядок/IP→MAC-агрегация, отсутствие дублей);
   - батч-обогащение (один loop, семафор, ошибки отдельных хостов не валят батч);
   - API: пагинация/фильтры/сортировка, коды статусов, 401/403/429, CSP-заголовки;
   - уведомления: доставка и дедупликация;
   - CLI: `--version`, `--show-config`, коды возврата.
5. **CI-матрица:** Python 3.11–3.13 (Linux, закреплённые зависимости требуют >=3.11) + хотя бы 3.12 на Windows (важно для PowerShell-веток коллектора агента); `ruff check`, `compileall`, `pytest --cov`.
6. **Бенчмарки:** отдельный маркер `@pytest.mark.benchmark` / `slow`, не блокирует PR; фиксирует время ARP/обогащения на моках для `/20`.
7. **Smoke-сценарий вручную/в nightly:** реальный `ncheck --no-save` в тестовом сегменте, `ncheck-server init-db` → `token` → `serve`, `ncheck-agent enroll/run` в контейнере.

---

## 8. Риски выполнения плана

| Риск | Вероятность | Митигация |
|---|---|---|
| Рефакторинг конфига (`config.py`) затронет почти все модули | высокая | делать механически с полным прогоном тестов; временный слой совместимости (`settings.X` + старые константы) |
| Отказ от JSON-реестра сломает существующих пользователей | средняя | `db migrate-known` с идемпотентным импортом, предупреждение в логе на один релиз, документация в README |
| Потокобезопасность Scapy при параллельном ARP | средняя | отдельный сокет на воркер, консервативный дефолт `arp_workers=4`, тесты с моками, возможность выключить |
| Неявные зависимости поведения от локального времени | средняя | миграция существующих записей, тесты на границе дня/часового пояса |
| Изменение API сломает `dashboard.html` | средняя | версия API/контрактные тесты, обновлять UI в том же PR |
| Потеря данных при миграциях SQLite | низкая/средняя | transactional DDL, резервная копия перед миграцией, тесты на копии; WAL |
| Удаление зависимостей окажется преждевременным (например, `etherlyzer`/`ldap3` для будущих функций) | средняя | сначала grep+импорт-тест, держать extras/опциональность, удалять только доказанно неиспользуемое |
| IPv6/мультиподсети выйдут за оценку | высокая | выделить отдельный research-спайк (1–2 дня), зафиксировать ограничения, вынести в отдельный релиз |
| Нет выделенного времени на CI/упаковку | средняя | включить в definition of done каждого этапа; быстрые победы дают раннюю видимость |

---

## 9. План на ближайшие 2 недели (10 рабочих дней)

**Неделя 1 — стабилизация и фундамент**
- **Пн:** git init, `.gitignore`, первый коммит; инвентаризация зависимостей (grep по неиспользуемым), зафиксировать baseline-тесты (15 OK). *(0.5–1 день)*
- **Вт:** удалить `server/`; `--version`; переустановка `pip install -e .` (появление `ncheck-server`/`ncheck-agent`, версия 2.1.0.dev1); поправить README в части изменений. *(1 день)*
- **Ср:** CI (GitHub Actions: `unittest`, `compileall`, `ruff`, матрица 3.11–3.13); почистить `requirements.txt`. *(1 день)*
- **Чт:** Этап 1.1 — ленивый `Settings`/`get_settings()`, убрать `openpyxl` из конфига; обновить тесты. *(1.5 дня → Чт–Пт)*
- **Пт:** завершение 1.1; старт 1.2 — единый логгер и замена `print` в `scanner.py`/`discovery.py`. *(1 день)*

**Неделя 2 — данные и производительность**
- **Пн:** завершить 1.2 (остальные модули), `--log` через FileHandler. *(1 день)* ✅ выполнено
- **Вт:** Этап 1.4 — UTC везде, тесты naive/aware — ✅ выполнено; Этап 1.5 — каркас миграций `user_version` + первая миграция — следующий. *(1.5 дня → Вт–Ср)*
- **Ср:** завершение миграций; старт 1.3 — проектирование отказа от JSON-реестра, `db migrate-known`. *(1 день)*
- **Чт:** 1.3 — перевод `scan_service.py`/`cli.py` на SQLite-only, обновление тестов и README. *(1 день)*
- **Пт:** Этап 2.2 — один event loop для батч-обогащения + тест с фейковым hostlens; ретроспектива двух недель, сверка метрик (P0 → 0, время скана). *(1 день)*

**Контрольные точки:**
- Конец недели 1: git+CI зелёные, legacy удалён, CLI `--version` работает, конфиг ленивый, тесты ≥15 OK.
- Конец недели 2: P0-риски закрыты (R1–R6), обогащение батчевое, есть план/бенчмарк для ARP и остальных пунктов этапа 2.

---

## 10. Сводка приоритетов (TL;DR)

1. **Сначала — Этап 0:** git, удалить legacy `server/`, `--version`, синхронизировать установку, CI. Никакой новой функциональности до этого.
2. **Затем — Этап 1:** ленивый конфиг, `logging`, SQLite как единственное хранилище, UTC, миграции, статусы-коды. Это снимает главные P0.
3. **Потом — Этап 2:** параллельный ARP и батчевое асинхронное обогащение, O(1)-поиск, бенчмарк `/20`.
4. **Далее — Этап 3:** пагинация/фильтры API, единый UI, уведомления по `events`, мультиподсети, IPv6.
5. **В завершение — Этап 4:** аутентификация/RBAC/аудит, управление токенами, строгий CSP, продакшен-WSGI, extras/релизы/Docker/systemd/Windows-служба.
