# Архитектура NetworkCheck

Version пакета `ncheck`: **2.2.1** (`ncheck/__init__.py`). Три точки входа объявлены в `pyproject.toml`:

| Команда | Модуль | Роль |
|---|---|---|
| `ncheck` | `ncheck.cli:main` | CLI-сканер локальной сети и отчёты |
| `ncheck-server` | `ncheck.server.cli:main` | Центральный сервер: API, дашборд, планировщик |
| `ncheck-agent` | `ncheck.agent.cli:main` | Агент сбора инвентаря на хостах |

## Общая схема

```text
                        ┌─────────────────────────────────────────────┐
                        │                 ncheck (CLI)                │
                        │  cli.py → scanner.build_snapshot()          │
                        │  discovery / enrichment / classifier        │
                        │  reports: Excel · JSON · HTML-дашборд       │
                        └───────────────┬─────────────────────────────┘
                                        │ читает/пишет
                                        ▼
                        ┌─────────────────────────────────────────────┐
                        │            SQLite ncheck.db                 │
                        │  devices · mac_addresses · assets · labels  │
                        │  events · scan_runs · scan_devices          │
                        │  notification_log                           │
                        │  + серверные таблицы (schema_meta)          │
                        └───────────────▲─────────────────────────────┘
                                        │ та же база
                        ┌───────────────┴─────────────────────────────┐
                        │              ncheck-server                  │
                        │  app.py (Flask): /api/*, дашборд, CSP       │
                        │  scheduler.py: фоновый скан в том же процессе│
                        │  scan_service.py: скан всех подсетей        │
                        │  notifications.py: webhook/SMTP/Telegram    │
                        └───────▲───────────────────────▲─────────────┘
                                │ REST /api/v1/agents   │ доставка событий
                                │ enroll/report         ▼
                        ┌───────┴───────┐      ┌─────────────────────┐
                        │ ncheck-agent  │      │ каналы уведомлений  │
                        │ collector →   │      │ webhook · SMTP ·    │
                        │ client →      │      │ Telegram Bot API    │
                        │ HTTP-клиент   │      └─────────────────────┘
                        └───────────────┘
```

Ключевые свойства схемы:

- **Единый источник истины — SQLite** (`storage.database`, по умолчанию `ncheck.db`). CLI-сканер и центральный сервер работают с одной базой; серверные таблицы живут в том же файле, но версионируются отдельно (`schema_meta`).
- **Планировщик сервера — поток в том же процессе**, что и Flask-приложение (`server/scheduler.py`), без перекрывающихся запусков.
- **Уведомления** читают таблицу `events`, рассылают по настроенным каналам и ведут журнал доставки `notification_log` с ретраем по каналам при частичном сбое.
- **Агент** только собирает инвентарь и отправляет отчёты на сервер; управляющих команд не выполняет.

## Карта модулей

### Ядро клиента

| Модуль | Зона ответственности |
|---|---|
| `ncheck/settings.py` | Единственный владелец конфигурации: `DEFAULT_CONFIG`, поиск файла, TOML-слияние, переменные окружения (`NCHECK_*`), кэш `get_config()` |
| `ncheck/config.py` | Ленивый фасад над настройками: прежние имена констант разрешаются через `__getattr__` при обращении; импорт без сайд-эффектов, не тянет openpyxl; коды статусов (`STATUS_OCCUPIED` и др.) и русские подписи `STATUS_RU` |
| `ncheck/timeutil.py` | Единые функции времени: `utc_now`, `now_iso`, `iso_utc`, `parse_time`; всё UTC с офсетом `+00:00`; без print и логгера |
| `ncheck/logging_config.py` | `configure_logging()`: обработчики логгера `ncheck` (stderr + файл); точки входа настраивают логирование сами |
| `ncheck/utils.py` | Прогресс-бар ARP, безопасное чтение атрибутов, форматирование уверенности, сигнал Ctrl+C, определение WSL, локальные интерфейсы, проверка совпадения подсети |
| `ncheck/discovery.py` | Обнаружение: `arp_scan` (чанками), `passive_discovery` (mDNS/SSDP/NetBIOS/LLMNR), `ndp_passive_discovery` (IPv6), `scan_ports`/`scan_ports_batch` (nmap), `format_ports`; флаг `HAS_NMAP` |
| `ncheck/enrichment.py` | Обогащение профилей: HostLens, reverse DNS, OUI; резолвинг имён через Windows DNS и NetBIOS (WSL); `llmnr_probe`; баннеры HTTP/TLS/SSH/FTP/VNC/SSDP, ICMP TTL и оценка ОС; SNMP (`snmpget`) и SMB (`impacket`); флаги `HAS_HOSTLENS`, `HAS_MAC_VENDOR`, `HAS_SNMPGET`, `HAS_IMPACKET` |
| `ncheck/classifier.py` | `classify_device()`: правила по открытым портам (`DEVICE_TYPE_RULES`), при отсутствии результата — по производителю (OUI); возвращает `(тип, уверенность)` |
| `ncheck/scanner.py` | Оркестратор полного скана: только `build_snapshot()` (+ IPv6-ветка); все «кирпичики» — в соседних модулях |
| `ncheck/state.py` | Legacy-работа с JSON (реестр, история) для миграции и утилит; ретенция реестра; обновление реестра после скана; статистика по IP из истории |
| `ncheck/db.py` | Клиентская схема SQLite, подключения (`PRAGMA foreign_keys = ON`), `upsert_device`, сохранение снимка, запись событий с дедупликацией, миграции схемы (`PRAGMA user_version`), миграция данных из JSON, `fix-time`, резервные копии |
| `ncheck/retention.py` | Ретенция и месячные агрегаты (п. 3.4): роллап `monthly_stats` (идемпотентный пересчёт/добор месяцев), сжатие старых строк `scan_devices` с обязательным пересчётом агрегатов за удаляемые периоды до удаления, политика `[retention]` |
| `ncheck/reports.py` | Отчёты: Excel-листы, `compute_changes`, JSON, SVG-диаграммы, статический HTML-дашборд, выгрузки CSV/JSON/XLSX для API |
| `ncheck/excel_styles.py` | Стили оформления Excel (цвета заполнений, рамки, выравнивание); вынесены из `config.py`, чтобы импорт настроек не тянул openpyxl |
| `ncheck/inspect.py` | Режим инспекции одного/нескольких IP: полный цепочка зондов по IP + история; не влияет на реестр и историю |
| `ncheck/diagnose.py` | Диагностика окружения (`ncheck --check`): WSL/root/библиотеки, интерфейсы, совпадение подсети, ARP-тест |
| `ncheck/assets.py` | Активы устройств: организационные поля (инвентарный номер, расположение — здание/стойка/комната, ответственный…), поиск устройства по id/IP/MAC/имени, CRUD |
| `ncheck/topology.py` | Топология и локация (п. 5.3): SNMP-опрос управляемых коммутаторов через системные `snmpwalk`/`snmpget` (без новых зависимостей): ifTable (ifDescr/ifName/ifAlias) + FDB-таблица моста BRIDGE-MIB; MAC-адреса коммутатора сопоставляются с реестром → привязки `device_uplinks`; смена привязки — событие `UPLINK_CHANGED`; флаг `HAS_SNMPWALK` |
| `ncheck/admin_cli.py` | Административные команды `ncheck db init/upgrade/status/migrate/fix-time/backup/retention`, `ncheck assets list/show/edit/export/inventory` и `ncheck topology poll/list/show` |
| `ncheck/cli.py` | Интерфейс командной строки: argparse, маршрутизация (`db`/`assets`/`topology` → admin_cli), диагностика, предупреждения, режим инспекции, полный скан, формирование отчётов |
| `ncheck/web/dashboard.html` | Единый шаблон дашборда — генерируемый артефакт из частей `web-src/dashboard.{html,css,js}` (сборщик `scripts/build_dashboard.py`); живой режим (данные из `/api/*`) и статический снимок (данные встроены в `window.NCHECK_EMBEDDED`). Вкладки: Активы (сортировка/группировка, карточка устройства, экспорт CSV/XLSX/JSON), История сканов (сравнение двух сканов и его выгрузка csv/xlsx/json), События/алерты (workflow ack/resolve, экспорт), Агенты, Токены регистрации (выпуск/отзыв, роль admin), Уведомления (состояние каналов и тест доставки, роль operator), Отчёты (генерация отчётов по скану html/xlsx/json/pdf, роль operator), Аналитика (SVG-графики без внешних библиотек), Аудит (журнал действий API, роль admin); в шапке — выбор интервала автообновления (выкл/15с/30с/60с/5мин, localStorage), переключатель светлой/тёмной темы |

### Сервер (`ncheck/server/`)

| Модуль | Зона ответственности |
|---|---|
| `app.py` | Flask-приложение `create_app()`: маршруты `/api/*` (health, overview, devices, scans, agents, events, audit, notifications, reports, export, контур агентов: заявка/опрос/отчёт), RBAC-фильтр `before_request`, rate limiting, CSP-заголовки с nonce, отдача шаблона дашборда |
| `auth.py` | API-ключи RBAC: роли `viewer < operator < admin`, хранение только SHA-256-хешей (`nk_`-префикс), выпуск/отзыв ключей, журнал аудита `audit_log`, `prune_audit` по retention |
| `ratelimit.py` | `SlidingWindowLimiter`: внутрипроцессный лимит скользящего окна по IP; при превышении — 429 с заголовком `Retry-After` |
| `store.py` | Серверная схема (`schema_meta`): агенты, заявки на регистрацию, отчёты агентов; регистрация агента (заявка → одобрение администратором → постоянный `agnt_`-токен), ротация/отзыв, TTL токенов; приём отчётов с обогащением `devices`; запросы с фильтрами/сортировкой/пагинацией; сводка KPI |
| `notifications.py` | Конвейер уведомлений: выборка необслуженных событий из `events`, каналы webhook/SMTP/Telegram, дедупликация доставки через `notification_log`, ретрай по каналам при частичном сбое; валидация секции `[notifications]` |
| `scan_service.py` | Серверный сетевой скан: `run_network_scan` (реестр и предыдущий снимок из БД, сохранение снимка, опрос коммутаторов при `topology.enabled` — п. 5.3, уведомления, опциональный Excel-отчёт) и `run_network_scans` для списка подсетей |
| `scheduler.py` | `NetworkScanScheduler(threading.Thread)`: периодический скан в том же процессе, блокировка от перекрывающихся запусков, запуск сразу при старте, graceful `stop()`; `BackupScheduler` (резервное копирование, аренда `db-backup`) и `RetentionScheduler` (ретенция: роллап + сжатие, аренда `db-retention`) — по тому же образцу |
| `cli.py` | `ncheck-server`: команды `init-db`, `notify-test`, `key`, `token`, `agent`, `scan-dispatch` (назначения сегментов агентам, п. 5.1), `serve` (waitress либо Flask dev-сервер), `scan-once` |

### Агент (`ncheck/agent/`)

| Модуль | Зона ответственности |
|---|---|
| `collector.py` | Кроссплатформенный сбор инвентаря (Windows PowerShell CIM / Linux sysfs, os-release): hostname, fqdn, домен, ОС, CPU, память, uptime, диски, интерфейсы и MAC; сырые серийные идентификаторы не передаются — `hardware_id` это SHA-256 |
| `client.py` | HTTP-клиент агента: состояние (`agent.json`), `enroll` по токену регистрации, `send_inventory_once` на `/api/v1/agents/report`, цикл `run_agent(interval=300)`; `AgentTokenRejected` — остановка цикла при отозванном/истёкшем токене |
| `cli.py` | `ncheck-agent`: `collect` (печатать инвентарь), `enroll`, `run`, `scan` (один проход распределённого скана, п. 5.1); путь состояния по умолчанию — `user_config_dir("NetworkCheck")/agent.json` |
| `ncheck/agent_schema.py` | Общая схема отчёта агента (`REPORT_SCHEMA_VERSION = 1`) и `validate_report_payload` — валидация на агенте и сервере |
| `dispatch.py` | Распределённое сканирование (п. 5.1): опрос назначенных сегментов (`GET /api/v1/agents/scan-tasks`), скан подсети `scanner.build_snapshot` и отправка результата (`POST /api/v1/agents/scan-results`); ошибки отдельного сегмента не рвут цикл отчётов |

## Этапы полного скана

Оркестратор — `scanner.build_snapshot()` (IPv4). Для IPv6-подсети существует отдельная ветка `_build_snapshot_ipv6()` без ARP и обогащения.

1. **ARP-сканирование** (Фаза 1) — `discovery.arp_scan()`: чанками по `limits.chunk_size`, прогресс-бар; несколько MAC на один IP означают конфликт (`status = conflict`).
2. **Пассивное обнаружение** (Фаза 1b, если `scan.passive_timeout > 0`) — `discovery.passive_discovery()`: mDNS/SSDP/NetBIOS/LLMNR-трафик; адреса без ARP-ответа добавляются как `passive_only`.
3. **Обогащение профилей** (Фаза 2) — `enrichment.enrich_devices()`: HostLens в режиме `scan.enrich_mode` (fast/normal/deep), reverse DNS, OUI по MAC; параллельно до `limits.enrich_max_concurrent` запросов.
4. **Имена WSL** (Фаза 2b, только в WSL) — для неразрешённых адресов: сначала Windows DNS (`resolve_hostnames_via_windows`), затем NetBIOS (`resolve_hostnames_via_netbios`, потоки `limits.netbios_max_workers`).
5. **Порты + классификация** (Фаза 3, при `--enable-ports` и наличии nmap) — `discovery.scan_ports_batch()` по диапазону `scan.ports` с аргументами `scan.nmap_args`; затем `classifier.classify_device()` (порт-правила + OUI, побеждает более высокая уверенность).
6. **Баннеры** (Фаза 3b) — `enrichment.gather_banners()`: HTTP/HTTPS, TLS, SSH/FTP/VNC, UPnP/SSDP, ICMP TTL и оценка ОС по TTL; пул до 20 воркеров.
7. **SNMP/SMB/LLMNR** (Фаза 3c) — `snmp_probe()` (если есть системный `snmpget`), `smb_probe()` только при открытом 445 (impacket), `llmnr_probe()` для устройств без имени; LLMNR/SMB-имена дополняют hostname.
8. **Сборка снимка** — online-устройства плюс offline-записи реестра, которые попадают в сканируемую подсеть (устройства из других подсетей в offline текущего снимка не входят). Снимок: `timestamp`, `subnet`, `ip_version`, `devices`, `online_count`, `offline_count`, `passive_count`, `total_hosts`.
9. **Сохранение в БД** — CLI/сервер вызывают `db.save_snapshot_to_db()`: запись в `scan_runs`, upsert устройств (`scan_devices` с полным raw-JSON), события `DEVICE_NEW`/`DEVICE_OFFLINE`/`DEVICE_ONLINE`/`IP_CONFLICT` с окном дедупликации, материализацию изменений полей устройств в `device_changes` (сравнение с предыдущим снимком), сохранение наблюдений TLS-сертификатов в `device_certificates` и событие `CERT_EXPIRING` для истекающих (порог `[certificates] warn_days`); при заполнении подсети выше `free_ips.notify_threshold` — событие `SUBNET_BUSY` (направление 1 плана развития).
10. **Отчёты** — `reports.write_excel_report()` всегда; дополнительно `--json` и `--html` (см. [reports.md](reports.md)).

Для IPv6: NDP/mDNS-пассивное обнаружение вместо ARP (`total_hosts = None`), фазы обогащения и резолвинга имён пропускаются, порты — nmap с флагом `-6` при явном включении.

## Серверная часть

### Flask-приложение (`server/app.py`)

- `create_app()` инициализирует базу (`store.init_server_db()`), чистит журнал аудита по `server.audit_retention_days` и ставит два лимитера: общий `SlidingWindowLimiter(api_rate_limit_per_minute, 60)` для `/api/*` и усиленный `SlidingWindowLimiter(enroll_attempts, enroll_window_minutes*60)` для регистрации.
- Аутентификация (`before_request`): `/api/health` публичный; пути агентов `/api/v1/agents/*` аутентифицируются собственными токенами; остальные `/api/*` требуют `Authorization: Bearer <API-ключ>` с ролью не ниже требуемой (`/api/audit` → admin, `/api/notifications`, `/api/reports/`, `/api/export/`, `/api/scans/compare/export` → operator, иначе viewer). Неудачи пишутся в `audit_log`.
- Безопасность ответов: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, строгий CSP без `unsafe-inline` (инлайн-стиль/скрипт дашборда — одноразовый nonce), `Cache-Control`, `Permissions-Policy` и HSTS только при TLS (пункт 4.3). Лимит тела запроса — 1 МБ (413 на большем отчёте агента).
- Дашборд (`/`) отдаёт тот же файл `ncheck/web/dashboard.html`, подменяя `__CSP_NONCE__`.

### Планировщик и серверный скан

- При `ncheck-server serve` и `server.auto_scan = true` создаётся `NetworkScanScheduler(interval_seconds = server.scan_interval_seconds, run_immediately=True, db_path = storage.database)` — демон-поток в том же процессе. `run_once()` берёт неблокирующий захват `_scan_lock`: если предыдущий скан ещё идёт — запуск пропускается с предупреждением. Исключения сканирования логируются и не убивают поток.
- **Аренда (R12)**: при заданном `db_path` перед каждым сканом планировщик захватывает аренду в таблице `scheduler_leases` (`ncheck/server/lease.py`, серверная миграция v4; срок — 3 интервала, не менее 60 с) от владельца `имя-хоста:pid`; если её держит другой живой процесс — тик пропускается, а `stop()` аренду снимает. Дубли сканов из нескольких процессов исключены.
- **Автономный планировщик**: `ncheck-server scheduler [--once] [--interval N]` — отдельный процесс (служба systemd или cron) под той же арендой; `--once` выполняет один скан и выходит (код возврата 0/1). Сервер в этом случае запускают с `--no-scheduler`.
- **Ретенция (п. 3.4)**: при `retention.enabled = true` `serve` создаёт `RetentionScheduler(interval_seconds = retention.interval_hours * 3600, db_path = storage.database)` — месячные агрегаты (`monthly_stats`) и сжатие старых строк `scan_devices` по `retention.scan_devices_keep_months`; перед удалением агрегаты за удаляемые месяцы пересчитываются, поэтому тренды не теряются. Аренда `db-retention` исключает дубли между процессами сервера. Ручной запуск — `ncheck db retention`; чтение агрегатов — `GET /api/monthly-stats`.
- `scan_service.run_network_scans()` последовательно сканирует все подсети из `settings.get_scan_subnets()` (`scan.subnets`, иначе `scan.subnet`): каждая подсеть — отдельный `run_network_scan` со своей строкой `subnet` в `scan_runs`; таблица `devices` общая, поэтому пересекающиеся подсети не создают дублей устройств.
- `run_network_scan()`: реестр и предыдущий снимок читаются из БД, вызывается `build_snapshot()`, результаты закрепляются `save_snapshot_to_db(mode="server_scan")`, затем запускается доставка уведомлений (ошибки доставки не роняют скан) и опционально Excel-отчёт. Имя отчёта для конкретной подсети — `report_path_for_subnet()` (суффикс с слагом подсети).

### Конвейер уведомлений (`server/notifications.py`)

```text
save_snapshot_to_db ──► events (дедуп-окно dedup_window_hours)
                              │
                              ▼
              fetch_unnotified_events(): событие возвращается,
              если по любому настроенному каналу нет записи доставки
                              │  фильтр по notifications.events
                              ▼
        iter_channels(cfg): webhook / email / telegram
        (канал активен, когда заполнены все его поля)
                              │
                              ▼
     доставка; успех → INSERT в notification_log
     UNIQUE(event_id, channel); ошибка → лог, без записи
     → следующий запуск повторит только упавшие каналы (ретрай, R27)
```

- Дедупликация двухуровневая: события пишутся в `events` с окном (`db.record_event`, повторное то же состояние не плодит записей чаще раза в окно); доставка фиксируется в `notification_log` — одно событие не доставляется в один канал дважды.
- Ошибки каналов никогда не бросаются наружу: модуль их глотает и логирует; статистика `{events, delivered, failed}` возвращается вызывающему коду.
- Валидация конфигурации (`validate_config()`) выполняется при старте сервера и командой `ncheck-server notify-test`.

### Распределённое сканирование агентами (пункт 5.1)

Масштабирование сканирования за пределы одной машины и сканирование
сегментов за NAT: сервер раздаёт подсети enrolled-агентам, каждый
агент сканирует только свои сегменты в своей сети.

```text
ncheck-server scan-dispatch assign 10.99.0.0/24 --agent AG-1
        │  (или POST /api/admin/v1/scan-dispatch/assignments)
        ▼
scan_assignments (status=assigned; уникальный частичный индекс
по subnet WHERE status='assigned' — один активный сегмент у одного агента)
        │  агентный цикл: GET /api/v1/agents/scan-tasks (Bearer agnt_)
        ▼
агент заявляет задачу (claimed_at; TTL — scan_dispatch.claim_ttl_seconds,
просроченная заявка возвращается в очередь)
        │  scanner.build_snapshot(subnet, []) на хосте агента
        ▼
POST /api/v1/agents/scan-results → store.record_agent_scan_result
        │  db.save_snapshot_to_db(mode='agent_scan')
        ▼
scan_runs.source_agent_id = агент-источник; scan_devices, devices,
события — общим кодом; назначение → completed (дубль отчёта — 409)
```

- Выключено по умолчанию (`scan_dispatch.enabled = false`): при
  выключенной функции `/api/v1/agents/scan-tasks` отвечает пустым
  списком задач, назначения при этом создавать можно.
- Статусы/прогресс — `GET /api/scan-dispatch` (viewer+) и
  `ncheck-server scan-dispatch list`; назначение/отзыв — роль admin.
- Защита от дублей: один активный сегмент не назначается двум агентам
  (уникальный индекс), завершённое назначение не принимает повторный
  отчёт (статус), устройства пишутся общим `upsert_device` (по MAC,
  затем IP) — пересекающиеся подсети не плодят дубли устройств.

## Агент

Цепочка: **сбор инвентаря → отчёт на сервер** (плюс задачи
распределённого скана, пункт 5.1).

1. `collector.collect_inventory()` — неинтрузивный сбор: на Windows через PowerShell CIM (`Win32_ComputerSystem`, `Win32_OperatingSystem`, `Win32_BIOS`, сетевые адаптеры), на Linux — `/etc/os-release`, DMI, `/proc/cpuinfo`, `/sys/class/net`. Основной IPv4 выбирается по маршруту по умолчанию (`_choose_primary_ip`). Сырые серийники не покидают хост: `hardware_id` — SHA-256 от UUID/machine-id.
2. `collector.build_report()` формирует payload `schema_version = 1` (`{schema_version, agent_version, collected_at, inventory}`) и валидирует его `agent_schema.validate_report_payload()`.
3. `client.enroll()` отправляет заявку на регистрацию (UUID `request_id`, имя ПК, ОС) и опрашивает состояние до одобрения администратором; полученный постоянный токен агента (`agnt_…`) сохраняется в `agent.json` (права файла ограничены).
4. Цикл `client.run_agent(interval=300)` каждые `interval` секунд отправляет свежий отчёт POST'ом на `/api/v1/agents/report` с Bearer-токеном; сервер валидирует payload (`ReportValidationError` → 400), обогащает `devices` (upsert по MAC, затем IP) и хранит отчёты в `agent_reports` с обрезкой до `server.report_history_limit`.
5. При отозванном/истёкшем токене (`AgentTokenRejected`) цикл останавливается и печатает инструкцию повторной регистрации (`ncheck-agent enroll --force`).
6. Пункт 5.1: в том же цикле (`manage_dispatch = true`) агент забирает назначенные сервером сегменты (`dispatch.process_scan_dispatch`: `GET /api/v1/agents/scan-tasks`), сканирует их `scanner.build_snapshot` и отправляет результаты `POST /api/v1/agents/scan-results`. Ошибки отдельного сегмента логируются и не рвут цикл отчётов; отозванный токен останавливает агента, как обычно. Ручной один проход — `ncheck-agent scan`.

## Архитектурные правила зависимостей

Правила наблюдаемы прямо в коде и закреплены тестами:

1. **`settings.py` — единственный владелец конфигурации.** Все дефолты — в `DEFAULT_CONFIG`; `settings.get("путь.к.ключу")` при отсутствии пути в загруженной конфигурации достаёт значение из `DEFAULT_CONFIG`, вызовы не дублируют дефолты литералами (R10).
2. **`config.py` — ленивый фасад без сайд-эффектов.** Прежние имена констант (`DEFAULT_SUBNET`, `CHUNK_SIZE`, …) разрешаются в `__getattr__` при первом обращении; импорт `config.py` не читает файл конфигурации и не импортирует openpyxl. Коды статусов — строковые (`occupied`/`conflict`/`offline`/`free`), русские подписи живут только в представлении (`STATUS_RU`).
3. **`scanner.py` не импортирует `cli.py`.** Направление зависимости строго вниз: `cli` → `scanner` → {`discovery`, `enrichment`, `classifier`, `utils`}; оркестратор не знает о точке входа.
4. **Единый модуль времени — `timeutil.py`** (без print и логгера). Им пользуются `db`, `scanner`, `inspect`, `state`, `assets` и серверный `store`; серверные `utc_now/iso_utc/parse_time` — те же функции.
5. **`print` — только в самопроверках `__main__` и точках входа.** Библиотечные модули пишут исключительно в логгеры (`logging.getLogger(__name__)`); обработчики ставит точка входа через `logging_config.configure_logging()` (консоль — stderr, опционально файл).
6. **Серверные и клиентская схемы разделены**: клиентские миграции идут через `PRAGMA user_version` (`db.migrate_schema`), серверные — через таблицу `schema_meta` (`server/store.py`), обе в одном файле базы.
7. **Конфигурация и состояние отделены от данных**: файлы реестра/истории JSON — legacy, только для миграции; рабочий путь читает и пишет лишь SQLite.