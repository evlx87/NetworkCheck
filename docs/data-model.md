# Модель данных NetworkCheck

Единый источник истины — SQLite-база (`storage.database`, по умолчанию `ncheck.db` относительно текущего каталога; переменная окружения `NCHECK_DB`). В одном файле живут **клиентская** схема (версионируется через `PRAGMA user_version`, модуль `ncheck/db.py`) и **серверная** схема (версионируется через таблицу `schema_meta`, модуль `ncheck/server/store.py`). Все метки времени — UTC в ISO 8601 с явным смещением `+00:00` (модуль `ncheck/timeutil.py`).

## Клиентская база ncheck.db

Схема объявлена в `db.BASE_SCHEMA` (миграция v1) и `db.NOTIFICATION_SCHEMA` (миграция v2). Подключение всегда включает `PRAGMA foreign_keys = ON` (`db.get_connection()`), `row_factory = sqlite3.Row`.

### devices — устройства (реестр)

Основная таблица идентификации устройств. Один аппаратный экземпляр = одна строка, даже если IP менялся.

| Колонка | Тип/значение | Назначение |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Внутренний идентификатор |
| `uid` | TEXT NOT NULL UNIQUE | Стабильный ключ устройства: `mac:<PRIMARY_MAC>` или `ip:<IP>` |
| `primary_mac` | TEXT | Основной MAC (нормализация: верхний регистр, `-` → `:`) |
| `current_ip` | TEXT | Текущий IP устройства |
| `hostname`, `friendly_name` | TEXT DEFAULT '' | Системное имя и понятное имя |
| `manufacturer`, `device_type`, `model`, `os` | TEXT DEFAULT '' | Профиль устройства |
| `confidence` | REAL | Уверенность классификации |
| `first_seen`, `last_seen` | TEXT | Первый и последний observation (UTC +00:00) |
| `status` | TEXT DEFAULT '' | Код статуса: `occupied` / `conflict` / `offline` (подписи — только в UI) |
| `notes` | TEXT DEFAULT '' | Пользовательские заметки |

Индексы: `idx_devices_current_ip` по `current_ip`, `idx_devices_primary_mac` по `primary_mac`.

### mac_addresses — все MAC-адреса устройства

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `device_id` | FK → `devices(id)` ON DELETE CASCADE |
| `mac` | MAC-адрес |
| `first_seen`, `last_seen` | Время наблюдения |

Ограничение `UNIQUE(device_id, mac)`; индекс `idx_mac_addresses_mac` по `mac` (по нему устройство ищется при upsert). Обновление выполняется через `ON CONFLICT(device_id, mac) DO UPDATE SET last_seen = excluded.last_seen`.

### assets — карточки активов

Организационная информация об устройстве; связь 1:1.

| Колонка | Назначение |
|---|---|
| `device_id` | PK, FK → `devices(id)` ON DELETE CASCADE |
| `inventory_number`, `location`, `room`, `department`, `responsible_person` | Инвентарный номер, расположение, кабинет, отдел, ответственный |
| `device_category`, `usage_status`, `purchase_date`, `writeoff_date` | Категория, статус эксплуатации, дата закупки, дата списания |
| `purchase_price`, `warranty_until`, `decommission_reason` | Цена закупки (REAL), окончание гарантии, причина списания — жизненный цикл активов (миграция v7) |
| `building`, `rack` | Здание и стойка — локация (миграция v9, пункт 5.3; `room`/`location` уже были в базовой схеме) |
| `notes`, `updated_at` | Заметки и время изменения |

При миграции из `known_devices.json` для каждого устройства создаётся пустая карточка актива (`INSERT ... ON CONFLICT(device_id) DO UPDATE SET updated_at`).

### topology_switches, switch_ports, device_uplinks — топология сети (пункт 5.3)

SNMP-опрос управляемых коммутаторов (модуль `ncheck/topology.py`,
миграция v9, аддитивно поверх v8 — месячных агрегатов):

| Таблица | Назначение |
|---|---|
| `topology_switches` | Сведения о коммутаторах: `switch_ip` (PK), `sys_name`, `sys_descr`, `community`, `ports_count`, `last_polled_at` |
| `switch_ports` | Порты ifTable: `switch_ip` + `if_index` (UNIQUE), `if_descr`, `if_name`, `if_alias`, `first_seen`/`last_seen`; индекс по `switch_ip` |
| `device_uplinks` | Привязка «устройство ↔ порт»: `device_id` (PK, FK → `devices(id)` CASCADE), `switch_ip`, `if_index`, `port_name`, `mac`, `first_seen`/`last_seen`/`updated_at`; индекс по `switch_ip` |

Привязки получаются сопоставлением FDB-таблицы моста (BRIDGE-MIB:
`dot1dTpFdbTable` MAC → порт моста, `dot1dBasePortIfIndex` порт моста
→ ifIndex) с реестром MAC-адресов; смена привязки фиксируется событием
`UPLINK_CHANGED` в `events` (дедупликация — стандартная). Конфигурация
— секция `[topology]` (по умолчанию выключена).

### labels — метки key/value

`device_id` (FK CASCADE) + `key` + `value`, ограничение `UNIQUE(device_id, key)`. Расширяемые пользовательские теги устройства.

### events — события сети

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `created_at` | TEXT DEFAULT `(datetime('now'))` — по умолчанию UTC без пояса (учтено в `fix-time`) |
| `event_type` | `IP_CONFLICT`, `DEVICE_NEW`, `DEVICE_OFFLINE`, `DEVICE_ONLINE`, `SUBNET_BUSY` |
| `device_id`, `ip` | К чему относится событие |
| `details` | JSON-строка с деталями (MAC, hostname, last_seen; для `SUBNET_BUSY` — занятость, порог, свободные адреса) |

Запись идёт через `db.record_event()` с окном дедупликации (`notifications.dedup_window_hours`, по умолчанию 24 ч): повторяющееся то же состояние (тот же тип для того же IP/device_id) внутри окна не пишется повторно.

### scan_runs — запуски сканирования

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `started_at`, `finished_at` | Метки времени запуска |
| `subnet` | CIDR подсети (мультиподсети: каждая — отдельная строка) |
| `mode` | Режим записи: `scan` (CLI), `server_scan` (сервер), `migrate` (перенос из JSON) |
| `total_hosts`, `online_count`, `offline_count`, `conflict_count`, `duration_sec` | Счётчики запуска |

Уникальности по `(subnet, started_at)` нет — это учитывает миграция и чтение истории.

### scan_devices — привязка устройств к запуску

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `run_id` | FK → `scan_runs(id)` ON DELETE CASCADE |
| `device_id` | FK → `devices(id)` ON DELETE SET NULL |
| `ip`, `status` | IP и статус в момент скана |
| `raw_json` | Полный снимок устройства в JSON (профиль, порты, баннеры, SNMP, SMB) |

Индексы: `idx_scan_devices_run` по `run_id`, `idx_scan_devices_ip` по `ip`. Последний `raw_json` по device_id — источник «последнего профиля» для реестра (`load_known_devices_from_db`).
Таблица — также источник метрик доступности (`db.device_availability`,
направление 2, п. 2.2): процент сканов «в сети» за окно считается по
`sd.status` и `sr.started_at` без новых таблиц.

### monthly_stats — месячные агрегаты

Клиентская миграция v8 (направление 3, п. 3.4 «Retention/rollup»). Месячная история сети — позволяет сохранять тренды (online%, число устройств, события) после сжатия старых строк `scan_devices`: перед удалением строк агрегаты за соответствующие месяцы пересчитываются и сохраняются (`ncheck/retention.py`).

| Колонка | Назначение |
|---|---|
| `month` | PK — месяц в формате `YYYY-MM` (UTC) |
| `scans_total` | Число сканов, начатых в месяце (`scan_runs.started_at`) |
| `observations_total` / `observations_online` | Число наблюдений `scan_devices` сканов месяца и из них «в сети» (статусы `occupied`/`conflict`) |
| `online_pct` | online% — доля наблюдений «в сети» (NULL, если наблюдений не было) |
| `devices_seen` | Число различных устройств, замеченных в сканах месяца |
| `events_total` | Число событий `events` месяца (`created_at`) |
| `computed_at` | Метка UTC последнего пересчёта агрегата |

Заполняется роллапом `rollup_monthly()` (идемпотентный пересчёт/добор месяцев); чтение — `GET /api/monthly-stats` и `ncheck db retention --list`. Месяц определяется по дню метки времени (UTC); записи с неразобранной/пустой меткой в агрегаты не попадают, а при сжатии консервативно не удаляются. Политика — секция `[retention]` (см. «Retention» ниже).

### device_changes — история изменений полей устройств

Клиентская миграция v3 (направление 2, п. 2.1). Каждый скан сравнивается
с предыдущим снимком и отклонения по полям материализуются в БД
(`save_snapshot_to_db` → `detect_device_changes` / `record_device_changes`),
поэтому карточка устройства и `/api/device-changes` отвечают «когда
устройство сменило IP/имя/MAC» без пересчёта снимков на лету.

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `device_id` | FK → `devices(id)` ON DELETE CASCADE (NULL, если привязка к реестру не найдена) |
| `run_id` | FK → `scan_runs(id)` ON DELETE CASCADE |
| `ip` | Адрес устройства в текущем снимке |
| `field` | Имя поля: `ip`, `hostname`, `friendly_name`, `macs`, `status`, `os`, `ports` |
| `old_value`, `new_value` | Значения до/после (текст; MAC и порты — списками через запятую) |
| `changed_at` | Время сохранения скана |

Индексы: `idx_device_changes_device` по `device_id`, `idx_device_changes_run`
по `run_id`. Смена IP определяется по общему MAC-адресу и пишется строкой
с `field = 'ip'`; первый скан и идентичный последующему снимок строк не
дают. Чтение — `db.query_device_changes` (фильтры `device_id`/`field`,
пагинация, `hostname`/`friendly_name` устройства присоединяются из реестра).

### device_certificates — TLS-сертификаты устройств

Клиентская миграция v4 (направление 2, п. 2.3). Каждый скан сохраняет
наблюдения сертификатов на открытых HTTPS-портах устройства
(`save_snapshot_to_db` → `upsert_device_certificate`): CN субъекта,
issuer, срок действия и SAN — чтобы карточка отвечала «какой сертификат
установлен и когда истекает», не переопрашивая TLS при каждом запросе.

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `device_id` | FK → `devices(id)` ON DELETE CASCADE |
| `ip` | Адрес устройства на момент последнего наблюдения |
| `port` | HTTPS-порт (443/8443/9443) |
| `subject` | CN субъекта сертификата |
| `issuer` | CN эмитента |
| `san` | Список DNS-имён SAN (JSON-массив) |
| `not_after` | Срок действия (`%Y-%m-%d %H:%M:%S`, UTC) |
| `first_seen`, `last_seen` | Время первого/последнего наблюдения |

Ключ — `(device_id, port)` (UNIQUE): смена IP устройства обновляет
строку, а не создаёт новую; `first_seen` сохраняется, `last_seen`
обновляется. Индексы: `idx_device_certificates_device`,
`idx_device_certificates_not_after`. Если срок действия попадает в порог
`[certificates] warn_days` (по умолчанию 30) или уже истёк,
`save_snapshot_to_db` пишет событие `CERT_EXPIRING` с дедупликацией
(остаток считает `db.cert_days_left` в календарных днях UTC). Чтение —
`db.query_device_certificates` (для карточки; `days_left` вычисляется на
момент чтения). Offline-записи реестра не обрабатываются: их баннеры
устарели.

### device_ports — открытые порты устройств

Клиентская миграция v5: `device_id` (PK, FK → `devices(id)` CASCADE) +
`open_ports` (JSON-список) — «последний профиль» портов для карточки
устройства.

### device_ssh_keys — SSH host keys (пункт 2.4)

Клиентская миграция v6 (направление 2, п. 2.4): наблюдения host-key на
SSH-портах — отпечаток как стабильный идентификатор устройства
(переживает смену сетевой карты и DHCP).

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `device_id` | FK → `devices(id)` ON DELETE CASCADE |
| `ip`, `port` | Адрес и порт на момент наблюдения; ключ строки — `(device_id, port)` UNIQUE |
| `key_type`, `fingerprint`, `key_bits`, `server_banner` | Тип ключа, отпечаток (формат ssh-keygen), битность, баннер |
| `first_seen`, `last_seen` | Время первого/последнего наблюдения |

Индексы: по `device_id` и `fingerprint`. Смена отпечатка фиксируется
событием `SSH_KEY_CHANGED` (дедупликация — стандартная); отпечатки
видны в карточке устройства (`ssh_keys` в API).

### notification_log — журнал доставки уведомлений

Серверная миграция v2 клиентской схемы.

| Колонка | Назначение |
|---|---|
| `id` | PK |
| `event_id` | FK → `events(id)` ON DELETE CASCADE |
| `channel` | `webhook` / `email` / `telegram` |
| `sent_at` | Время доставки (UTC +00:00) |

Ограничение `UNIQUE(event_id, channel)`: одно событие не доставляется в один канал дважды. Индекс `idx_notification_log_event` по `event_id`.

## Идентификация устройств (db.upsert_device)

Порядок поиска существующего устройства:

```text
1. Есть MAC? → SELECT devices JOIN mac_addresses WHERE m.mac = <primary_mac>
               ORDER BY d.last_seen DESC LIMIT 1
2. Не нашли   → SELECT devices WHERE current_ip = <ip>
               ORDER BY d.last_seen DESC LIMIT 1
3. Не нашли   → INSERT нового устройства:
               uid = "mac:<MAC>" если MAC есть, иначе "ip:<IP>"
```

Детали синхронизации:

- **UID при смене MAC**: если у найденного устройства появился основной MAC, `uid` пересчитывается в `mac:<primary_mac>` (раньше UID оставался `mac:` старого адреса, когда IP переходил другому устройству).
- Поля профиля обновляются через `COALESCE(NULLIF(?, ''), …)` — пустое значение не затирает ранее сохранённое; `confidence` — через `COALESCE(?, confidence)`.
- `last_seen` всегда обновляется; `status` пишется как передан.
- Все MAC устройства добавляются в `mac_addresses` (upsert по `last_seen`).
- Статусы: онлайн-хост — `occupied` (или `conflict` при нескольких MAC на одном IP); из реестра — `offline`; свободный адрес — `free` (только представление, в БД не пишется).

## Серверная база (ncheck/server/store.py)

Серверные таблицы версионируются отдельно: версия хранится в таблице `schema_meta` (ключ `'server'`), а не в `PRAGMA user_version` (он один на файл базы). Актуальная версия — `SERVER_SCHEMA_VERSION = 10` (миграции v4–v10:
аренды планировщика, состояния событий, заявки на регистрацию, настройки
агентов, сборки агентов, хеш-цепочка аудита, распределённое сканирование).

| Таблица | Назначение и ключевые поля |
|---|---|
| `schema_meta` | `key TEXT PRIMARY KEY`, `version INTEGER` — версия серверной схемы ('server') |
| `agents` | Агенты: `agent_id` UNIQUE (`agt_…`), `token_hash` UNIQUE (SHA-256 постоянного токена `agnt_…`), `hostname`, `device_id` FK → `devices(id)` SET NULL, `agent_version`, `created_at`, `last_seen`, `last_ip`, `latest_collected_at`, `latest_inventory_json`; миграция v3 добавила `revoked_at`, `token_expires_at`, `rotated_at`. Индексы: по `device_id`, по `last_seen` |
| `agent_enroll_requests` | Заявки на регистрацию (миграция v6): `request_id` UNIQUE (UUID агента), `hostname`, `os_info`, `remote_ip`, `created_at`, `expires_at`, `status` (`pending`/`approved`/`rejected`), `decided_at`, `decided_by`, `agent_pk` FK → `agents(id)` SET NULL, `issued_token` (передаётся агенту один раз, затем очищается). Индекс по `status`; просроченные заявки удаляются при создании новых |
| `agent_enrollment_tokens` | Legacy: токены регистрации не используются (переход на одобрение заявок); таблица сохраняется в существующих базах |
| `agent_reports` | Отчёты агентов: `agent_pk` FK → `agents(id)` CASCADE, `received_at`, `collected_at`, `schema_version`, `payload_json`. Индекс `(agent_pk, id DESC)`; старшие отчёты обрезываются до `server.report_history_limit` |
| `scheduler_leases` | Аренды фоновых задач (миграция v4): `name` PK, `owner` (`имя-хоста:pid`), `heartbeat_at`, `expires_at` — защита от дублей скана и ретенции между процессами |
| `event_states` | Состояния событий workflow ack/resolve (миграция v5): `event_id` PK FK → `events(id)` CASCADE, `state`, `actor`, `updated_at`; события без строки считаются открытыми |
| `agent_settings` | Server-driven конфигурация агентов (миграция v7, пункт 6.2): `agent_id` (`''` — глобальная настройка) + `key` + `value`, UNIQUE(`agent_id`, `key`); выдача агенту — `GET /api/v1/agents/config` |
| `agent_builds` | Сборки агентов для pull-обновлений (миграция v8, пункт 6.3): `version` UNIQUE, `filename`, `sha256`, `size_bytes`, `notes`, `is_target`, `uploaded_at`; та же миграция добавила в `agents` колонки `update_status`/`update_detail`/`update_reported_at` |
| `scan_assignments` | Распределённое сканирование (миграция v10, пункт 5.1): `subnet`, `agent_pk` FK → `agents(id)`, `status` (`assigned`/`completed`/`failed`/`revoked`), `assigned_at`/`assigned_by`/`claimed_at`/`completed_at`/`note`; уникальный частичный индекс по активному `subnet` — один сегмент не может быть назначен двум агентам; TTL заявки — `scan_dispatch.claim_ttl_seconds`; миграция добавила `scan_runs.source_agent_id` |
| `api_keys` | API-ключи RBAC (миграция v2, `auth.AUTH_SCHEMA`): `key_hash` UNIQUE (SHA-256 `nk_…`), `label`, `role` (`viewer`/`operator`/`admin`), `created_at`, `expires_at`, `revoked_at`, `last_used_at` |
| `audit_log` | Журнал аудита (v2): `created_at`, `actor`, `action`, `details`, `ip`; индекс по `created_at DESC`; очистка `prune_audit()` по `server.audit_retention_days`. Миграция v9 (пункт 4.1) добавила `prev_hash`/`hash` — хеш-цепочка записей (`ncheck/audit_chain.py`): проверка `ncheck-server audit verify-chain`, бэкфилл старых записей — `audit_chain.backfill_audit_chain` |

Хранятся только хеши: сырые токены агентов и API-ключи не сохраняются. Токен заявки (`issued_token`) хранится в открытом виде недолго — до момента выдачи агенту (после выдачи поле очищается), а просроченные заявки удаляются. Приём отчёта (`record_agent_report`) обогащает общую таблицу `devices` через тот же `db.upsert_device` (по MAC, затем по IP).

Инициализация — `store.init_server_db()`: сначала клиентские миграции (`db.init_db`), затем серверные (`migrate_server_schema`), с `PRAGMA journal_mode = WAL` и `busy_timeout = 10000` на серверных соединениях.

## Версионирование схемы и миграции

### Клиент: PRAGMA user_version

- `MIGRATIONS = ((1, BASE_SCHEMA), (2, NOTIFICATION_SCHEMA), (3, DEVICE_CHANGES_SCHEMA), (4, TLS_CERTIFICATES_SCHEMA), (5, DEVICE_PORTS_SCHEMA), (6, SSH_KEYS_SCHEMA), (7, ASSET_LIFECYCLE_SCHEMA), (8, MONTHLY_STATS_SCHEMA), (9, TOPOLOGY_SCHEMA))`; `SCHEMA_VERSION` = версия последней миграции (**9**).
- Версия читается `PRAGMA user_version` (`current_schema_version`); `pending_migrations()` возвращает недостающие пары (версия, SQL). Операторы миграций идемпотентны (`IF NOT EXISTS`), поэтому база, созданная до появления `user_version`, обновляется без потери данных.
- Каждая миграция применяется в своей транзакции `BEGIN IMMEDIATE; <SQL>; PRAGMA user_version = N; COMMIT` — прерванное обновление не оставляет базу в промежуточном состоянии.
- Перед первой миграцией существующей базы создается резервная копия через SQLite backup API: `<имя>.v<текущая версия>.bak` рядом с файлом (`backup_database`).
- Если база новее программы (`user_version > SCHEMA_VERSION`) — `SchemaVersionError` с просьбой обновить NetworkCheck.

Команды (`ncheck/admin_cli.py`):

```bash
ncheck db init      # создать схему или обновить до актуальной (+ миграция данных)
ncheck db upgrade   # применить недостающие миграции схемы
ncheck db status    # версии клиентской и серверной схем, счётчики таблиц
```

### Сервер: schema_meta

Аналогичный механизм для серверных таблиц: `SERVER_MIGRATIONS = ((1, SERVER_SCHEMA), (2, auth.AUTH_SCHEMA), (3, TOKEN_LIFETIME_SCHEMA), (4, SCHEDULER_LEASE_SCHEMA), (5, EVENT_STATE_SCHEMA), (6, ENROLL_REQUEST_SCHEMA), (7, AGENT_SETTINGS_SCHEMA), (8, AGENT_BUILDS_SCHEMA), (9, AUDIT_CHAIN_SCHEMA), (10, SCAN_DISPATCH_SCHEMA))`, версия пишется в `schema_meta` Upsert'ом (`ON CONFLICT(key) DO UPDATE`). Резервная копия (`server-v<N>.bak`) создаётся только если серверные таблицы уже были в базе. Клиентский `PRAGMA user_version` серверные миграции не трогают.

## Миграция legacy JSON

`db.migrate_data_to_db()` — единоразовый перенос (этап 1, R3) при пустых таблицах и существующих файлах:

| Источник | Цель | Особленности |
|---|---|---|
| `known_devices.json` | `devices` + `mac_addresses` + пустые карточки `assets` | `migrate_known_devices_to_db()`; статус записей — `offline` |
| `scan_history.json` | `scan_runs` | Только если таблица пуста; mode = `migrate`; дубликаты отсеиваются явной проверкой `(subnet, started_at)`, т.к. UNIQUE на `scan_runs` нет |

Защита:

- **Щит рекурсии**: `_data_migration_active` — вложенный вызов пропускается. Без щита получалась бы бесконечная цепочка `migrate_data_to_db → migrate_known_devices_to_db → init_db → migrate_data_to_db`.
- Перенос выполняется только если таблица `devices` пуста (повторный запуск ничего не переносит); ошибка одного источника логируется и не срывает весь перенос.
- Вызывается автоматически из `init_db()` (т.е. при `db init` и первом скане); вручную — `ncheck db migrate --known-file known_devices.json`.

Файлы `known_devices.json` и `scan_history.json` после перехода — legacy: скан-путь их не читает и не пишет (функции `state.load_*`/`save_*` оставлены для миграции и обратной совместимости).

## Политика времени

- Все новые метки пишет `timeutil`: `now_iso()` / `iso_utc()` — ISO 8601 в UTC с офсетом `+00:00` (секунды, без микросекунд). `parse_time(value, naive=…)` приводит любую метку к aware-UTC: суффикс `Z` и явное смещение нормализуются; значения **без пояса** трактуются как UTC при `naive="utc"` (новые записи, сервер) и как **локальное время** при `naive="local"` (старые записи JSON-реестра и БД до перехода на UTC).
- Соответствие колонок и трактовки зафиксировано в `db.TIMESTAMP_COLUMNS`: `devices.first_seen/last_seen`, `mac_addresses.first_seen/last_seen`, `assets.updated_at`, `scan_runs.started_at/finished_at` — `local`; `events.created_at` — `utc` (её писала SQLite `datetime('now')`).
- `ncheck db fix-time` (`db.migrate_timestamps_to_utc`) переводит старые метки в UTC по этой карте: значения без пояса в перечисленных колонках считаются локальным временем, в `events` — UTC; NULL/пустые/нечитаемые значения пропускаются; неизменившиеся не перезаписываются (идемпотентно); отсутствующий файл базы не создаётся. Возвращает счётчики по таблицам.

## Retention

- `retention.known_retention_days` (по умолчанию **90** дней) — срок жизни записи об устройстве в реестре.
- Отсев происходит **при чтении реестра**: `state.cleanup_known_devices()` удаляет записи, чей `last_seen` старше cutoff; naive-метки трактуются как локальное время (`parse_time(last, naive="local")`), нечитаемые — консервативно не трогаются; удалённые записи перечисляются в логе (INFO).
- Вызывается CLI-сканером (если не задан `--no-save`) и серверным `run_network_scan()` перед сканом.
- Аналог для серверного журнала аудита — `server.audit_retention_days` (0 — не удалять), очистки `auth.prune_audit()` при старте приложения.
- `retention.scan_devices_keep_months` (по умолчанию **0** — не удалять) — сжатие `scan_devices` (п. 3.4): строки сканов, начатых раньше месяца отсечения (`now − keep_months` месяцев), удаляются; перед удалением агрегаты `monthly_stats` за удаляемые месяцы гарантированно пересчитаны и сохранены, поэтому тренды не теряются. Лента `scan_runs` сохраняется (дёшева и нужна UI). Управляется `retention.enabled` (по умолчанию `false`): фоновая задача сервера `RetentionScheduler` (аренда `db-retention` исключает дубли между процессами); ручной запуск — `ncheck db retention` (`--list`, `--rollup`, `--keep-months`, `--dry-run`).

## Быстрая карта связей

```text
scan_runs ──1:N──► scan_devices ──N:1──► devices ──1:N──► mac_addresses
   │                    │                  │  ▲
   │ (raw_json          │ device_id        │  └── events.device_id (N:1)
   │  последний профиль)   │                  ├──1:1──► assets
   │                    │                  └──1:N──► labels
   └────────────────────┴──► agents.device_id (SET NULL)
                            events ──1:N──► notification_log (CASCADE)
```