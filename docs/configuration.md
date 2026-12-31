# Справочник конфигурации NetworkCheck

Конфигурация собирается из четырёх слоёв в порядке приоритета (низший → высший):

```text
1. Встроенные значения по умолчанию   ncheck/settings.py :: DEFAULT_CONFIG
2. Файл config.toml                   рекурсивное слияние поверх дефолтов
3. Переменные окружения NCHECK_*      применяются после файла
4. Аргументы командной строки         argparse (наивысший приоритет)
```

Владелец конфигурации — `ncheck/settings.py`. Точка доступа для кода — `settings.get("секция.ключ")`: если пути нет в загруженной конфигурации, значение достаётся из `DEFAULT_CONFIG` (вызовы не дублируют дефолты литералами). Загрузка кэшируется; `reset_settings()` перечитывает файл (нужен тестам и смене `NCHECK_CONFIG` на лету), `config_path()` возвращает путь использованного файла или `None`, `as_dict()` — копию текущей конфигурации.

## Порядок поиска файла конфигурации

`settings.find_config_file()`:

| # | Кандидат | Поведение |
|---|---|---|
| 1 | Явно указанный путь (`load_config(path=…)`) | Если файла нет — `FileNotFoundError` (пользователь ожидает ошибку, а не подмену другим конфигом) |
| 2 | Переменная окружения `NCHECK_CONFIG` | Путь с разворачиванием `~` |
| 3 | `./config.toml` | Относительно текущего каталога процесса |
| 4 | `$CWD/config.toml` | Дубликат предыдущего после resolve (дубликаты отсеиваются) |
| 5 | `~/.config/ncheck/config.toml` | Пользовательский каталог |
| 6 | `/etc/ncheck/config.toml` | Системная установка (`setup_ubuntu.sh`) |

Первый существующий файл выигрывает; если не найден ни один — работают только встроенные дефолты и переменные окружения. Чтение TOML: `tomllib` (Python ≥ 3.11) либо `tomli`; без модуля загрузка файла завершается ошибкой `RuntimeError`.

## Приоритет значений и правила разбора

- TOML-файл сливается с дефолтами рекурсивно (`_merge`): вложенные словари объединяются, скалярные значения заменяются полностью.
- Переменные окружения применяются **после** файла и перекрывают его значения.
- Пустая строка значения окружения игнорируется; некорректное значение → `ValueError` с именем переменной.
- Булевы преобразуются `_to_bool`: истинными считаются `1`, `true`, `yes`, `on`, `y` (без учёта регистра).
- Списки строк (`NCHECK_SUBNETS`) — значения через запятую (`_split_list`).

### Функции settings.py

| Функция | Назначение |
|---|---|
| `load_config(path=None, force=False)` | Загрузка с кэшем; `force=True` перечитывает |
| `get_config()` | Текущая конфигурация (кэш или загрузка) |
| `get(dotted, default=None)` | Значение по строке `"секция.ключ"` с откатом на `DEFAULT_CONFIG` |
| `find_config_file(explicit=None)` | Поиск файла (см. выше) |
| `reset_settings()` | Сброс кэша и повторная загрузка |
| `config_path()` | Путь использованного файла или `None` |
| `get_scan_subnets()` | Список подсетей: приоритет `scan.subnets`, иначе `[scan.subnet]`; нормализация через `ipaddress.ip_network(strict=False)`, отсеивание дублей, порядок сохраняется; некорректный CIDR → `ValueError`; пустой результат → `ValueError` |
| `as_dict()` | Глубокая копия конфигурации |

Справочно: CLI читает свои дефолты из настроек при построении argparse (`cli._build_parser`), поэтому аргумент командной строки всегда выше любого слоя конфигурации. Модуль `ncheck/config.py` — ленивый фасад: прежние имена констант (`DEFAULT_SUBNET`, `CHUNK_SIZE`, `SERVER_PORT`, …) разрешаются через `__getattr__` в пути `settings`; импорт фасада не читает файл и не тянет openpyxl.

## Секции конфигурации

Значения «По умолчанию» взяты из `DEFAULT_CONFIG` (`ncheck/settings.py`), а не из README.

### [scan]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `subnet` | str | `"172.30.96.0/20"` | Целевая подсеть сканирования (CIDR) |
| `subnets` | list[str] | `[]` | Список подсетей для серверного/мультиподсетевого скана. Пустой список — сканируется `scan.subnet`; значения проверяются как CIDR, дубликаты отсеиваются; IPv6-подсети допустимы |
| `passive_timeout` | int | `0` | Пассивное наблюдение в секундах (mDNS/SSDP/NetBIOS/LLMNR); 0 — отключено. Для IPv6 при 0 используется 15 c прослушивания NDP |
| `ports` | str | `"1-1000"` | Диапазон портов обычного скана (передаётся nmap) |
| `nmap_args` | str | `"-T4 -sS"` | Аргументы nmap; `-sS` автоматически понижается до `-sT` без root |
| `inspect_ports` | str | `"1-65535"` | Диапазон портов режима инспекции `--ip` |
| `enrich_mode` | str | `"fast"` | Режим обогащения: `fast` \| `normal` \| `deep` |

### [storage]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `history_file` | str | `"scan_history.json"` | Legacy-путь JSON-истории; используется только миграцией |
| `known_devices_file` | str | `"known_devices.json"` | Legacy-путь JSON-реестра; используется только миграцией |
| `logs_dir` | str | `"logs"` | Каталог журналов; сюда кладётся `--log scan.log` без пути |
| `database` | str | `"ncheck.db"` | Файл SQLite — единый источник истины |

### [reports]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `default_excel` | str | `"network_report.xlsx"` | Имя Excel-отчёта по умолчанию (`ncheck -o`) |

### [scan_dispatch]

Распределённое сканирование агентами (пункт 5.1 плана развития): сервер
назначает подсети (CIDR) enrolled-агентам, агенты сканируют свои сегменты
за NAT и отправляют результаты на сервер. Функция выключена по умолчанию.

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `enabled` | bool | `false` | Главный переключатель. `false` — сервер не выдаёт агентам сегменты (`GET /api/v1/agents/scan-tasks` отвечает пустым списком задач); назначения можно создавать и через CLI/API |
| `claim_ttl_seconds` | int | `3600` | Время жизни заявки сегмента на агента, секунды: если результат не пришёл за этот срок, назначение может быть выдано снова (агент мог упасть между получением задачи и отправкой отчёта) |

Назначения создаются командой `ncheck-server scan-dispatch assign` или
API `POST /api/admin/v1/scan-dispatch/assignments` (роль admin); статусы
и история — `ncheck-server scan-dispatch list`, `GET /api/scan-dispatch`
(роль viewer+). Результаты сканов сохраняются как скан-снимки с
источником (`mode='agent_scan'`, `scan_runs.source_agent_id`).

### [server]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `host` | str | `"127.0.0.1"` | Адрес встроенного HTTP-сервера. Не-loopback (`0.0.0.0`/LAN) требует `--allow-remote` / `NC_ALLOW_REMOTE=1`, иначе `serve` не стартует (приватность по умолчанию) |
| `port` | int | `8080` | Порт сервера |
| `agents_port` | int | `0` | Второй порт только для эндпоинтов агентов (`/api/v1/agents/*`) — сетевая изоляция контура агентов от дашборда/API. `0` — выключено (один порт). При включении `serve` поднимает второй слушатель с фильтром путей (вне агентского префикса — 404); требуется waitress. Переопределение: `serve --agents-port N`, окружение `NCHECK_SERVER_AGENTS_PORT`. Агентам, зарегистрированным до включения, нужно обновить URL на агентский порт |
| `scan_interval_seconds` | int | `600` | Периодичность фонового сетевого скана |
| `agent_stale_after_seconds` | int | `900` | Через сколько секунд без отчёта агент считается offline |
| `agent_report_interval_seconds` | int | `300` | Интервал отчётов агента по умолчанию, секунды (направление 6.2): сервер передаёт его агенту через `GET /api/v1/agents/config`; переопределение по агенту — `ncheck-server agent config set report_interval_seconds <N> --agent <id>` |
| `auto_scan` | bool | `true` | Запускать ли фоновый сетевой скан вместе с сервером (отключается также `serve --no-scheduler`); скан можно вынести в автономный планировщик `ncheck-server scheduler` (R12) |
| `auto_scan_ports` | bool | `false` | Сканировать ли открытые порты в фоновых сканах сервера (`serve`/`scheduler`); требует nmap, переопределяется `--enable-ports`. Результат виден в дашборде: колонка «Порты», карточка устройства, отчёты по скану |
| `dashboard_enabled` | bool | `true` | Отдавать ли веб-дашборд («/») вместе с API. `false` — режим «только API»: страница дашборда отвечает 404, работают `/api/*`. То же самое дают `serve --no-dashboard` и `NCHECK_SERVER_DASHBOARD` |
| `report_history_limit` | int | `100` | Сколько последних отчётов агента хранить в `agent_reports` |
| `auth_required` | bool | `true` | Требовать API-ключ RBAC для `/api/*` (кроме `/api/health` и контура агентов); `false` — открытая модель для доверенной сети |
| `audit_retention_days` | int | `90` | Срок хранения журнала аудита в днях; 0 — не удалять |
| `rate_limit_enabled` | bool | `true` | Включить rate limiting `/api/*` и регистрации (429 + `Retry-After`) |
| `api_rate_limit_per_minute` | int | `300` | Лимит запросов API на IP в минуту |
| `enroll_attempts` | int | `10` | Лимит попыток регистрации агентов |
| `enroll_window_minutes` | int | `15` | Окно лимита регистрации, минуты |
| `agent_token_ttl_days` | int | `0` | Срок жизни постоянного токена агента в днях; 0 — бессрочно |

### [retention]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `known_retention_days` | int | `90` | Сколько дней хранить запись об устройстве, если оно не появлялось в сети; более давние записи отсеиваются при чтении реестра |
| `enabled` | bool | `false` | Общий выключатель периодической задачи ретенции в фоне сервера (`serve`): роллап месячных агрегатов (`monthly_stats`) и сжатие старых строк `scan_devices`. По умолчанию выключено — по расписанию ничего не выполняется и ничего не удаляется (консервативный дефолт); ручной запуск — `ncheck db retention` |
| `rollup` | bool | `true` | Считать/поддерживать месячные агрегаты `monthly_stats` (идемпотентный пересчёт/добор месяцев). При выключенном `rollup` агрегаты за удаляемые сжатием месяцы всё равно пересчитываются перед удалением строк — тренды не теряются |
| `scan_devices_keep_months` | int | `0` | Сколько месяцев истории `scan_devices` хранить; 0 — не удалять. Строки сканов старше срока удаляются после пересчёта агрегатов за эти месяцы; лента `scan_runs` сохраняется |
| `interval_hours` | int | `24` | Периодичность задачи ретенции в фоне сервера, часы |

### [topology]

Топология и локация (направление 5, п. 5.3): SNMP-опрос управляемых
коммутаторов и привязка устройств к портам. SNMP-стек — системные
`snmpwalk`/`snmpget` (как и SNMP-фаза скана); без них опрос
пропускается с предупреждением.

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `enabled` | bool | `false` | Опрашивать коммутаторы после серверного скана (serve/scheduler). Ручной запуск `ncheck topology poll` от флага не зависит |
| `switches` | list[str] | `[]` | IP управляемых коммутаторов для опроса |
| `communities` | list[str] | `["public"]` | Community SNMP v2c; перебираются по очереди |
| `timeout` | int | `2` | Таймаут SNMP-запроса, секунды |

### [free_ips]

Отчёт о свободных IP-адресах (`ncheck free-ips`, `/api/free-ips`, дашборд).

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `reserved` | list[str] | `[]` | Адреса, исключаемые из «свободных» в отчёте: шлюзы, DHCP-пулы, серверное оборудование. Форматы: одиночный адрес (`10.0.0.1`), CIDR (`10.0.0.0/28`), диапазон через дефис (`10.0.0.10-10.0.0.20`). Применяются ко всем подсетям отчёта |
| `notify_threshold` | float | `0.85` | Порог занятости подсети (доля 0..1): при превышении после скана пишется событие `SUBNET_BUSY` и отправляется уведомление (входит в список `notifications.events` по умолчанию); `<= 0` — проверка отключена |

### [certificates]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `warn_days` | int | `30` | Порог предупреждения об истечении TLS-сертификатов, дни: если срок действия попадает в порог (или уже истёк), пишется событие `CERT_EXPIRING` (дедупликация — `notifications.dedup_window_hours`) |

### [notifications]

Канал включается заполнением всех его полей; неполная конфигурация отклоняется `validate_config()`.

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `enabled` | bool | `true` | Общий выключатель уведомлений |
| `events` | list[str] | `["IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE", "SUBNET_BUSY", "CERT_EXPIRING"]` | Типы событий из таблицы `events`, о которых уведомляем; `SUBNET_BUSY` — заполнение подсети выше `free_ips.notify_threshold`, `CERT_EXPIRING` — истекающие TLS-сертификаты |
| `dedup_window_hours` | float | `24` | Окно дедупликации событий: повторное то же состояние не создаёт новое событие чаще раза в окно |
| `webhook_url` | str | `""` | Webhook: POST JSON `{"source","subject","text","event"}` на http(s)-URL |
| `webhook_timeout_seconds` | float | `10` | Таймаут вебхука, секунды (> 0) |
| `smtp_host` | str | `""` | Хост SMTP; обязателен при настроенной почте |
| `smtp_port` | int | `587` | Порт SMTP (1–65535) |
| `smtp_user` / `smtp_password` | str | `""` | Учётные данные SMTP (логин только при непустом `smtp_user`) |
| `smtp_from` | str | `""` | Отправитель; обязателен при настроенной почте |
| `smtp_to` | str | `""` | Получатели списком через запятую; обязательны при настроенной почте |
| `smtp_starttls` | bool | `true` | STARTTLS (не применяется при `smtp_ssl = true`) |
| `smtp_ssl` | bool | `false` | SMTP_SSL вместо STARTTLS |
| `telegram_bot_token` / `telegram_chat_id` | str | `""` | Telegram Bot API; задаются только вместе |

### [limits]

| Ключ | Тип | По умолчанию | Семантика |
|---|---|---|---|
| `chunk_size` | int | `64` | Размер чанка ARP-сканирования |
| `chunk_timeout` | float | `1.0` | Таймаут ARP-чанка, секунды |
| `hostname_timeout` | int | `1` | Таймаут резолвинга hostname, секунды |
| `netbios_max_workers` | int | `20` | Максимум потоков NetBIOS-резолвинга |
| `arp_workers` | int | `4` | Воркеры параллельного ARP по чанкам (1 — последовательно) |
| `enrich_max_concurrent` | int | `32` | Максимум одновременных hostlens-запросов при батч-обогащении |

## Переменные окружения

Полная карта из `settings._apply_env()`. Пустое значение переменной игнорируется; неверный тип → `ValueError`.

| Переменная | Ключ конфига | Преобразование |
|---|---|---|
| `NCHECK_CONFIG` | — (путь к файлу конфигурации, шаг 2 поиска) | путь с `~` |
| `NCHECK_SUBNET` | `scan.subnet` | str |
| `NCHECK_SUBNETS` | `scan.subnets` | список через запятую |
| `NCHECK_PASSIVE_TIMEOUT` | `scan.passive_timeout` | int |
| `NCHECK_PORTS` | `scan.ports` | str |
| `NCHECK_NMAP_ARGS` | `scan.nmap_args` | str |
| `NCHECK_INSPECT_PORTS` | `scan.inspect_ports` | str |
| `NCHECK_ENRICH_MODE` | `scan.enrich_mode` | str |
| `NCHECK_HISTORY_FILE` | `storage.history_file` | str |
| `NCHECK_KNOWN_FILE` | `storage.known_devices_file` | str |
| `NCHECK_LOGS_DIR` | `storage.logs_dir` | str |
| `NCHECK_DB` | `storage.database` | str |
| `NCHECK_DEFAULT_REPORT` | `reports.default_excel` | str |
| `NCHECK_SCAN_DISPATCH_ENABLED` | `scan_dispatch.enabled` | bool |
| `NCHECK_SCAN_DISPATCH_CLAIM_TTL` | `scan_dispatch.claim_ttl_seconds` | int |
| `NCHECK_SERVER_HOST` | `server.host` | str |
| `NCHECK_SERVER_PORT` | `server.port` | int |
| `NCHECK_SERVER_AGENTS_PORT` | `server.agents_port` | int |
| `NCHECK_SERVER_SCAN_INTERVAL` | `server.scan_interval_seconds` | int |
| `NCHECK_SERVER_AGENT_STALE_AFTER` | `server.agent_stale_after_seconds` | int |
| `NCHECK_SERVER_AUTO_SCAN` | `server.auto_scan` | bool |
| `NCHECK_SERVER_AUTO_SCAN_PORTS` | `server.auto_scan_ports` | bool |
| `NCHECK_SERVER_DASHBOARD` | `server.dashboard_enabled` | bool |
| `NCHECK_SERVER_AUTH_REQUIRED` | `server.auth_required` | bool |
| `NCHECK_SERVER_AUDIT_RETENTION_DAYS` | `server.audit_retention_days` | int |
| `NCHECK_SERVER_REPORT_HISTORY_LIMIT` | `server.report_history_limit` | int |
| `NCHECK_SERVER_RATE_LIMIT_ENABLED` | `server.rate_limit_enabled` | bool |
| `NCHECK_SERVER_API_RATE_LIMIT_PER_MIN` | `server.api_rate_limit_per_minute` | int |
| `NCHECK_SERVER_ENROLL_ATTEMPTS` | `server.enroll_attempts` | int |
| `NCHECK_SERVER_ENROLL_WINDOW_MINUTES` | `server.enroll_window_minutes` | int |
| `NCHECK_SERVER_AGENT_TOKEN_TTL_DAYS` | `server.agent_token_ttl_days` | int |
| `NCHECK_RETENTION_DAYS` | `retention.known_retention_days` | int |
| `NCHECK_CERT_WARN_DAYS` | `certificates.warn_days` | int |
| `NCHECK_NOTIFY_ENABLED` | `notifications.enabled` | bool |
| `NCHECK_NOTIFY_WEBHOOK_URL` | `notifications.webhook_url` | str |
| `NCHECK_NOTIFY_DEDUP_HOURS` | `notifications.dedup_window_hours` | float |
| `NCHECK_NOTIFY_SMTP_HOST` | `notifications.smtp_host` | str |
| `NCHECK_NOTIFY_SMTP_PORT` | `notifications.smtp_port` | int |
| `NCHECK_NOTIFY_SMTP_FROM` | `notifications.smtp_from` | str |
| `NCHECK_NOTIFY_SMTP_TO` | `notifications.smtp_to` | str |
| `NCHECK_NOTIFY_TELEGRAM_TOKEN` | `notifications.telegram_bot_token` | str |
| `NCHECK_NOTIFY_TELEGRAM_CHAT` | `notifications.telegram_chat_id` | str |
| `NCHECK_CHUNK_SIZE` | `limits.chunk_size` | int |
| `NCHECK_CHUNK_TIMEOUT` | `limits.chunk_timeout` | float |
| `NCHECK_HOSTNAME_TIMEOUT` | `limits.hostname_timeout` | int |
| `NCHECK_NETBIOS_MAX_WORKERS` | `limits.netbios_max_workers` | int |
| `NCHECK_ARP_WORKERS` | `limits.arp_workers` | int |
| `NCHECK_ENRICH_MAX_CONCURRENT` | `limits.enrich_max_concurrent` | int |

У некоторых ключей env-переменной нет (например, `smtp_user`, `smtp_password`, `smtp_starttls`, `smtp_ssl`, `webhook_timeout_seconds`, `notifications.events`, `server.host` имеет аналог, а `agent_stale_after_seconds` — да): они настраиваются только через `config.toml`.

## Единый источник дефолтов

Проект запрещает ручную синхронизацию копий конфигурации:

- **Единственный источник дефолтов — `ncheck.settings.DEFAULT_CONFIG`.** Вызовы `settings.get()` не дублируют дефолты литералами: отсутствующий путь достаётся из `DEFAULT_CONFIG` (правило R10).
- `config.toml.example` и TOML-сниппет в README **генерируются** скриптом `scripts/gen_config_example.py` из `DEFAULT_CONFIG`; комментарии живут в карте `COMMENTS` того же скрипта. Править эти файлы вручную нельзя — изменения будут перезаписаны.
- Пересоздание: `.venv/bin/python scripts/gen_config_example.py`; проверка без записи (код 1 при рассинхроне) — тот же скрипт с `--check` (используется в CI).
- Рассинхрон дополнительно ловит тест `tests/test_config_sync.py`: `config.toml.example` обязан разбираться как TOML и точно совпадать с `DEFAULT_CONFIG`; сниппет README между маркерами `NETWORKCHECK:CONFIG-SNIPPET` — тоже; генератор не должен ничего менять при повторном прогоне.

Канонический аннотированный TOML — блок `NETWORKCHECK:CONFIG-SNIPPET` в `README.md` (маркеры `<!-- NETWORKCHECK:CONFIG-SNIPPET:START -->` … `END`). Этот документ его сознательно не дублирует: актуальные значения и комментарии смотрите в README или в `config.toml.example`.

Практический цикл правки дефолта: изменить `DEFAULT_CONFIG` (и при необходимости карту комментариев в `gen_config_example.py`) → запустить генератор → commit. Проверка перед релизом: `gen_config_example.py --check` и `pytest tests/test_config_sync.py`.