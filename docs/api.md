# REST API сервера NetworkCheck

Справочник HTTP-API центрального сервера **NetworkCheck 2.1.0**. Источник истины — код: `ncheck/server/app.py` (маршруты Flask), `ncheck/server/auth.py` (аутентификация и RBAC), `ncheck/server/ratelimit.py` (ограничение частоты), `ncheck/server/store.py` (контракт данных). Контракт подтверждён тестами `tests/test_api.py`, `tests/test_auth.py`, `tests/test_tokens.py`, `tests/test_export.py`.

## Обзор

Сервер — Flask-приложение (`create_app()` в `ncheck/server/app.py`), работающее с базой SQLite (путь — `storage.database`, по умолчанию `ncheck.db`). В одном файле базы живут клиентские таблицы (`devices`, `assets`, `events`, `scan_runs`, …) и серверные (`agents`, `agent_enrollment_tokens`, `agent_reports`, `api_keys`, `audit_log`; версия хранится в `schema_meta`).

Поверхность API:

- **Чтение** (`/api/overview`, `/api/stats`, `/api/monthly-stats`, `/api/devices`, `/api/devices/<id>`, `/api/assets/inventory`, `/api/agents`, `/api/scans`, `/api/events`, `/api/device-changes`, `/api/audit`) — защищена API-ключами RBAC;
- **Workflow событий** (`POST /api/events/<id>/state`) — ack/resolve, роль **operator**;
- **Экспорт** (`/api/export/devices`, `/api/export/events`, `/api/export/free-ips`) — CSV/JSON/XLSX, роль **operator**;
- **Агенты** (`/api/v1/agents/enroll`, `/api/v1/agents/report`) — отдельный контур токенов `agnt_` (выдаются при одобрении заявки регистрации), ключи RBAC к ним не относятся;
- **Здоровье** (`/api/health`) — публичный, без аутентификации и без rate limiting;
- **Веб-дашборд** (`/`) — публичная HTML-оболочка; данные она берёт из защищённых `/api/*`.

Все ответы об ошибках — JSON вида `{"ok": false, "error": "<сообщение>"}`. Успешные JSON-ответы списков — контракт `{items, total, limit, offset}`.

Эндпоинты агентов (`/api/v1/agents/*`) могут слушать отдельный порт
(`server.agents_port`) для сетевой изоляции контуров: на нём доступны
только агентские маршруты, остальное — 404. Подробности —
`docs/deployment.md`, раздел «Раздельный порт агентов».

## Документация API (OpenAPI)

Сервер построен на **Flask** (не FastAPI), поэтому встроенных маршрутов
`/docs`, `/redoc` и `/openapi.json` не существует: все три пути отдают
**404** (зафиксировано тестом `tests/test_api.py`). Схема API не
публикуется — это осознанное решение (пункт 5.2 плана развития):

- публичная поверхность минимальна: `/api/health` и HTML-оболочка
  дашборда `/`; все остальные эндпоинты защищены API-ключами RBAC;
- публикация схемы — дополнительная утечка информации (перечень
  эндпоинтов, параметры, модель данных), при этом контракт уже описан в
  этом документе и закреплён тестами (`tests/test_api.py`,
  `tests/test_auth.py`, `tests/test_tokens.py`, `tests/test_export.py`).

Отдельного ключа конфигурации для документации API нет и не требуется:
схему сервер не отдаёт ни в каком режиме. Если интерактивная
документация когда-нибудь понадобится, её следует добавлять только за
аутентификацией (API-ключ с ролью admin) и описать здесь.

## Как запустить сервер

Продакшен-вариант (WSGI через **waitress**, extras `[server]`):

```bash
pip install -e ".[server]"
ncheck-server init-db            # создать/обновить схему SQLite
ncheck-server serve              # API + дашборд
```

Полезные опции `serve`:

```bash
ncheck-server serve --host 0.0.0.0 --port 8080   # принимать запросы из сети
ncheck-server serve --no-scheduler               # без фонового сетевого скана
ncheck-server serve --cert server.pem --key server.key  # встроенный HTTPS
```

- Адрес и порт по умолчанию берутся из конфигурации: `server.host` = `127.0.0.1`, `server.port` = `8080` (`settings.DEFAULT_CONFIG`).
- `--cert` и `--key` нужно указывать **вместе** (иначе ошибка парсинга).
- Если `server.auto_scan = true` (по умолчанию), при старте запускается фоновый планировщик (`--no-scheduler` его отключает); период — `server.scan_interval_seconds` (600 с).
- При старте приложения применяются миграции схемы и чистится журнал аудита старше `server.audit_retention_days` (90 дней; 0 — не удалять).
- Эквивалент запуска модулем: `python -m ncheck.server serve`.

Без waitress используется встроенный сервер Flask (только для локальной отладки).

## Аутентификация и модель доступа

### API-ключи (контур RBAC)

- Ключи выпускает администратор: `ncheck-server key create --role <роль> [--label <метка>] [--expires-days N]`. Сырой ключ имеет префикс **`nk_`**, показывается **один раз**; в БД хранится только SHA-256-хеш.
- Каждый защищённый запрос обязан нести заголовок:

  ```http
  Authorization: Bearer nk_<ключ>
  ```

- Роли упорядочены: **`viewer` (1) < `operator` (2) < `admin` (3)** (`auth.ROLE_LEVELS`). Минимальная роль определяется префиксом пути:

  | Префикс пути | Минимальная роль |
  |---|---|
  | всё остальное `/api/*` | `viewer` |
  | `/api/export/` | `operator` |
  | `POST /api/events/<id>/state` | `operator` (проверка внутри маршрута) |
  | `/api/audit` | `admin` |

- Ключ может быть **истёкшим** (`--expires-days`) или **отозванным** (`ncheck-server key revoke <id>`) — такие ключи отклоняются так же, как неизвестные.
- Неудачная аутентификация (`auth_failed`) и отказ в доступе (`access_denied`) пишутся в журнал аудита.
- Успешная проверка обновляет `last_used_at` ключа.

### Серверная сессия (дашборд, пункт 4.8)

Помимо заголовка с API-ключом, дашборд использует **серверную сессию**:

- `POST /api/login`, тело `{"api_key": "nk_..."}` — сервер проверяет ключ описанной выше RBAC-механикой; при успехе создаёт сессию и отдаёт httpOnly-cookie `ncheck_session` (SameSite=Lax, Secure при TLS, `Max-Age` = `server.session_ttl_hours`, по умолчанию 12 часов). Сырой ключ в браузере не хранится: серверная сессия держит только id ключа (в памяти процесса).
- `POST /api/logout` — уничтожает сессию и гасит cookie (идемпотентно: без сессии просто отвечает `authenticated: false`).
- `GET /api/session` — состояние текущей сессии: `{authenticated, role, label, expires_at, auth_required}`; вместо 401 возвращает `authenticated: false` (дашборд по этому ответу рисует форму входа).
- TTL продлевается по активности (скользящее окно); **отзыв или истечение API-ключа немедленно делает сессию недействительной** (ключ проверяется в БД при каждом запросе).
- Все защищённые `/api/*` принимают **либо** заголовок `Authorization: Bearer <ключ>` (обратная совместимость: API-клиенты и скрипты работают как раньше), **либо** cookie-сессию. Дашборд использует только сессию.
- Защита от подбора: более `LOGIN_MAX_FAILURES` (10) неудачных входов с одного IP за `LOGIN_WINDOW_MINUTES` (15 мин) — `POST /api/login` отвечает 429 с `Retry-After`. Успехи и отказы пишутся в журнал аудита (`login`, `login_failed`, `logout`).
- Сессия внутрипроцессная: при перезапуске сервера теряется (нужен повторный вход). Модель угроз — в `docs/security.md`.

### Открытый режим

`server.auth_required = false` (в `config.toml` или `NCHECK_SERVER_AUTH_REQUIRED`) отключает проверку ключей для `/api/*` — прежняя модель «доверенной сети». Rate limiting и контур токенов агентов при этом продолжают работать. По умолчанию `auth_required = true`.

### Токены агентов (отдельный контур)

Пути `/api/v1/agents/*` аутентифицируются **не** RBAC-ключами:

- регистрация — **заявкой**: агент сам генерирует `request_id` (UUID) и передаёт его с именем компьютера и ОС; одобрение выполняет администратор на сервере (`ncheck-server agent pending / approve / reject`);
- отчёты — постоянным токеном агента **`agnt_`** в заголовке `Authorization: Bearer`. Токен выдаётся при одобрении и передаётся агенту ровно один раз.

Идентификатор агента имеет вид `agt_<hex>`. Токены в БД хранятся только хешами.

## Таблица всех эндпоинтов

| Метод | Путь | Аутентификация / роль | Описание |
|---|---|---|---|
| GET | `/` | не требуется | Веб-дашборд (публичная HTML-оболочка, данные из `/api/*`) |
| GET | `/favicon.ico` | не требуется | Пустой ответ **204** |
| GET | `/api/health` | не требуется (публичный) | Проверка работоспособности |
| POST | `/api/login` | API-ключ в теле (публичный) | Вход дашборда: создаёт серверную сессию (httpOnly-cookie) |
| POST | `/api/logout` | сессия или ключ (идемпотентно) | Завершает серверную сессию |
| GET | `/api/session` | не требуется (публичный) | Состояние текущей сессии: `authenticated`, роль, метка, срок |
| GET | `/metrics` | не требуется (публичный) | Метрики Prometheus (text exposition 0.0.4); см. раздел «`/metrics` и `/api/health-stats`» |
| GET | `/api/health-stats` | ключ, **viewer** | JSON-сводка метрик для виджета «Здоровье сервера» |
| GET | `/api/overview` | ключ, **viewer** | Сводка KPI: устройства, агенты, сканы |
| GET | `/api/stats` | ключ, **viewer** | Аналитика: динамика сканов, распределения активов, активность событий |
| GET | `/api/monthly-stats` | ключ, **viewer** | Месячные агрегаты (п. 3.4): online%, число устройств и событий по месяцам (фильтры `from_month`/`to_month`) |
| GET | `/api/agents` | ключ, **viewer** | Агенты: статусы и последний инвентарь |
| GET | `/api/devices` | ключ, **viewer** | Устройства и активы |
| GET | `/api/devices/<id>` | ключ, **viewer** | Карточка устройства: данные, история сканов, изменения с прошлого скана, журнал изменений полей (`change_log`), метрики доступности (`availability`), TLS-сертификаты (`certificates`), SSH host keys (`ssh_keys`), индикатор полноты карточки (`completeness`), события, привязка к порту коммутатора (`uplink`, п. 5.3) |
| GET | `/api/assets/inventory` | ключ, **viewer** | Инвентаризационный отчёт (п. 5.4): активы, купленные (`kind=purchased`) или списанные (`kind=decommissioned`) за период; `from`/`to` — ISO-даты (границы включительно); `limit`/`offset`; контракт `{items,total,limit,offset}` |
| GET | `/api/topology/switches` | ключ, **viewer** | Топология (п. 5.3): управляемые коммутаторы — `switch_ip`, `sys_name`, `sys_descr`, `community`, `ports_count`, `last_polled_at`; `limit`/`offset`; контракт `{items,total,limit,offset}` |
| GET | `/api/topology/uplinks` | ключ, **viewer** | Топология (п. 5.3): привязки устройств к портам коммутаторов — устройство, `switch_ip`, `if_index`, `port_name`, `mac`, время привязки; `switch_ip` — фильтр по коммутатору; `limit`/`offset`; контракт `{items,total,limit,offset}` |
| GET | `/api/device-changes` | ключ, **viewer** | История изменений полей устройств: материализованные сравнения сканов (фильтры `device_id`, `field`) |
| GET | `/api/scans` | ключ, **viewer** | История сканирований |
| GET | `/api/scan-dispatch` | ключ, **viewer** | Назначения сегментов агентов (п. 5.1): статусы/прогресс распределённого сканирования; фильтры `status`, `agent_id`, `subnet`; контракт `{enabled,items,total,limit,offset}` |
| GET | `/api/scans/compare` | ключ, **viewer** | Сравнение двух сканов (`?a=<id>&b=<id>`): новые, исчезнувшие и изменившиеся устройства |
| GET | `/api/scans/compare/export` | ключ, **operator** | Выгрузка сравнения: CSV/XLSX/JSON (`format=`), журнал аудита |
| GET | `/api/free-ips` | ключ, **viewer** | Отчёт о свободных IP (`?subnet=` можно повторять): статусы occupied/suspect/reserved/free, связные блоки свободных адресов |
| GET | `/api/enrichment-gaps` | ключ, **viewer** | Отчёт «пробелы обогащения» (п. 2.7): `?status=` — фильтр реестра; заполненность полей карточки по сети и устройства с наименьшей полнотой |
| GET | `/api/events` | ключ, **viewer** | Сетевые события (конфликты, новые/offline-устройства) |
| GET | `/api/audit` | ключ, **admin** | Журнал аудита действий |
| GET | `/api/export/devices` | ключ, **operator** | Выгрузка устройств/активов: CSV/JSON/XLSX |
| GET | `/api/export/events` | ключ, **operator** | Выгрузка событий: CSV/JSON/XLSX |
| GET | `/api/export/free-ips` | ключ, **operator** | Выгрузка отчёта о свободных IP: CSV/JSON/XLSX (`?subnet=` можно повторять) |
| GET | `/api/notifications` | ключ, **operator** | Каналы уведомлений: состояние, маскированные детали, статистика доставки |
| POST | `/api/notifications/test` | ключ, **operator** | Тестовая доставка через настроенный канал |
| GET | `/api/reports/download` | ключ, **operator** | Отчёт по скану: `format=html|xlsx|json|pdf` |
| POST | `/api/events/<id>/state` | ключ, **operator** | Состояние события: `open`/`ack`/`resolved` (журнал аудита) |
| POST | `/api/v1/agents/enroll` | не требуется (контур агентов) | Создание заявки на регистрацию агента |
| GET | `/api/v1/agents/enroll/<request_id>` | не требуется (контур агентов) | Состояние заявки; после одобрения выдаёт токен агента (один раз) |
| POST | `/api/v1/agents/report` | токен агента `agnt_` (Bearer) | Приём отчёта агента (инвентарь) |
| GET | `/api/v1/agents/config` | токен агента `agnt_` (Bearer) | Конфигурация агента: интервал отчётов, `auto_update`, `force_update` (push-триггер), целевая сборка |
| GET | `/api/v1/agents/builds/download` | токен агента `agnt_` (Bearer) | Целевая сборка агента (zip); 404 — не назначена, 410 — файл удалён |
| POST | `/api/v1/agents/update-status` | токен агента `agnt_` (Bearer) | Результат обновления: `applied`/`failed`/`rolled_back`/`skipped` |
| GET | `/api/v1/agent-builds` | API-ключ | Список сборок на сервере (чтение; управление — CLI) |
| GET | `/api/v1/agents/scan-tasks` | токен агента `agnt_` (Bearer) | Назначенные агенту сегменты для скана (п. 5.1); при `scan_dispatch.enabled = false` — пустой список |
| POST | `/api/v1/agents/scan-results` | токен агента `agnt_` (Bearer) | Результат скана назначенного сегмента (п. 5.1); дубль завершённого назначения — 409 |
| GET | `/api/admin/v1/enrollments` | ключ, **admin** | Заявки на регистрацию в ожидании |
| POST | `/api/admin/v1/enrollments/<request_id>/approve` | ключ, **admin** | Одобрить заявку (тело `{"label": …}` — имя агента) |
| POST | `/api/admin/v1/enrollments/<request_id>/reject` | ключ, **admin** | Отклонить pending-заявку |
| POST | `/api/admin/v1/agents/<agent_id>/rotate-token` | ключ, **admin** | Ротация токена агента (новый — один раз) |
| POST | `/api/admin/v1/agents/<agent_id>/revoke` | ключ, **admin** | Отозвать агента |
| GET | `/api/admin/v1/settings` | ключ, **admin** | Настройки и эффективная конфигурация (`?agent=`) |
| PUT | `/api/admin/v1/settings` | ключ, **admin** | Сохранить настройку (`key`, `value`, необязательно `agent`) |
| DELETE | `/api/admin/v1/settings` | ключ, **admin** | Сбросить настройку (`?key=…&agent=…`) |
| GET | `/api/admin/v1/keys` | ключ, **admin** | Список API-ключей |
| POST | `/api/admin/v1/keys` | ключ, **admin** | Выпустить API-ключ (сырой ключ — один раз) |
| POST | `/api/admin/v1/keys/<key_id>/revoke` | ключ, **admin** | Отозвать API-ключ |
| POST | `/api/admin/v1/builds/<build_id>/promote` | ключ, **admin** | Назначить сборку целевой |
| DELETE | `/api/admin/v1/builds/<build_id>` | ключ, **admin** | Удалить сборку (файл и запись) |
| POST | `/api/admin/v1/scan-dispatch/assignments` | ключ, **admin** | Назначить сегмент (CIDR) агенту (п. 5.1); дубль активного сегмента — 409 |
| POST | `/api/admin/v1/scan-dispatch/assignments/<id>/revoke` | ключ, **admin** | Отозвать активное назначение (п. 5.1) |

При `server.auth_required = true` все эндпоинты, кроме `/api/health` и `/api/v1/agents/*`, требуют API-ключ: запрос без ключа получает **401**, с ключом недостаточной роли — **403** (см. «Коды ошибок»). `/metrics` не относится к `/api/*` и публичен по построению (агрегированные метрики без секретов — см. ниже).

## Контракт данных: пагинация, фильтры, сортировка

### Единая форма ответов-списков

`/api/agents`, `/api/devices`, `/api/scans`, `/api/events`, `/api/device-changes`, `/api/audit`, `/api/monthly-stats` отвечают объектом:

```json
{
  "items": [ ... ],
  "total": 42,
  "limit": 100,
  "offset": 0
}
```

- **`total`** — полное число записей, попавших под фильтр (независимо от страницы);
- **`limit`** — размер страницы: по умолчанию **100** (`store.DEFAULT_PAGE_LIMIT`) для `/api/agents`, `/api/devices`, `/api/events`, `/api/device-changes`, `/api/audit`, `/api/monthly-stats` и **20** для `/api/scans`;
- **`offset`** — смещение, по умолчанию `0`;
- **`limit` ограничен сверху 1000** (`store.MAX_PAGE_LIMIT`): значение больше 1000 молча урезается, ошибкой не считается;
- `limit < 1`, `offset < 0` или нецелые значения → **400** (например, `limit=abc`, `limit=0`, `limit=-5`, `limit=1.5`, `offset=-1`);
- сортировка детерминирована: к результату добавляется тай-брейк по `id`.

### Фильтры и сортировка по эндпоинтам

| Эндпоинт | Параметры | Значения |
|---|---|---|
| `/api/devices` | `status` | `occupied`, `conflict`, `offline` (точные значения колонки `devices.status`) |
| `/api/devices` | `q` | подстрочный поиск (≤ 200 символов, регистронезависимый) по IP, MAC, hostname, friendly name, производителю, типу, модели, ОС, инвентарному номеру, расположению, ответственному |
| `/api/devices` | `sort` | см. ниже |
| `/api/devices` | `availability_below` | оставить только устройства с доступностью ниже порога (0–100, дробное, строго меньше); устройства без сканов в окно не попадают; некорректное значение → **400** |
| `/api/devices` | `availability_days` | окно доступности в днях (1–365, по умолчанию 30); некорректное значение → **400** |
| `/api/agents` | `status` | `online`, `offline`, `pending`, `revoked` (вычисляется; `online` — отчёт свежее `server.agent_stale_after_seconds`, по умолчанию 900 с) |
| `/api/scans` | — | только `limit`/`offset` |
| `/api/events` | `event_type` | точное совпадение: `IP_CONFLICT`, `DEVICE_NEW`, `DEVICE_OFFLINE`, `DEVICE_ONLINE`, `SUBNET_BUSY`, `CERT_EXPIRING`, `SSH_KEY_CHANGED`, `API_KEY_EXPIRING` |
| `/api/events` | `state` | `open` (включая события без записи в `event_states`), `ack`, `resolved` |
| `/api/device-changes` | `device_id` | точное совпадение с id устройства реестра; нецелое значение → **400** |
| `/api/device-changes` | `field` | точное совпадение: `ip`, `hostname`, `friendly_name`, `macs`, `status`, `os`, `ports` |
| `/api/audit` | — | только `limit`/`offset` |
| `/api/monthly-stats` | `from_month`, `to_month` | границы диапазона месяцев `YYYY-MM` (включительно); некорректное значение → **400** |

### Состояния событий (ack/resolve)

Каждый элемент `/api/events` содержит поля `ack_state` (по умолчанию `open`,
далее `ack`/`resolved`), `ack_actor` и `ack_updated_at`. Состояние задаётся
`POST /api/events/<id>/state` с телом `{"state": "open"|"ack"|"resolved"}`
(роль operator и выше; действие пишется в журнал аудита). Фильтр `state`
принимает те же значения; `state=open` включает и события без записи в
`event_states`.

### Сортировка устройств (`sort`)

Разрешённые поля (белый список `store.DEVICE_SORT_FIELDS`): `ip`, `mac`, `hostname`, `friendly_name`, `manufacturer`, `device_type`, `model`, `os`, `status`, `confidence`, `first_seen`, `last_seen`, `availability`.

- Префикс `-` — сортировка по убыванию (`sort=-last_seen`);
- можно несколько полей через запятую (`sort=status,ip`);
- неизвестное поле → **400** (`Недопустимое поле сортировки`);
- без `sort` — порядок дашборда: сначала `occupied`/`conflict`, затем по `last_seen` убыв., затем `id`.

### Метрики доступности устройств (направление 2, п. 2.2)

Доступность считается по истории `scan_devices`/`scan_runs` за окно
(по умолчанию **30** дней; `availability_days` — от 1 до 365).
Устройство «в сети» в конкретном скане, если его статус `occupied` или
`conflict` (то же правило, что у событий `DEVICE_ONLINE`/`DEVICE_OFFLINE`).
`availability_pct` = сканы «в сети» / все сканы окна × 100 (точность
0.1); если сканов в окне не было — `null` (устройство «проблемным» не
считается: о нём просто нет данных).

- `GET /api/devices?availability_below=90` — только устройства с
  доступностью строго ниже порога; `availability_days` задаёт окно;
- карточка `/api/devices/<id>` содержит объект `availability`:
  `window_days`, `scans_total`, `scans_online`, `online_pct`,
  `last_online` (время последнего скана «в сети», может быть `null`),
  `points` — точки графика по возрастанию времени (`run_id`, `at`,
  `ip`, `status`, `online`; не более 500 последних), `points_truncated`;
- сортировка `sort=availability` / `sort=-availability`: устройства без
  сканов (`availability_pct` = `null`) всегда в конце списка,
  независимо от направления;
- `/api/export/devices` принимает те же фильтры доступности.

### TLS-сертификаты устройств (направление 2, п. 2.3)

Каждый скан сохраняет наблюдения сертификатов на HTTPS-портах устройства
(443/8443/9443) в таблицу `device_certificates`: CN субъекта, issuer,
срок действия (`not_after`) и SAN.

- карточка `/api/devices/<id>` содержит массив `certificates`:
  `port`, `subject`, `issuer`, `san` (список DNS-имён), `not_after`,
  `ip`, `first_seen`, `last_seen` и `days_left` — дней до истечения на
  момент чтения (отрицательное значение — сертификат уже истёк, `null` —
  срок не разобран);
- если срок попадает в порог `[certificates] warn_days` (по умолчанию
  30 дней) или уже истёк, пишется событие `CERT_EXPIRING` (`details`:
  `port`, `issuer`, `not_after`, `days_left`) с дедупликацией по окну
  `notifications.dedup_window_hours`; тип входит в дефолтный список
  `notifications.events`;
- offline-записи реестра при обработке снимка пропускаются (их баннеры
  устарели): ни сохранения, ни оповещения.

### SSH host keys устройств (направление 2, п. 2.4)

Каждый скан получает отпечаток SSH host-key устройств с открытым
SSH-портом (22/2222) и сохраняет наблюдения в таблицу
`device_ssh_keys`. Отпечаток — устойчивый идентификатор устройства
(переживает смену MAC, сетевой карты и DHCP), в формате
`ssh-keygen -lf` (`SHA256:` + base64 без выравнивания).

- зонд `grab_ssh_host_key` выполняет минимальное рукопожатие SSH-2.0
  (IDENT + KEXINIT + обмен ключами) без аутентификации сервера и без
  проверки подписи: для инвентаризации нужен сам host-key. Алгоритмы
  обмена: `curve25519-sha256` (через `cryptography`) и fallback
  `diffie-hellman-group14-sha256` (чистая арифметика Python, RFC 3526
  группа 14); при любой ошибке зонд тихо возвращает пустой результат;
- карточка `/api/devices/<id>` содержит массив `ssh_keys`:
  `port`, `key_type` (`ssh-ed25519`/`ssh-rsa`/…), `fingerprint`,
  `key_bits`, `server_banner`, `ip`, `first_seen`, `last_seen`;
- если отпечаток сменился, пишется событие `SSH_KEY_CHANGED`
  (`details`: `port`, `old_fingerprint`, `new_fingerprint`,
  `key_type`) с дедупликацией по окну
  `notifications.dedup_window_hours`; тип входит в дефолтный список
  `notifications.events`;
- offline-записи реестра при обработке снимка пропускаются (их
  баннеры устарели): ни сохранения, ни оповещения.

### Пробелы обогащения (направление 2, п. 2.7)

Индикатор полноты карточки устройств (модуль `ncheck/completeness.py`):
12 полей карточки, каждое со своим источником заполнения —
**сканер**, **агент** или **вручную**:

- сканер: MAC-адрес, IP-адрес, Hostname, Производитель, Тип устройства,
  Модель, ОС, Открытые порты, SSH host keys, TLS-сертификат;
- агент: Инвентарь агента (`agents.latest_inventory_json`, пустой `{}`
  — «нет данных»);
- вручную: Понятное имя.

- Список `/api/devices` и карточка `/api/devices/<id>` содержат поле
  `completeness`: `filled`/`total` (X из 12), `missing`/`missing_labels`
  (пробелы), `fields` — булев признак по каждому полю;
- `GET /api/enrichment-gaps` (роль viewer; параметр `status` — фильтр
  реестра) — отчёт «пробелы обогащения» по сети: `devices_total`,
  `fields` (заполненность каждого поля: `filled`, `total`, `pct`,
  `source`/`source_label`), `avg_filled` (средняя полнота на устройство)
  и `worst` — устройства с наименьшей полнотой (до 20; `missing_labels`
  — чем именно дополнить карточку);
- дашборд: вкладка «Обогащение» — полоса заполненности по каждому полю
  (≥75% — зелёный, 40–75% — жёлтый, <40% — красный) и таблица худших по
  полноте; в карточке устройства — строка «Заполнено карточки: X из 12»
  со списком пробелов.

### Поля элементов (контракт `store.py`)

- **device** (`/api/devices`): `id`, `ip`, `mac`, `hostname`, `friendly_name`, `manufacturer`, `device_type`, `model`, `os`, `confidence`, `status`, `first_seen`, `last_seen`, `inventory_number`, `location`, `building`, `rack`, `room`, `responsible_person` (поля из JOIN с `assets`, могут быть `null`), `uplink_switch`, `uplink_port` (привязка к порту коммутатора, п. 5.3; `null` без привязки), `availability_pct` (процент сканов «в сети» за окно, точность 0.1; `null`, если сканов не было), `availability_scans` (число сканов в окне).
- **agent** (`/api/agents`): `agent_id`, `hostname`, `device_id`, `agent_version`, `created_at`, `last_seen`, `last_ip`, `latest_collected_at`, `status`, `token_expires_at`, `revoked_at`, `rotated_at`, `inventory` (объект последнего инвентаря).
- **scan** (`/api/scans`): `id`, `started_at`, `finished_at`, `subnet`, `mode`, `total_hosts`, `online_count`, `offline_count`, `conflict_count`, `duration_sec`. Новые сканы сверху (`ORDER BY id DESC`).
- **event** (`/api/events`): `id`, `created_at`, `event_type`, `device_id`, `ip`, `details`, `hostname`, `friendly_name` (имена подтягиваются из `devices`).
- **audit** (`/api/audit`): `id`, `created_at`, `actor`, `action`, `details`, `ip`. Сверху новые.
- **monthly stat** (`/api/monthly-stats`): `month` (`YYYY-MM`, UTC), `scans_total`, `observations_total`, `observations_online`, `online_pct` (доля наблюдений «в сети», точность 0.1; `null`, если наблюдений не было), `devices_seen`, `events_total`, `computed_at`. Сверху новые (`ORDER BY month DESC`).

### `/api/overview`

Без пагинации; ответ `store.build_overview()`:

```json
{
  "time": "2026-12-27T12:00:00+00:00",
  "version": "2.3.1",
  "devices": {"total": 12, "online": 10, "offline": 2, "conflict": 1},
  "agents": {"total": 3, "online": 2, "offline": 1, "pending": 0},
  "scans": {"total": 5, "last": { "...запись scan_runs...": null }}
}
```

`devices.online` — сумма `occupied` + `conflict`; в `agents` добавляется счётчик `revoked`, если есть отозванные; `scans.last` — последняя запись `scan_runs` или `null`.

### `/api/monthly-stats` (направление 3, п. 3.4)

Месячные агрегаты истории сети из таблицы `monthly_stats` — для трендов: online% (доля устройств «в сети» по месяцам), число замеченных устройств, число событий и сканов. Данные переживают сжатие `scan_devices` (retention): агрегаты за удаляемые месяцы пересчитываются **до** удаления строк (`ncheck/retention.py`; см. `docs/data-model.md`).

- Роль — **viewer**; пагинация — стандартный контракт `{items, total, limit, offset}` (limit по умолчанию 100);
- месяцы сортируются от свежих к старым;
- фильтры: `from_month`, `to_month` (`YYYY-MM`, включительно); некорректное значение → **400**;
- на базе без миграции v8 возвращается пустой контракт (`items: []`, `total: 0`).

Пример: `GET /api/monthly-stats?from_month=2026-01&limit=12`

```json
{
  "items": [
    {
      "month": "2026-12",
      "scans_total": 4210,
      "observations_total": 12830,
      "observations_online": 11940,
      "online_pct": 93.1,
      "devices_seen": 87,
      "events_total": 64,
      "computed_at": "2026-12-31T09:00:00+00:00"
    }
  ],
  "total": 1,
  "limit": 100,
  "offset": 0
}
```

### `/metrics` и `/api/health-stats` (направление 3, п. 3.2)

`GET /metrics` — метрики Prometheus в формате text exposition **0.0.4** (`Content-Type: text/plain; version=0.0.4; charset=utf-8`). Эндпоинт **публичный** (без API-ключа): Prometheus обычно скрапит без аутентификации, а все метрики — агрегированные счётчики: в них нет ни IP, ни имён хостов, ни API-ключей. Rate лимитинг на `/metrics` не распространяется (он покрывает только `/api/*`); при необходимости ограничьте доступ на уровне фаерволла или reverse-proxy (см. `docs/deployment.md`).

Метрики (модуль `ncheck/metrics.py`, в памяти процесса; обнуляются при перезапуске сервера):

| Метрика | Тип | Метки | Где инструментирована |
|---|---|---|---|
| `ncheck_scans_total` | counter | `result` (success/error) | конец скана в `server/scan_service.py` |
| `ncheck_scan_duration_seconds` | histogram | `result` | там же: длительность `run_network_scan` |
| `ncheck_enrichment_errors_total` | counter | `reason` (hostlens/oui) | `enrichment.py`: сбой hostlens, сбой OUI-lookup |
| `ncheck_notification_delivery_total` | counter | `channel`, `status` (success/error) | `server/notifications.py`: доставка по каналам |
| `ncheck_agent_lease_events_total` | counter | `event` (acquired/extended/skipped/released) | `server/lease.py`: аренды планировщика |
| `ncheck_uptime_seconds` | gauge | — | время работы процесса (монотонные часы) |
| `ncheck_devices_total` | gauge | — | число устройств из БД на момент рендера |

`GET /api/health-stats` (ключ, **viewer**) — те же данные в JSON для виджета «Здоровье сервера» на дашборде: `uptime_seconds`, `scans`, `scan_duration_seconds`, `enrichment_errors`, `notifications`, `lease_events`, `devices_total`.

## Коды ошибок

| Код | Когда возникает |
|---|---|
| **400** | некорректные `limit`/`offset`; неизвестное поле `sort`; неизвестный `format` экспорта; тело запроса не JSON-объект (enroll/report); пустой `token` у enroll; `name` не строка; отчёт не прошёл валидацию схемы (`agent_schema.ReportValidationError`) |
| **401** | нет заголовка `Authorization: Bearer`, ключ неизвестен/истёк/отозван (при `auth_required = true`); enroll с недействительным/истёкшим/использованным токеном регистрации; report без Bearer-токена или с неизвестным/отозванным/истёкшим токеном агента |
| **403** | ключ аутентифицирован, но роль ниже требуемой (`Недостаточно прав: для запроса нужна роль <роль>`) |
| **404** | неизвестный путь `/api/*` (JSON-ответ); для не-API путей — обычный текст |
| **405** | метод не поддерживается для пути |
| **413** | тело запроса больше **1 МБ** (`MAX_CONTENT_LENGTH`): `Отчёт слишком большой (лимит 1 МБ)` |
| **429** | превышен лимит частоты; ответ содержит заголовок **`Retry-After`** (целое число секунд до освобождения окна) |

### 429 и rate limiting (подробнее)

Внутрипроцессный лимитер скользящего окна (`server/ratelimit.py`), ключ — IP клиента (`request.remote_addr`). Событие фиксируется **только при разрешении** — отклонённые попытки не расширяют окно. Включается `server.rate_limit_enabled` (по умолчанию `true`).

| Лимитер | Поверхность | Настройки по умолчанию |
|---|---|---|
| API | все `/api/*` **кроме `/api/health`**, до аутентификации | `server.api_rate_limit_per_minute` = **300** запросов/мин |
| Регистрация | только `POST /api/v1/agents/enroll` (после валидации тела) | `server.enroll_attempts` = **10** попыток за `server.enroll_window_minutes` = **15** мин |

`/api/health` не ограничивается (его нельзя заблокировать флудом). При нескольких воркерах waitress каждый процесс считает лимит сам (консервативно).

### Журнал аудита

Значимые действия пишутся в `audit_log` (читается только ролью **admin** через `/api/audit`): `auth_failed`, `access_denied`, `api_key_created`, `api_key_revoked`, `agent_enrolled`, `agent_enroll_denied`, `agent_token_rotated`, `agent_revoked`, `enroll_token_revoked`, `export_devices`, `export_events`, `export_free_ips`. Хранение — `server.audit_retention_days` (очистка при старте приложения).

## Экспорт CSV/JSON/XLSX

Эндпоинты `GET /api/export/devices`, `GET /api/export/events` и `GET /api/export/free-ips` (роль **operator**):

- `format` — `csv` (по умолчанию), `json` или `xlsx`; любое другое значение → **400**;
- фильтры — те же, что у соответствующего read-эндпоинта: у устройств `status`, `q`, `sort` (неизвестное поле `sort` → 400), `availability_below`/`availability_days` (некорректные значения → 400), у событий `event_type`;
- **пагинации нет** — выгружаются все строки под фильтром (`limit=None`);
- имя файла: `<devices|events>-<ГГММДД-ЧЧММСС>.<расширение>`, заголовок `Content-Disposition: attachment; filename="..."`;
- каждая успешная выгрузка фиксируется в журнале аудита (`export_devices`/`export_events` с `details=format=...`).

Отчёт о свободных IP выгружается `GET /api/export/free-ips?format=csv|xlsx|json` (роль **operator**, аудит `export_free_ips`): параметр `subnet` можно повторять, как у `/api/free-ips`; CSV — сводка занятости по подсетям; XLSX — листы «Сводка», «Свободные блоки», «Подозрительные»; JSON — полная структура отчёта. Имя файла: `free-ips-<ГГММДД-ЧЧММСС>.<расширение>`.

Сравнение сканов выгружается отдельно: `GET /api/scans/compare/export?a=<id>&b=<id>&format=csv|xlsx|json`
(роль **operator**, аудит `export_compare_scans`). CSV — плоская таблица групп («Новое в скане B», «Исчезло из скана B», «Изменилось»); XLSX — листы «Сводка», «Новые в B», «Исчезли из B», «Изменились»; JSON — полная структура `/api/scans/compare`. Имя файла: `compare-<a>-<b>-<ГГММДД-ЧЧММСС>.<расширение>`.

Отчёт о свободных IP-адресах (`GET /api/free-ips`) — исключение из
контракта списков: возвращает полную структуру
`{generated_at, subnets: [...]}`. По каждой подсети — количество по
статусам: `occupied` (подтверждён последним сканом), `suspect` (есть в
реестре устройств, но сканом не подтверждён — возможна статика или
выключенное устройство), `reserved` (из `free_ips.reserved`), `free`
(кандидат на назначение, **не гарантия**); занятость в %; последний скан;
связные блоки свободных адресов и suspect-адреса с именами устройств.
IPv6-подсети помечаются `status: "skipped"` («данные неполные» — активный
перебор /64 невыполним); подсеть крупнее /16 — 400. Те же данные даёт
CLI: `ncheck free-ips` (см. `docs/cli-reference.md`).

Форматы (`ncheck/reports.py`):

| Формат | MIME-тип | Особенности |
|---|---|---|
| CSV | `text/csv; charset=utf-8` | UTF-8 **с BOM** (кириллица в Excel), заголовки на русском |
| JSON | `application/json; charset=utf-8` | объект `{"columns": [...], "total": N, "items": [...]}`; ключи элементов — русские заголовки колонок |
| XLSX | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` | лист «Экспорт»: жирная шапка с оформлением, закреплённая строка, автоширина |

Колонки выгрузки устройств (`EXPORT_DEVICE_COLUMNS`): `ID`, `IP-адрес`, `MAC-адрес`, `Имя хоста`, `Понятное имя`, `Производитель`, `Тип устройства`, `Модель`, `ОС`, `Статус`, `Уверенность`, `Первый раз`, `Последний раз`, `Инвентарный номер`, `Расположение`, `Ответственный`.

Колонки выгрузки событий (`EXPORT_EVENT_COLUMNS`): `ID`, `Время`, `Тип`, `IP`, `ID устройства`, `Имя хоста`, `Понятное имя`, `Детали`.

## Эндпоинты агентов `/api/v1/agents/*`

Контур заявок и отчётов агентов; к ключам RBAC не относится. Регистрация — через заявку с одобрением на сервере: агент создаёт заявку, администратор одобряет её CLI (`ncheck-server agent approve`), постоянный токен `agnt_` выдаётся при одобрении (ротация/отзыв — `ncheck-server agent rotate/revoke`).

### `POST /api/v1/agents/enroll`

Создаёт заявку на регистрацию агента.

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/agents/enroll \
  -H 'Content-Type: application/json' \
  -d '{"request_id": "<uuid-агента>", "hostname": "host-01", "os_info": "Windows 11"}'
```

- Тело: `request_id` (непустая строка, UUID, генерируется агентом), `hostname`, `os_info` (строки, необязательны).
- **200**: `{"request_id": "...", "status": "pending", "hostname": "...", "os_info": "...", "created_at": "...", "expires_at": "...", ...}` — заявка создана; повторный POST с тем же `request_id` возвращает текущее состояние без дублирования.
- **400**: тело не JSON-объект, пустой `request_id`, `hostname`/`os_info` не строка.
- **409**: заявка уже обработана администратором или истекла — потребуется новый enroll (новый `request_id`).
- **429**: превышен лимит попыток регистрации по IP (см. выше).
- Срок жизни заявки — `server.enroll_request_ttl_hours` (по умолчанию 24 часа); просроченные заявки удаляются при создании новых. Аудит: `enroll_request_created`.
- Срок жизни постоянного токена задаётся `server.agent_token_ttl_days` (0/не задано — бессрочно).

### `GET /api/v1/agents/enroll/<request_id>`

Опрос состояния заявки агентом до одобрения.

```bash
curl -s http://127.0.0.1:8080/api/v1/agents/enroll/<request_id>
```

- **200**, поле `status`:
  - `pending` — ожидается одобрение администратора;
  - `approved` — заявка одобрена; в **первом** ответе содержит `agent_token` (выдаётся **ровно один раз**) и `agent_id`; последующие ответы — без токена;
  - `rejected` — заявка отклонена администратором;
  - `expired` — срок действия заявки истёк.
- **404**: заявка не найдена.

### `POST /api/v1/agents/report`

Приём инвентарного отчёта агента.

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/agents/report \
  -H "Authorization: Bearer agnt_<токен_агента>" \
  -H 'Content-Type: application/json' \
  -d @report.json
```

- Аутентификация: только `Authorization: Bearer agnt_...` (API-ключи RBAC здесь не работают).
- Тело — отчёт схемы **`schema_version = 1`** (`ncheck/agent_schema.py`): обязательны `collected_at` (ISO-дата/время) и `inventory` (объект); внутри `inventory` обязателен `hostname`; опционально `fqdn`, `domain`, `os_family`, `os_name`, `os_version`, `kernel`, `architecture`, `manufacturer`, `model`, `os`, `hardware_id`, `cpu_model`, `primary_ip` (IPv4), `part_of_domain`, `cpu_logical_count`, `memory_total_bytes`, `uptime_seconds`, `macs[]`, `network_interfaces[]`, `disks[]`. Дополнительные поля допускаются.
- **200**: `{"accepted": true, "agent_id": "...", "device_id": <id|null>, "received_at": "...", "ok": true}`. Отчёт валидируется, устройство ищется/создаётся через `db.upsert_device` (сначала по MAC, затем по IP, статус `occupied`), в `agent_reports` хранится история не дольше `server.report_history_limit` (по умолчанию 100) на агента.
- **400**: тело не JSON-объект или отчёт не прошёл валидацию схемы.
- **401**: нет Bearer-токена; неизвестный токен (`Неизвестный токен агента`); отозванный/истёкший токен — с инструкцией: выполнить `ncheck-agent enroll --force`, затем администратор одобряет заявку (`ncheck-server agent pending / approve`).
- **413**: отчёт больше 1 МБ.

### `GET /api/v1/agents/config`

Актуальная конфигурация агента (направление 6.2). Агент запрашивает её
каждый цикл `run` и применяет интервал отчётов на лету.

```bash
curl -s http://127.0.0.1:8080/api/v1/agents/config \
  -H "Authorization: Bearer agnt_<токен_агента>"
```

- Аутентификация: только `Authorization: Bearer agnt_...` (API-ключи RBAC здесь не работают).
- **200**: `{"ok": true, "config": {"report_interval_seconds": 300, "auto_update": true, "build": {...}|null}}`. Приоритет настроек: настройка агента > глобальная настройка > значения по умолчанию конфигурации сервера; управление — `ncheck-server agent config show/set/reset/list`, хранение в таблице `agent_settings` (серверная схема v7). Поле `build` (направление 6.3) — целевая сборка: `version`, `sha256`, `size_bytes`, `filename`, `download`; `null`, если сборка не назначена. `auto_update` — разрешены ли автоматические обновления (настройка `auto_update`, по умолчанию `true`). Поле `force_update` (направление 6.4, фаза 2) — push-триггер обновления: `true`, если администратор запросил срочное обновление (`POST /api/admin/v1/agents/<agent_id>/trigger-update`); флаг израсходуется, когда агент отчитается о результате (`POST /api/v1/agents/update-status`).
- **401**: нет/неизвестный/отозванный/истёкший токен — как у `/api/v1/agents/report`.

### `GET /api/v1/agents/builds/download`

Скачивание целевой сборки агента (направление 6.3, pull-модель). Агент
вызывает его, узнав о новой версии через `/api/v1/agents/config`.

```bash
curl -s -OJ http://127.0.0.1:8080/api/v1/agents/builds/download \
  -H "Authorization: Bearer agnt_<токен_агента>"
```

- Аутентификация: только `Authorization: Bearer agnt_...`.
- **200**: zip-архив (`application/zip`); контрольную сумму SHA256 агент
  сверяет со значением из конфигурации до применения.
- **404**: целевая сборка не назначена (`ncheck-server agent build
  promote <id>` не выполнялся).
- **410**: запись о сборке есть, но файл удалён или повреждён на диске.
- **401**: нет/неизвестный/отозванный/истёкший токен.

### `POST /api/v1/agents/update-status`

Отчёт агента о результате применения обновления (направление 6.3).
Сохраняется в карточке агента для администратора.

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/agents/update-status \
  -H "Authorization: Bearer agnt_<токен_агента>" \
  -H 'Content-Type: application/json' \
  -d '{"status": "applied", "detail": "сборка 2.2.1 -> 2.2.2 применена"}'
```

- **200**: `{"ok": true, "update": {"agent_pk": N, "status": "...", "detail": "...", "reported_at": "..."}}`.
- Допустимые статусы: `applied`, `failed`, `rolled_back`, `skipped`.
- **400**: тело не JSON-объект или неизвестный статус.
- **401**: проблемы с токеном агента — как у `/api/v1/agents/report`.

### `GET /api/v1/agent-builds`

Список сборок агентов на сервере (направление 6.3). Чтение доступно
любому аутентифицированному API-ключу. Назначение целевой сборки, удаление
и загрузка архива доступны и по HTTP (`/api/admin/v1/builds/*`, направление
6.4, фаза 2); CLI `ncheck-server agent build upload ...` остаётся для загрузки
сборки на самом сервере.

- Аутентификация: любой API-ключ (в том числе роль viewer).
- **200**: `{"items": [{id, version, filename, sha256, size_bytes, notes, is_target, uploaded_at}, ...], "total": N}` — новые сверху.

### Распределённое сканирование (пункт 5.1)

Контур задач и результатов распределённого сканирования: сервер
назначает подсети enrolled-агентам (CLI `ncheck-server scan-dispatch`
или админский API), агент забирает задачи и присылает результаты.
Функция включается секцией `[scan_dispatch]` (`enabled`); при
`enabled = false` эндпоинт задач отвечает пустым списком.

#### `GET /api/v1/agents/scan-tasks`

Назначенные агенту сегменты. Агент опрашивает эндпоинт в своём цикле
(как конфигурацию, направление 6.2). Назначение «заявляется» за
агентом (`claimed_at`); повторный опрос ту же задачу не выдаёт, пока
заявка жива (`scan_dispatch.claim_ttl_seconds`); просроченная заявка
возвращает сегмент в очередь.

```bash
curl -s http://127.0.0.1:8080/api/v1/agents/scan-tasks \
  -H "Authorization: Bearer agnt_<токен_агента>"
```

- **200**: `{"ok": true, "enabled": true, "tasks": [{"assignment_id": N, "subnet": "10.0.0.0/24", "assigned_at": "...", "claimed_at": "...", "note": "..."}]}`.
- **401**: токен агента отсутствует, неизвестен, отозван или истёк.

#### `POST /api/v1/agents/scan-results`

Результат скана назначенного сегмента. Сервер сохраняет снимок в
общую базу (`scan_runs.mode = 'agent_scan'`,
`scan_runs.source_agent_id` — агент-источник; устройства — через
общий `upsert_device`, дубли не плодятся) и помечает назначение
завершённым.

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/agents/scan-results \
  -H "Authorization: Bearer agnt_<токен_агента>" \
  -H 'Content-Type: application/json' \
  -d '{"assignment_id": 1, "subnet": "10.0.0.0/24",
       "collected_at": "2026-01-01T00:00:00+00:00",
       "ports_scanned": false,
       "devices": [{"ip": "10.0.0.5", "macs": ["aa:bb:..."],
                     "status": "occupied", "hostname": "pc-1"}]}'
```

- **200**: `{"ok": true, "result": {"accepted": true, "assignment_id": N, "subnet": "...", "status": "completed", "run_id": N, "devices": N, "online_count": N, "received_at": "..."}}`.
- Отчёт об ошибке скана: тело `{"assignment_id": N, "status": "failed", "error": "..."}` — назначение помечается `failed`.
- **400**: некорректное тело (нет `assignment_id`, не-массив `devices`, некорректный IP, подсеть результата не совпадает с назначением).
- **401**: токен агента недействителен.
- **404**: назначение не найдено.
- **409**: назначение принадлежит другому агенту или уже завершено/отозвано (защита от дублей).

## Управленческий API `/api/admin/v1/*` (направление 6.4)

HTTP-зеркала операций CLI `ncheck-server`: одобрение заявок на
регистрацию агентов, ротация и отзыв их токенов, настройки области
(интервал отчётов, автообновление), выпуск и отзыв API-ключей,
назначение и удаление целевых сборок, загрузка сборок по HTTP и
push-триггер обновления агента (фаза 2). Общие правила:

- роль **admin** (префикс `/api/admin/` в таблице ролей); при
  `server.auth_required = false` аутентификация отключена целиком;
- все изменяющие операции пишутся в журнал аудита (`_audit`);
- маршруты существуют только на основном порту: слушатель контура
  агентов (`server.agents_port`) пропускает лишь `/api/v1/agents/*`;
- ответы успеха — `{"ok": true, …}`, ошибки — `{"ok": false, "error": …}`
  с кодом 400/401/403/404 как обычно.

Для скриптов и GUI-клиентов есть переиспользуемый клиент
`ncheck.apiclient.ApiClient(base_url, api_key)` — методы повторяют
эндпоинты один в один, ошибки поднимаются как `ApiClientError` с кодом
состояния и сообщением сервера:

```python
from ncheck.apiclient import ApiClient

api = ApiClient("http://127.0.0.1:8080", api_key="<ключ роли admin>")
for row in api.list_enrollments()["enrollments"]:
    result = api.approve_enrollment(row["request_id"], label="Офис")
    print(result["agent_id"], result["hostname"])
api.set_setting("report_interval_seconds", "120")
raw_key = api.create_key("operator", label="ci-bot")["key"]  # один раз
```

Готовый графический клиент этих эндпоинтов — `ncheck-admin-gui`
(PySide6, extra `ncheck[gui]`): заявки на регистрацию, агенты и токены,
интервалы отчётов, API-ключи, сборки (включая загрузку по HTTP),
push-триггер обновлений, отчёты и события. См. раздел
«Клиент-администратор (GUI)» в README.

### Заявки на регистрацию

- `GET /api/admin/v1/enrollments` — pending-заявки:
  `{"enrollments": [{request_id, hostname, os_info, remote_ip, created_at, expires_at}, …]}`.
- `POST …/<request_id>/approve` — тело `{"label": "…"}` (необязательно):
  метка становится именем агента; без метки — имя из заявки. Ответ
  `{"agent_id": "agt_…", "request_id": …, "hostname": …}`. Токен агент
  получает сам при следующем опросе состояния заявки. Повторное
  одобрение — **404**.
- `POST …/<request_id>/reject` — отклонение; повторное — **404**.

### Агенты

- `POST /api/admin/v1/agents/<agent_id>/rotate-token` — новый токен
  `agnt_…` возвращается ровно один раз (`token`, `rotated_at`); старый
 сразу недействителен. Неизвестный агент — **404**.
- `POST /api/admin/v1/agents/<agent_id>/revoke` — отзыв; повторный
  отзыв — **404**.
- `POST /api/admin/v1/agents/<agent_id>/trigger-update` — push-триггер
  срочного обновления (направление 6.4, фаза 2): устанавливает агентскую
  настройку `force_update=true` (аудит `agent_update_trigger`); агент
  получит флаг при следующем опросе конфигурации и подготовит обновление,
  минуя сравнение версий и кулдаун. Флаг снимается, когда агент отчитается
  о результате (`POST /api/v1/agents/update-status`). Неизвестный агент — **404**.

### Настройки

- `GET /api/admin/v1/settings?agent=<id>` — `settings` (строки
  хранилища) и `effective` (итоговая конфигурация области; без
  параметра — глобальная область). Допустимые ключи:
  `report_interval_seconds`, `auto_update`, `force_update` (флаг push-триггера;
  удобнее выставлять через `trigger-update`).
- `PUT /api/admin/v1/settings` — тело `{"key", "value", "agent"?}`;
  невалидный ключ или значение — **400**, неизвестный агент — **400**.
- `DELETE /api/admin/v1/settings?key=…&agent=…` — сброс к глобальной
  настройке/значению конфигурации; не найдено — **404**.

### API-ключи

- `GET /api/admin/v1/keys` — список (хеши никогда не возвращаются);
  каждый ключ содержит `expires_in_days` — число дней до истечения срока
  (пункт 4.4; `null` у бессрочных ключей, отрицательное — у уже истёкших).
- `POST /api/admin/v1/keys` — тело `{"role": "viewer|operator|admin",
  "label", "ttl_days"?}`; ответ **201** с сырым ключом (один раз) и
  `expires_at`. Неизвестная роль / нецелый `ttl_days` — **400**.
- `POST /api/admin/v1/keys/<key_id>/revoke` — отзыв; повторный — **404**.

### Сборки

- `POST /api/admin/v1/builds` — загрузка сборки по HTTP (направление
  6.4, фаза 2): `multipart/form-data`, поле `file` — zip-архив, поля
  `version` (обязательное), `notes`, `promote` (`"true"` — сразу назначить
  целевой). SHA256 и размер вычисляет сервер; дубликат версии — **400**,
  не-ZIP — **400**, тело больше лимита (64 МиБ) — **413**. Ответ
  `{"ok": true, "build": {...}}`.
- `POST /api/admin/v1/builds/<build_id>/promote` — назначить целевой;
  неизвестная сборка — **404**.
- `DELETE /api/admin/v1/builds/<build_id>` — удалить файл и запись;
  не найдена — **404**.

### Распределённое сканирование (пункт 5.1)

- `POST /api/admin/v1/scan-dispatch/assignments` — тело
  `{"subnet": "10.0.0.0/24", "agent_id": "...", "note": "..."}`:
  назначить сегмент агенту. Некорректный CIDR/пустое поле — **400**,
  неизвестный агент — **404**, отозванный агент или дубль активного
  сегмента — **409** (один сегмент не может быть назначен двум
  агентам одновременно; уникальный частичный индекс БД). Ответ
  `{"ok": true, "assignment": {id, subnet, agent_id, status,
  assigned_at, assigned_by, claimed_at, completed_at, note}}`;
  операция в журнале аудита (`scan_dispatch_assign`).
- `POST /api/admin/v1/scan-dispatch/assignments/<id>/revoke` —
  отозвать активное назначение: сегмент можно назначить другому
  агенту. Не найдено — **404**, уже завершено/отозвано — **409**;
  аудит `scan_dispatch_revoke`.
- Чтение статусов/прогресса — `GET /api/scan-dispatch` (роль
  viewer+; см. таблицу эндпоинтов): `{enabled, items, total,
  limit, offset}`, фильтры `status` (`assigned|completed|failed|
  revoked`), `agent_id`, `subnet`.

## Примеры curl

```bash
# Здоровье (без ключа)
curl -s http://127.0.0.1:8080/api/health

# Устройства с пагинацией и фильтром
curl -s 'http://127.0.0.1:8080/api/devices?status=occupied&limit=50&offset=0' \
  -H 'Authorization: Bearer nk_<ключ>'

# Поиск и сортировка
curl -s 'http://127.0.0.1:8080/api/devices?q=web&sort=-last_seen' \
  -H 'Authorization: Bearer nk_<ключ>'

# Агенты (фильтр по статусу)
curl -s 'http://127.0.0.1:8080/api/agents?status=online' \
  -H 'Authorization: Bearer nk_<ключ>'

# События по типу
curl -s 'http://127.0.0.1:8080/api/events?event_type=IP_CONFLICT&limit=20' \
  -H 'Authorization: Bearer nk_<ключ>'

# Журнал аудита (только admin)
curl -s 'http://127.0.0.1:8080/api/audit?limit=100' \
  -H 'Authorization: Bearer nk_<ключ_админа>'

# Экспорт XLSX (роль operator)
curl -s -OJ 'http://127.0.0.1:8080/api/export/devices?format=xlsx&status=occupied' \
  -H 'Authorization: Bearer nk_<ключ>'
```

## Служебные заголовки

На все ответы (`@app.after_request` в `app.py`) ставятся: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` для `/api/*` (`no-cache` для остального) и строгий **Content-Security-Policy** без `unsafe-inline` (инлайн-стили/скрипты дашборда разрешены одноразовым nonce; у API-ответов nonce нет). Также ставятся `Permissions-Policy` (геолокация/камера/микрофон/FLoC запрещены) и, только при TLS, `Strict-Transport-Security: max-age=31536000; includeSubDomains` (пункт 4.3).