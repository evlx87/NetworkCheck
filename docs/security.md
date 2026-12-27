# Модель безопасности NetworkCheck

Документ описывает модель безопасности сервера NetworkCheck **2.1.0**
по фактическому коду: `ncheck/server/auth.py`, `ncheck/server/ratelimit.py`,
`ncheck/server/app.py`, `ncheck/server/store.py`.

## Контуры аутентификации

На сервере два **независимых** контура аутентификации; они не
смешиваются:

| Контур | Что аутентифицирует | Носитель | Где проверяется |
|---|---|---|---|
| **API-ключи RBAC** (`nk_`) | людей/системы, читающих `/api/*` | заголовок `Authorization: Bearer nk_...` | `before_request` в `app.py` |
| **Токены агентов** (`enr_`/`agnt_`) | агентов инвентаризации | токен регистрации в теле enroll; `Authorization: Bearer agnt_...` для отчётов | `store.enroll_agent` / `store.authenticate_agent` |

Пути `/api/v1/agents/*` аутентифицируются только токенами агентов —
ключи RBAC к ним **не относятся** и не требуются. Публичен также
`/api/health` (и сама страница дашборда `/` — она публичная оболочка,
данные берёт из защищённых `/api/*`).

## API-ключи: выпуск, хранение, отзыв

- **Формат**: `nk_` + 32 случайных байта (`secrets.token_urlsafe`),
  `auth.API_KEY_PREFIX`.
- **Хранение**: в таблице `api_keys` — только **SHA-256-хеш** сырого
  ключа (`key_hash`); сырой ключ не сохраняется и показывается
  администратору **один раз** при выпуске.
- **Выпуск**: `ncheck-server key create --role <viewer|operator|admin>
  [--label МЕТКА] [--expires-days N]`. По умолчанию ключ бессрочный;
  `--expires-days N` записывает `expires_at`.
- **Проверка** (`auth.authenticate_api_key`): ключ считается
  недействительным (и запрос получает 401), если он пустой, неизвестен,
  **отозван** (`revoked_at`) или **истёк** (`expires_at`). Успешная
  проверка обновляет `last_used_at`.
- **Отзыв**: `ncheck-server key revoke <id>` — идемпотентен, повторный
  отзыв не дублирует запись аудита.
- **Список**: `ncheck-server key list` (без хешей; состояние
  активен/отозван, роль, метка, срок, последний вход).

## Матрица ролей (RBAC)

Роли упорядочены: `viewer` (1) < `operator` (2) < `admin` (3)
(`auth.ROLE_LEVELS`). Минимальная роль определяется префиксом пути
(`app.ROLE_BY_PATH_PREFIX`); для всех остальных защищённых `/api/*`
достаточно `viewer`:

| Путь | Минимальная роль |
|---|---|
| `/api/health` | не требуется (публичный) |
| `/api/v1/agents/*` | не требуется (контур токенов агентов) |
| `/api/overview`, `/api/devices`, `/api/agents`, `/api/scans`, `/api/events` | `viewer` |
| `/api/export/devices`, `/api/export/events` (CSV/JSON/XLSX) | `operator` |
| `/api/audit` | `admin` |

Отказ: без ключа (или с неизвестным/истёкшим/отозванным) — **401**;
с ключом недостаточной роли — **403**. Оба случая пишутся в журнал
аудита (`auth_failed`, `access_denied`).

## Токены агентов: срок жизни, ротация, отзыв

- **Токены регистрации** (`enr_`, таблица `agent_enrollment_tokens`):
  в БД только хеш; по умолчанию одноразовые (`max_uses = 1`) и
  живут 60 минут (`ncheck-server token create --expires-minutes`,
  `--max-uses`). Статусы: `active` / `expired` / `revoked`.
  Отзыв: `ncheck-server token revoke <id>`.
- **Постоянные токены** (`agnt_`, таблица `agents`): в БД только
  хеш. Срок жизни задаётся `server.agent_token_ttl_days` (0 —
  бессрочно); при регистрации вычисляется `token_expires_at`.
- **Ротация**: `ncheck-server agent rotate <agent_id>` — новый токен
  (`agnt_` + `token_urlsafe(32)`), показывается один раз, старый
  немедленно недействителен (хеш заменяется).
- **Отзыв агента**: `ncheck-server agent revoke <agent_id>` — токен
  перестанет приниматься; истёкший/отозванный токен на отчёт даёт 401
  с инструкцией повторной регистрации (агент останавливает цикл).

## Журнал аудита и retention

Таблица `audit_log` (`created_at`, `actor`, `action`, `details`, `ip`).
Записываются (по коду `auth.py`/`store.py`/`app.py`):

| Действие | Когда |
|---|---|
| `auth_failed` | неудачная аутентификация API-ключом |
| `access_denied` | ключ без нужной роли (403) |
| `api_key_created` / `api_key_revoked` | выпуск и отзыв API-ключей |
| `agent_enrolled` / `agent_enroll_denied` | регистрация агента и отказ |
| `enroll_token_revoked` | отзыв токена регистрации |
| `agent_token_rotated` / `agent_revoked` | ротация и отзыв агента |
| `export_devices` / `export_events` | выгрузки данных через `/api/export/*` |

- **Чтение**: `GET /api/audit` — только роль `admin` (пагинация,
  лимит на страницу до 1000).
- **Retention**: `server.audit_retention_days` (по умолчанию **90**;
  `0` — записи не удалять). Очистка (`auth.prune_audit`) выполняется
  **при старте приложения** (`create_app`), а не по таймеру.
- Ошибка записи аудита не роняет основной запрос (вызовы обёрнуты в
  try/except).

## Rate limiting

Скользящее окно по IP клиента (`ratelimit.SlidingWindowLimiter`,
внутрипроцессный, потокобезопасный через `threading.Lock`). Событие
фиксируется **только при разрешении** — отклонённые попытки не
продлевают блокировку. При превышении — **429** с заголовком
**`Retry-After`** (секунды до освобождения окна, не меньше 1).

| Лимитер | Эндпоинты | По умолчанию |
|---|---|---|
| `api_limiter` | все `/api/*` кроме `/api/health` (включая эндпоинты агентов), **до** аутентификации | `api_rate_limit_per_minute` = **300** за 60 с |
| `enroll_limiter` | только `POST /api/v1/agents/enroll` | `enroll_attempts` = **10** за `enroll_window_minutes` = **15** мин |

Оба лимитера включены при `server.rate_limit_enabled = true`
(по умолчанию). Лимиты считаются **в рамках процесса**: при нескольких
воркерах каждый считает сам (консервативно — см. остаточный риск R12
ниже).

## CSP и защитные заголовки

Все ответы получают (`app.security_headers`):

- `Content-Security-Policy`: `default-src 'self'`,
  `style-src 'self'`, `script-src 'self'`, `connect-src 'self'`,
  `img-src 'self' data:`, `frame-ancestors 'none'` — **без
  `unsafe-inline`**. Инлайн-`<style>`/`<script>` дашборда разрешены
  **одноразовым nonce**: при отдаче `/` генерируется
  `secrets.token_urlsafe(16)`, подставляется в placeholder шаблона и
  добавляется в CSP как `'nonce-...'`; у API-ответов nonce нет —
  только `'self'`.
- `X-Content-Type-Options: nosniff`;
- `X-Frame-Options: DENY`;
- `Referrer-Policy: no-referrer`;
- `Cache-Control: no-store` для `/api/*` (иначе `no-cache`).

Дополнительно: размер тела запроса ограничен 1 МБ
(`MAX_CONTENT_LENGTH`; превышение — 413), данные из сети
экранируются в HTML-отчётах, SQL-параметры и белый список полей
сортировки исключают инъекции через `sort`.

## Чек-лист хардации продакшена

- [ ] **`server.auth_required = true`** (по умолчанию). `false` —
      открытая модель, только в доверенной локальной сети.
- [ ] **`server.host = 127.0.0.1`**, если агенты и дашборд нужны только
      локально; `0.0.0.0` — только когда агенты подключаются из сети
      (и тогда закройте порт фаерволом, кроме доверенных подсетей).
- [ ] **HTTPS через reverse proxy** (рекомендация **вне кода**:
      сервер сам TLS не терминирует; `ncheck-server serve` принимает
      `--cert`/`--key` только для встроенного сервера отладки без
      waitress). Поставьте nginx/traefik перед `127.0.0.1:8080` и
      настройте сертификат; агентам тогда указывайте `https://...`
      (при собственном УЦ — `--ca-cert`).
- [ ] **Ограничение `CAP_NET_RAW`**: systemd-юнит выдаёт сервису
      только `CAP_NET_RAW` (`AmbientCapabilities` +
      `CapabilityBoundingSet`) наряду с `NoNewPrivileges`,
      `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` — raw-сокет
      нужен лишь для ARP/`nmap -sS`.
- [ ] **Не коммитить `config.toml`** с секретами (пароли SMTP,
      токены Telegram, webhook-URL): файл исключён в `.gitignore`;
      в репозитории есть только `config.toml.example`.
- [ ] Выдавать API-ключам **минимально достаточную роль** и срок
      жизни (`--expires-days`); отозвать неиспользуемые (`key list`
      показывает `last_used_at`).
- [ ] Задать `server.agent_token_ttl_days > 0` для периодической
      ротации токенов агентов; отслеживать `agent list`.
- [ ] Не отключать rate limiting без необходимости
      (`server.rate_limit_enabled`).
- [ ] Проверять журнал аудита (`/api/audit`, роль admin) и хранить
      его не меньше `audit_retention_days`.

## Остаточный риск R12: планировщик в процессе сервера

Фоновый сетевой скан (`NetworkScanScheduler`) — поток **в том же
процессе**, что и сервер (`ncheck/server/cli.py`, `scheduler.py`).
Частично решено: в проде используется waitress (один процесс), есть
`--no-scheduler` и graceful `stop()`. но при **нескольких воркерах
waitress** (или нескольких копиях сервиса) планировщик задублируется —
каждый процесс будет сканировать сеть сам. Полное закрытие — вынос
планировщика в отдельный сервис/cron; см. `UPDATE_PLAN.md` (таблица
рисков, R12, и §2.3 «Вынос планировщика»). Обход в рамках одного
хоста: держать один процесс `ncheck-server serve` (как в systemd-юните
и docker-compose) либо запускать сканы по внешнему cron
(`ncheck-server scan-once`) с `--no-scheduler` /
`auto_scan = false`.