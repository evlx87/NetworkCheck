# Changelog

Все значимые изменения проекта описаны в этом файле.
Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версионирование — [SemVer](https://semver.org/lang/ru/).

## [Unreleased]

### Added

- **Развитие веб-дашборда**:
  - вкладка «Аналитика»: динамика сканов (онлайн/offline/конфликты),
    распределение активов по статусу/ОС/производителю/типу, активность
    событий по дням и типам, распределение ОС агентов. Графики — чистый
    SVG, без внешних библиотек (строгий CSP сохранён). Живые данные —
    `/api/stats`, статический снимок — `NCHECK_EMBEDDED.stats`;
  - карточка устройства (клик по строке или «Детали» во вкладке «Активы»):
    текущие данные, история сканов, изменения с прошлого скана
    (IP/статус/имя/MAC/ОС), события устройства — `/api/devices/<id>`;
  - workflow событий: состояния `open`/`ack`/`resolved`
    (`POST /api/events/<id>/state`, роль operator, запись в журнал аудита),
    фильтр и колонка состояний во вкладке «События/алерты»;
  - вкладка «Активы»: группировка по статусу/подсети/производителю/ОС.
- **Дашборд: экспорт и журнал аудита**:
  - кнопки выгрузки CSV/XLSX/JSON во вкладках «Активы» и «События»
    (`/api/export/devices`, `/api/export/events`) с учётом текущих
    фильтров (поиск/статус/сортировка, тип события);
  - вкладка «Аудит»: журнал действий API (`/api/audit`, роль admin)
    с пагинацией; при недостаточной роли — понятное сообщение.
  В статическом снимке вкладка и кнопки скрыты (API не опрашивается).
- **Дашборд: управление токенами регистрации агентов**: вкладка
  «Токены регистрации» (`/api/tokens`, роль admin): список токенов
  с состояниями active/expired/revoked, выпуск с настройкой срока
  действия и лимита использований — сырой токен показывается один
  раз и копируется в буфер обмена, отзыв по кнопке. Выпуск и отзыв
  пишутся в журнал аудита без сырого токена;
  ``store.revoke_enrollment_token`` получил параметр ``actor``.
- **Дашборд: сравнение двух сканов**: во вкладке «История сканов»
  — выбор сканов A (старше) и B (новее) с кнопкой «Сравнить»:
  новые и исчезнувшие устройства, изменения статуса, имени, MAC
  и других полей (`/api/scans/compare`, роль viewer;
  неизвестный id — 404). В статическом снимке управление скрыто.
- **Дашборд: каналы уведомлений**: вкладка «Уведомления»
  (`/api/notifications`, роль operator): состояние каналов
  webhook / e-mail / Telegram без секретов (URL маскируется,
  токены и пароли не отдаются), статистика доставки из
  `notification_log`, ошибки валидации конфигурации и число
  ожидающих событий; кнопка «Проверить» отправляет тестовое
  сообщение через настроенный канал
  (`POST /api/notifications/test`, результат — в журнал аудита).
- **Дашборд: настраиваемый интервал автообновления**: в шапке —
  селектор «выкл / 15 с / 30 с / 60 с / 5 мин» вместо жёстких
  30 секунд; значение хранится в localStorage браузера, подпись
  в футере обновляется сразу.
- **Дашборд: блок формирования отчётов**: вкладка «Отчёты» —
  отчёт по выбранному скану в трёх форматах
  (`/api/reports/download?scan_id=<id>&format=html|xlsx|json`,
  роль operator): HTML-статический снимок дашборда, Excel со
  сводкой/сравнением/статистикой и JSON с изменениями;
  дополнительно — быстрые выгрузки текущей базы (активы и
  события, повторные `/api/export/*`). Каждая генерация
  пишется в журнал аудита. В `reports.py` добавлены
  bytes-строители отчётов (`build_html/excel/json_report_bytes`)
  — файловые записи CLI теперь используют их же.
- **`deploy/setup_ubuntu.sh --keep-network`**: повторный запуск для
  обновления сервера без аргумента сети — подсеть берётся из
  существующего `/etc/ncheck/config.toml`. Раздел «Обновление» в
  `docs/deployment.md` описан путь через отдельный клон репозитория
  (`/opt/ncheck` не содержит `.git/`).

### Fixed

- **Установка Windows-агента не упирается в политику выполнения PowerShell**:
  в портативную сборку `ncheck-agent-win64-*.zip` добавлена обёртка
  `install-task.cmd` — она сама запрашивает повышение прав (UAC) и
  регистрирует задачу планировщика через
  `powershell -NoProfile -ExecutionPolicy Bypass -File install-task.ps1`.
  Ранее на машинах с запрещённым политикой выполнением сценариев
  (по умолчанию `Restricted` в Windows 10) прямой запуск
  `.\install-task.ps1` давал ошибку «Невозможно загрузить файл, так как
  выполнение сценариев отключено в этой системе». Обновлены README
  дистрибутива и документация.

## [2.1.2] - 2026-12-27

### Added

- **Автономная сборка агента Windows в релизе**: workflow `Release` собирает
  на Windows-ранере портативный агент `ncheck-agent-win64-<версия>.zip`
  (PyInstaller onedir: `ncheck-agent.exe` + `_internal/` + `enroll.bat`,
  `run-agent.bat`, `install-task.ps1`, README) и прикрепляет его к GitHub
  Release — Python на целевой машине устанавливать не нужно. Сборка —
  `deploy/windows/build_agent.py` (работает и вручную), шаблоны —
  `deploy/windows/agent-dist/`; инструкции — `docs/deployment.md`,
  `docs/agents.md`.

## [2.1.1] - 2026-12-27

### Added

- **Вынос планировщика (R12)**: аренда в SQLite (`scheduler_leases`, серверная миграция v4, `ncheck/server/lease.py`) и автономный планировщик `ncheck-server scheduler [--once] [--interval N]` — отдельная служба/cron, исключающие дубли сканов при нескольких копиях сервера или планировщика.

- **Проектная документация `docs/`**: индекс и справочники по
  подсистемам — архитектура, модель данных, конфигурация, REST API,
  справочник CLI, отчёты, развёртывание, агенты, безопасность,
  разработка, диагностика проблем; ссылки добавлены в README.

### Changed

- **Рост покрытия (цель ≥70% достигнута и перевыполнена):** 176 → 806
  тестов, coverage `ncheck/` 58.1% → 99.1%. Раунд 1 (PR #20): наборы с
  моками OS-вызовов и сети (`agent/collector` 99.1%, `diagnose` 100%,
  `utils` 74.5%, `assets` 96.9%, `classifier` 100%, `server/scheduler`
  100%, `agent/cli` 97.4%) + фикс бага `_linux_cpu_model`. Раунд 2 закрыл
  оставшиеся пробелы: `enrichment.py` 92.8%, `agent/client.py` 99.2%,
  `inspect.py` 99.4%, `server/cli.py` 91.1%, `admin_cli.py` 97.9%,
  `discovery.py` 83.3%. Раунд 3 закрыл остаточные пробелы клиентского
  кода: `scanner.py`, `reports.py`, `state.py`, `utils.py`, `cli.py`,
  `agent_schema.py` и `db.py` — каждый до 100%. Раунд 4 закрыл серверный
  слой: `server/notifications.py`, `server/store.py`, `server/app.py`,
  `server/auth.py`, `server/ratelimit.py`, `server/scan_service.py`,
  `config.py`, `logging_config.py` и хвостовые строки шести модулей
  (`admin_cli`, `assets`, `agent/cli`, `agent/collector`, `discovery`,
  `server/cli`) — каждый до 100%.

### Fixed

- **Агент (collector):** `_linux_cpu_model` на x86-Linux возвращал
  `processor : 0` вместо модели CPU — однопроходный поиск по
  `/proc/cpuinfo` попадал на строку «processor» первой. Теперь приоритет
  у `model name`/`hardware`, `processor` — крайний резерв.
- **Миграция данных JSON→SQLite (`db.py`):** два бага, найденные
  тестами раунда 3: (1) бесконечная рекурсия `migrate_data_to_db →
  migrate_known_devices_to_db → init_db → migrate_data_to_db` —
  добавлен щит повторного входа; (2) `INSERT ... ON CONFLICT(subnet,
  started_at)` на таблице `scan_runs` без UNIQUE-констрейнта —
  миграция `scan_history.json` всегда падала; заменена на явную
  проверку дубликатов.
- **Уведомления (`notifications.py`, R27):** частичный сбой каналов
  теперь ретраится: событие выбирается для повтора, пока не доставлено
  по каждому настроенному каналу, а уже доставившие каналы
  пропускаются. Раньше любая запись в `notification_log` исключала
  событие целиком — например, при паре webhook+email сбой email не
  повторялся и уведомление терялось.

### Changed (R10)

- **R10 (конфигурация):** единственный источник дефолтов —
  `settings.DEFAULT_CONFIG`. `config.toml.example` и сниппет README
  генерируются скриптом `scripts/gen_config_example.py` (режим
  `--check` для CI); рассинхрон запрещён тестом
  `tests/test_config_sync.py`. Литеральные дефолты в коде убраны:
  `settings.get()` при отсутствии пути обращается к `DEFAULT_CONFIG`.

## [2.1.0] - 2026-12-26

Первый релиз после серии внутренних этапов 0–4 (см. UPDATE_PLAN.md
и историю слияний PR #1–#15).

### Added

- **Этап 0:** git-репозиторий, CI GitHub Actions (Linux Python 3.11/3.12/3.13
  + Windows 3.12), `--version` во всех трёх entrypoint, extras
  `[server]`/`[agent]`/`[dev]`, `deploy/setup_ubuntu.sh` (systemd-развёртывание
  на Ubuntu Server).
- **Этап 1:** ленивая конфигурация (`ncheck/settings.py`, фасад
  `ncheck/config.py`), единое логирование (`ncheck/logging_config.py`),
  SQLite как единственный источник истины (реестр/история из БД, миграция
  JSON), время в UTC (`ncheck/timeutil.py`, `ncheck db fix-time`),
  миграции схемы (`ncheck db upgrade`/`db status`, `schema_meta` для сервера),
  статусы-коды в БД/API с русской локализацией на уровне представления.
- **Этап 2:** конкурентный ARP (`limits.arp_workers`), батч-обогащение
  в одном event loop (`limits.enrich_max_concurrent`), O(1)-поиск устройств,
  фазовые тайминги в логе, бенчмарк `scripts/bench.py` (ARP 3.9×,
  обогащение 27.5×).
- **Этап 3:** пагинация/фильтры/сортировка API (`{items,total,limit,offset}`),
  единый веб-UI (вкладки Активы/История/События/Агенты, статический снимок
  из того же шаблона), уведомления (webhook/SMTP/Telegram, дедупликация),
  экспорт CSV/JSON/XLSX из API, мультиподсети (`scan.subnets`), IPv6
  (пассивное NDP/mDNS-обнаружение, отчёты).
- **Этап 4 (безопасность и эксплуатация):**
  - 4.1: аутентификация API ключами (`ncheck-server key create/list/revoke`),
    RBAC viewer/operator/admin, журнал аудита с retention;
  - 4.2: жизненный цикл токенов агентов — срок жизни
    (`server.agent_token_ttl_days`), ротация и отзыв
    (`ncheck-server agent list/rotate/revoke`), отзыв токенов регистрации
    (`ncheck-server token list/revoke`), rate limiting `/api/*` и enroll
    (429 + Retry-After), аудит регистраций;
  - 4.3: строгий CSP без `unsafe-inline` (одноразовый nonce для инлайн
    `<style>`/`<script>` дашборда);
  - 4.4: WSGI через waitress в проде, graceful-остановка планировщика;
  - 4.5: разделение зависимостей по ролям (ядро/`[server]`/`[agent]`),
    Dockerfile + docker-compose, служба Windows (WinSW), скрипт установки
    агента, release-workflow (wheel/sdist + GitHub Release по тегу `v*`),
    LICENSE (MIT), CHANGELOG.

### Changed

- Тесты: переход на pytest + coverage (`tests/` по подсистемам, 176 тестов),
  CI гоняет `pytest --cov` на всей матрице.
- Дашборд и API-контракт версионируются вместе с сервером (миграции схемы
  клиента `PRAGMA user_version` и сервера `schema_meta`).

### Fixed

- Тесты мультиподсетей на Windows: путь `tmp_path` в TOML через `as_posix()`
  (backslash-пути ломали `tomllib`).