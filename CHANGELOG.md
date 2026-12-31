# Changelog

Все значимые изменения проекта описаны в этом файле.
Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версионирование — [SemVer](https://semver.org/lang/ru/).

## [Unreleased]

### Added

- **Клиент-администратор: сводный дашборд «Обзор»** (план развития 5.4):
  первая вкладка с KPI-карточками с тех же эндпоинтов, что и веб-дашборд
  (`/api/overview`, `/api/health-stats`) — агенты по статусам,
  устройства, сканы и последний скан, истекающие API-ключи, целевая
  сборка агента, версия сервера и аптайм. Карточки с ключом вкладки
  переключают вкладку; автообновление и кнопка «Обновить»; при
  недоступном API карточки показывают «—» с сообщением об ошибке.
  Новые методы `ApiClient.overview()`/`ApiClient.health_stats()`,
  методы контроллера и чистая функция `overview_cards()`.
- **Синхронизация сборок агентов из репозитория** (план v2.4.x, п. 4.5):
  дополнительный источник `agent_builds` — GitHub Releases репозитория
  из секции `[agent-updates]` (`source_repo`, `token_env`): asset-ы
  агента `ncheck-agent-win64-*.zip` скачиваются, получают SHA256 и
  регистрируются в БД (дедупликация по версии; целевая сборка не
  меняется — promote остаётся ручной операцией). Новые: CLI
  `ncheck-server agent build sync`, API `POST
  /api/admin/v1/builds/sync` (роль admin), кнопка «Синхронизировать из
  репозитория» во вкладке «Сборки» клиент-администратора, фоновая
  синхронизация в `serve` (`auto_sync`, `interval_hours`, аренда
  `db-build-sync`). Тесты на мок-ответах GitHub API: регистрация,
  дедупликация, битый zip (запись не создаётся), ошибки токена/сети.

## [2.3.1] - 2026-12-31

### Fixed

- **Клиент-администратор: ImportError `QSettings` при запуске** (найден
  при установке v2.3.0 на Windows): `QSettings` импортировался из
  `PySide6.QtWidgets`, а в PySide6 он живёт в `QtCore` — упакованный
  exe падал на старте (`qt_app.py`). Импорт исправлен; добавлены
  регрессионный тест `test_qt_app_imports_qsettings_from_qtcore`
  (статическая проверка AST, срабатывает без PySide6) и шаг
  `Import check qt_app` в release-workflow (реальный импорт с
  установленным PySide6).

## [2.3.0] - 2026-12-31

### Added

- **Клиент-администратор: автономный .exe для Windows (релиз)**:
  job `windows-admin-gui` в release-Workflow — PyInstaller onedir
  (`--windowed`, GUI без консоли) из собранного колеса:
  `ncheck-admin-gui.exe` + `_internal/`, Python и PySide6 на целевой
  машине не нужны. При наличии Inno Setup дополнительно собирается
  инсталлятор `ncheck-admin-gui-setup-<версия>.exe` (Program Files,
  ярлык в меню Пуск и на рабочем столе, запуск после установки);
  артефакты (`*.zip`, `setup.exe`) публикуются в GitHub Release наряду
  с агентом. Скрипты: `deploy/windows/build_admin_gui.py` (по образцу
  `build_agent.py`), точка входа `deploy/windows/admin_gui_entry.py`,
  шаблон инсталлятора `deploy/windows/installer/networkcheck-admin-gui.iss`.
  `ncheck-admin-gui --version` — новая команда (работает и без Qt);
  release-workflow можно запускать вручную (`workflow_dispatch`) для
  проверки пайплайна на ветке — GitHub Release публикуется только
  по тегам `v*`. Тесты: контракт `--version`, компиляция deploy-скриптов,
  шаблоны инсталлятора.

### Changed

- **Документация актуализирована после закрытия плана v2.2.x**:
  `UPDATE_PLAN.md` очищен от выполненных пунктов — остались только
  актуальные задачи (тренд занятости подсетей, DHCP-фингерпринты 2.5)
  и правила работы; в README обновлены счётчики тестов/покрытия
  (1928 тестов, 98.5%), список возможностей и состояние плана;
  `docs/data-model.md` — серверная схема v10 и клиентская v9, хеш-цепочка
  аудита, таблицы `scheduler_leases`/`event_states`/`agent_settings`/
  `agent_builds`/`scan_assignments`/`device_ports`/`device_ssh_keys`;
  `docs/development.md` — job `security-audit`, nightly e2e-Workflow,
  счётчики тестов; `docs/reports.md` — сборка дашборда из `web-src/`,
  полный список вкладок, вход по сессии, экспорт free-ips;
  `docs/mutation-testing.md` и `docs/index.md` — актуальные цифры и
  описание.

### Security

- **mTLS для агентов (направление 4, п. 4.2)**: опциональный mutual
  TLS. Сервер: `server.ssl.client_ca_file` / `serve --client-ca` —
  клиентский ЦС для проверки сертификатов агентов;
  `server.ssl.require_client_cert` / `serve --require-client-cert` —
  строгий режим (`CERT_REQUIRED`; без клиентского ЦС сервер не
  стартует), с ЦС без require — переходный режим (`CERT_OPTIONAL`).
  TLS/mTLS терминирует встроенный сервер: waitress не поддерживает
  TLS — при старте с waitress печатается предупреждение, продакшен-
  вариант — reverse proxy с проверкой клиентских сертификатов (пример
  nginx: `docs/deployment.md`, раздел «mTLS для агентов»). Агент:
  `enroll --client-cert/--client-key` — пара проверяется до
  подключения, сохраняется в файл состояния и используется во всех
  запросах к серверу (enroll, конфигурация, отчёты, статус обновлений,
  скачивание сборок); `--ca-cert`/`--insecure` теперь действуют и на
  запросы обновлений. Покрытие: `tests/test_server_tls.py` (включая
  реальное TLS-рукопожатие; сертификаты генерирует `cryptography`,
  закреплённая в requirements.txt — openssl CLI не требуется),
  `tests/test_agent_mtls.py`.
- **Права на файл БД при старте сервера (направление 4, п. 4.5)**:
  при инициализации хранилища сервера (`ncheck-server`) на Unix
  (POSIX) файл `ncheck.db` (и его WAL-спутники `-wal`/`-shm`)
  получает права `0600` (чтение/запись только владельцем), а
  вновь созданный каталог БД — `0700`; при чрезмерно широких правах
  (биты группы/остальных) в журнал пишется предупреждение. Ошибки
  `chmod` не фатальны — только предупреждение в лог. На Windows
  POSIX-права не выставляются: логируется рекомендация ограничить
  доступ к файлу БД через ACL. Покрытие:
  `tests/test_db_file_perms.py`.
- **fpdf2 2.8.3 → 2.9.0 (направление 3, п. 3.6)**: закрывает
  CVE-2026-114609 и CVE-2026-114610 (исправлены в 2.8.8); тесты
  PDF/экспорт-отчётов (156) зелёные.

### Added

- **Интернационализация дашборда (направление 5, п. 5.6)**: русский и
  английский языки интерфейса дашборда без внешних фреймворков.
  Словарь UI `I18N` (ru/en) в `web-src/dashboard.js`, переключатель
  языка в шапке, выбор сохраняется в localStorage (`ncheck_lang`),
  язык по умолчанию — ru (как раньше). Статические подписи HTML
  помечены `data-i18n*`-атрибутами (русский текст остаётся значением
  по умолчанию), строки JS берутся из `t()`/`tPlural()` (плюрализация:
  ru one/few/many, en one/other). Статусы: коды в БД и API — контракт,
  не менялся; слой подписей — `DEVICE_STATUS_INFO`/`AGENT_STATUS_INFO`,
  русские подписи статусов устройств соответствуют `STATUS_RU`
  (`ncheck/config.py`). Сообщения сервера (ошибки API, Excel/PDF-отчёты)
  осознанно оставлены на русском. Сборка дашборда не менялась
  (артефакт пересобран тем же скриптом). Покрытие:
  `tests/test_dashboard_i18n.py` (парность ключей ru/en, плейсхолдеры,
  соответствие `STATUS_RU`, контракт фильтров-кодов, наличие
  переключателя).
- **Топология и локация (направление 5, п. 5.3)**: SNMP-опрос
  управляемых коммутаторов и привязка устройств к портам:
  - модуль `ncheck/topology.py`: опрос через системные `snmpwalk`/
    `snmpget` (без новых зависимостей): ifTable (ifDescr/ifName/
    ifAlias) + FDB-таблица моста (BRIDGE-MIB `dot1dTpFdbTable` +
    `dot1dBasePortIfIndex`); MAC-адреса коммутатора сопоставляются с
    реестром (`mac_addresses`/`primary_mac`); смена привязки
    фиксируется событием `UPLINK_CHANGED` (дедупликация —
    стандартная);
  - клиентская схема v9 (аддитивно, поверх v8 — месячных агрегатов
    (retention)): таблицы `topology_switches`, `switch_ports`,
    `device_uplinks` и колонки локации `building`/`rack` в `assets`;
  - CLI: `ncheck topology poll [--switch IP]...`, `ncheck topology
    list`, `ncheck topology show <target>`; `assets edit` дополнен
    флагами `--building`/`--rack`;
  - API (роль viewer, контракт `{items,total,limit,offset}`):
    `GET /api/topology/switches`, `GET /api/topology/uplinks
    ?switch_ip=`; карточка устройства (`GET /api/devices/<id>`)
    дополнена блоком `uplink`, список устройств — полями
    `building`/`rack`/`room` и `uplink_switch`/`uplink_port`;
    дашборд: секция «Привязка к коммутатору» в карточке устройства
    и здание/стойка в списке активов;
  - конфигурация `[topology]` (`enabled` — по умолчанию `false`,
    `switches`, `communities`, `timeout`): при `enabled = true`
    серверный скан (serve/scheduler) опрашивает коммутаторы после
    каждого запуска; ручной `ncheck topology poll` от флага не
    зависит;
  - покрытие: `tests/test_topology.py` (разбор SNMP-ответов на
    моках, маппинг MAC → порт, миграция v8 → v9 с идемпотентным
    повтором, CLI, API, интеграция с серверным сканом).
- **Мутационное тестирование критичных модулей (направление 5,
  п. 5.5)**: `mutmut` 3.x в dev-зависимостях; конфигурация
  `[tool.mutmut]` в `pyproject.toml` (мутации ограничены
  `ncheck/server/store.py`, `ncheck/server/auth.py`, `ncheck/freeips.py`,
  отчёты и кэш — в `mutmut-results/`, добавлен в `.gitignore`); скрипт
  `scripts/run_mutmut.sh` с лимитом времени `TIME_BUDGET` и smoke-режимом;
  документация `docs/mutation-testing.md` (зачем, как запустить, как
  читать отчёт, периодичность — перед релизами); Smoke-прогон
  `server/auth.py`: 362 мутанта, 255 убито (70.4%), 107 выживших — строки/аргументы логов и эквивалентные мутации; реальные пробелы (нестрочевой ключ, граница истечения ключа, пагинация/валидация `query_audit`, записи аудита и метки при выпуске/отзыве ключей, границы `prune_audit`, контракт `record_audit`) закрыты 13 тестами `tests/test_auth_mutants.py`.
- **Распределённое сканирование агентами (пункт 5.1 плана
  развития)**: сервер назначает подсети (CIDR) enrolled-агентам,
  агенты сканируют свои сегменты (в т.ч. за NAT) и отправляют
  результаты на центральный сервер — масштабирование сканирования
  за пределы одной машины. Серверная очередь назначений
  (таблица `scan_assignments`, серверная миграция v10): один
  активный сегмент не может быть назначен двум агентам
  (уникальный частичный индекс), заявка сегмента живёт
  `scan_dispatch.claim_ttl_seconds` и при пропаже агента
  возвращается в очередь. Управление назначениями —
  `ncheck-server scan-dispatch assign/revoke/list` и админский API
  `POST /api/admin/v1/scan-dispatch/assignments[/<id>/revoke]`
  (роль admin, журнал аудита); статусы/прогресс —
  `GET /api/scan-dispatch` (роль viewer+). Контур агентов:
  `GET /api/v1/agents/scan-tasks` и
  `POST /api/v1/agents/scan-results` (Bearer-токен агента);
  цикл `ncheck-agent run` забирает задачи автоматически, ручной
  один проход — `ncheck-agent scan`. Результаты сохраняются как
  скан-снимки с пометкой источника (`scan_runs.mode = 'agent_scan'`,
  `scan_runs.source_agent_id`), устройства — общим реестром (без
  дублей); повторный отчёт по завершённому назначению отклоняется
  (409). Функция выключена по умолчанию (`[scan_dispatch]`
  `enabled = false`). Покрытие: `tests/test_scan_dispatch.py`.
- **Retention/rollup — месячные агрегаты и сжатие `scan_devices`
  (направление 3, п. 3.4)**: новая таблица `monthly_stats`
  (клиентская миграция v8) — месячные агрегаты истории сети:
  online% (доля устройств «в сети» по месяцам), число сканов,
  число замеченных устройств и число событий. Роллап идемпотентен
  (пересчёт/добор месяцев). Сжатие удаляет старые строки
  `scan_devices` по политике `retention.scan_devices_keep_months`
  (по умолчанию 0 — не удалять; `retention.enabled = false` —
  периодическая задача выключена): перед удалением агрегаты за
  удаляемые месяцы пересчитываются и сохраняются, поэтому тренды не
  теряются, а лента `scan_runs` остаётся нетронутой. Секция
  `[retention]` (`enabled`, `rollup`, `scan_devices_keep_months`,
  `interval_hours`); фоновая задача сервера `RetentionScheduler`
  (аренда `db-retention` исключает дубли между процессами);
  CLI `ncheck db retention` (`--list`, `--rollup [--from-month]`,
  `--keep-months`, `--dry-run`); API `GET /api/monthly-stats`
  (роль viewer, пагинация `{items, total, limit, offset}`, фильтры
  `from_month`/`to_month`). Покрытие: `tests/test_retention.py`.
- **Серверная сессия дашборда (направление 4, п. 4.8)**: вход по
  API-ключу (`POST /api/login`) — сервер проверяет ключ RBAC-механикой
  и создаёт внутрипроцессную сессию; браузер получает только httpOnly
  cookie `ncheck_session` (SameSite=Lax, Secure при TLS, TTL —
  `server.session_ttl_hours`, по умолчанию 12 ч, продление по
  активности). Ключ больше не хранится в localStorage браузера: на
  дашборде форма входа, индикатор «вошли как …» и кнопка «Выйти»
  (`POST /api/logout`, `GET /api/session`). Защищённые `/api/*`
  принимают и заголовочный ключ (обратная совместимость для
  API-клиентов), и cookie-сессию; отзыв/истечение ключа немедленно
  делает сессию недействительной. Защита от подбора на `/api/login`:
  более 10 неудач на IP за 15 мин — 429 с `Retry-After`; действия
  аудита `login`/`login_failed`/`logout`. Покрытие:
  `tests/test_dashboard_session.py`.
- **Предложения дедупликации записей реестра (направление 2,
  п. 2.8)**: подсказка «возможно, это одно устройство» при пересечении
  портов/hostname/ssh-key у нескольких записей реестра:
  - модуль `ncheck/dedup.py`: чистая функция
    `find_dedup_suggestions(devices)` — группы записей реестра
    (hostname, MAC, IP, открытые порты, SSH host keys), похожие на одно
    устройство; сигналы `ssh_key_match`/`mac_match`/`hostname_match`/
    `port_overlap`, уверенность high/medium, человекочитаемые причины;
    DHCP учтён (IP сигналом не является), один общий порт — не сигнал
    (ложных срабатываний не даём);
  - эндпоинт `GET /api/dedup-suggestions` (роль viewer и выше) с
    пагинацией в контракте `{items,total,limit,offset}`;
  - тесты: `tests/test_dedup.py` (юнит-тесты модуля + интеграционный
    тест эндпоинта).
- **SBOM (CycloneDX) в релизе (направление 4, п. 4.6)**:
  release-workflow генерирует CycloneDX JSON (`cyclonedx-bom==9.0.2`,
  `cyclonedx-py environment` по `pyproject.toml`; корневой компонент —
  проект `ncheck`, версия — из имени собранного колеса) и прикрепляет
  `ncheck-<версия>-sbom.cdx.json` к GitHub Release наряду с колесом,
  sdist и автономным агентом Windows.
- **Nightly smoke e2e (направление 3, п. 3.1)**: сквозная цепочка на
  реальном окружении — `scripts/e2e_nightly.py`: изолированный
  временный каталог/БД, `init-db` → API-ключ → `serve` (waitress,
  loopback) → `enroll` агента с одобрением заявки через admin-API →
  разовый отчёт агента (`run --once`) → проверки через API с ключом
  (`/api/agents`, `/api/devices`, `/api/scans`) → реальный скан
  `ncheck --no-save` по безопасному сегменту 127.0.0.0/30 →
  `scan-once` с записью снимка в БД → graceful stop; при сбое —
  ненулевой код возврата, дамп логов и сохранение рабочего каталога.
  Workflow `.github/workflows/nightly.yml` (cron 03:17 UTC +
  workflow_dispatch, ubuntu-latest, артефакт логов при failure);
  юнит-тесты хелперов — `tests/test_e2e_nightly.py`.
- **Планировщик backup БД (направление 3, п. 3.3)**: модуль
  `ncheck/backup.py` — резервная копия SQLite через backup API в
  `<каталог БД>/backups/ncheck-<UTC-timestamp>.db` с проверкой
  `PRAGMA integrity_check` до и после копии (при проблеме исходной
  базы копия не создаётся, неудачная копия удаляется) и ротацией
  `keep` последних копий; новая секция конфигурации `[backup]`
  (`enabled`, `interval_hours`, `keep`, `dir`, `integrity_check`);
  `BackupScheduler` в `ncheck/server/scheduler.py` — периодическое
  копирование вместе с сервером (аренда `db-backup` исключает дубли
  при нескольких процессах); команда `ncheck db backup` (ручной запуск
  и `--list`/`--keep`/`--dir`, подходит для cron); тесты
  `tests/test_backup.py`.
- **Метрики Prometheus и виджет «Здоровье сервера» (направление 3,
  п. 3.2)**: модуль `ncheck/metrics.py` — потокобезопасные
  счётчики/гистограммы в памяти, рендер формата Prometheus text
  exposition 0.0.4 вручную (без внешних зависимостей); публичный
  эндпоинт `GET /metrics` (решение по аутентификации задокументировано
  в `docs/api.md` и `docs/deployment.md`: метрики — агрегированные
  счётчики без IP, имён хостов и ключей); инструментированы длительность
  и результаты сканов (`ncheck_scan_duration_seconds`,
  `ncheck_scans_total`), ошибки обогащения
  (`ncheck_enrichment_errors_total`), доставки уведомлений
  (`ncheck_notification_delivery_total`), события аренды планировщика
  (`ncheck_agent_lease_events_total`), аптайм (`ncheck_uptime_seconds`)
  и число устройств (`ncheck_devices_total`); `GET /api/health-stats`
  (ключ, viewer) — JSON-сводка для KPI-виджета «Здоровье сервера» на
  дашборде. Покрытие: `tests/test_metrics.py`.
- **Хеш-цепочка журнала аудита (направление 4, п. 4.1)**: записи
  `audit_log` хранат `prev_hash` (хеш предыдущей записи, genesis-
  константа у первой) и `hash` — SHA256 канонического представления
  записи (поля `created_at, actor, action, details, ip` через
  `\x1f`, `ncheck/audit_chain.py`); серверная миграция схемы v9 с
  бэкфилдом старых записей; CLI `ncheck-server audit verify-chain`
  детектирует подмену полей записи, удаление записей из середины/
  начала и подмену `prev_hash` (exit code 1 при нарушениях);
  retention-очистка (`prune_audit`) перякоривает цепочку;
  `tests/test_audit_chain.py`.
- **Жизненный цикл активов (направление 5, п. 5.4)**: миграция
  клиентской схемы v7 добавляет в `assets` цену закупки
  (`purchase_price`, REAL), окончание гарантии (`warranty_until`)
  и причину списания (`decommission_reason`); дата закупки
  (`purchase_date`) и дата списания (`writeoff_date`) уже были в
  схеме и не дублируются. Поля валидируются при редактировании
  (`ncheck assets edit`): даты — ISO `YYYY-MM-DD`, цена закупки —
  конечное неотрицательное число; при ошибке команда завершается
  с кодом 1. Инвентаризационный отчёт «куплено/списано за период»
  с включительными границами периода: `GET /api/assets/inventory`
  (контракт `{items,total,limit,offset}`, роль viewer) и команда
  `ncheck assets inventory --kind purchased|decommissioned
  --from --to`. Покрытие: `tests/test_asset_lifecycle.py`.
- **Индикатор полноты карточки устройств (направление 2, п. 2.7)**:
  модуль `ncheck/completeness.py` — 12 полей карточки с источником
  заполнения (сканер/агент/вручную); `completeness` (X из 12, пробелы
  и признаки по полям) в списках `/api/devices` и карточке
  `/api/devices/<id>`; отчёт «пробелы обогащения» по сети
  `GET /api/enrichment-gaps` (фильтр `status`); вкладка дашборда
  «Обогащение» (полосы заполненности по полям + таблица худших по
  полноте) и строка «Заполнено карточки» в карточке устройства;
  `tests/test_enrichment.py` (юнит-тесты + контракты API).
- **Предупреждение об истечении API-ключей (направление 4, п. 4.4)**:
  событие `API_KEY_EXPIRING` для активных ключей с TTL, истекающих в
  течение 7 дней (`API_KEY_EXPIRY_WARN_DAYS`): проверка при старте
  сервера и в каждом цикле фонового скана, дедупликация — одно
  уведомление на ключ в сутки
  (`notifications.dedup_window_hours`); в уведомлении только метка и
  срок ключа, без сырого токена. `GET /api/admin/v1/keys` дополнен полем
  `expires_in_days` (`null` у бессрочных ключей), `/api/overview` —
  блоком `api_keys`, на дашборде — баннер «N ключей истекают в
  ближайшие 7 дней».
- **Фаззинг-тесты парсеров IP/MAC/CIDR и payload'ов агента
  (направление 3, п. 3.5)**: `tests/test_fuzz.py` на hypothesis —
  произвольные строки/байты и JSON-структуры подаются в валидаторы
  (`store._valid_ipv4`, `collector._normalize_mac`, `db._normalize_macs`,
  регулярки `assets`, `freeips.ReservedRanges.parse`,
  `utils.check_subnet_matches`, `settings.get_scan_subnets`,
  `updater.parse_version`, `agent_schema.validate_report_payload`) и в
  endpoint `/api/v1/agents/report`: мусор не роняет сканер/сервер и не
  принимается за валидный ввод (accepted-значения перепроверяются
  каноническим парсером; сервер отвечает только 200/400, никогда 500).
  Покрыты граничные случаи: `0.0.0.0`, `255.255.255.255`,
  `::ffff:1.2.3.4`, MAC с разными разделителями и регистром. Бюджет —
  200 примеров на тест, `hypothesis==6.179.0` в dev-зависимостях.

- **Пайплайн безопасности зависимостей (направление 3, п. 3.6)**:
  job `security-audit` в CI (`pip-audit==2.10.1` в dev-зависимостях,
  аудит установленного окружения по базе OSV; единственное исключение
  — GHSA-rr9w-vmjp-9cg9, pillow ImageMath, исправление не выпущено)
  и `.github/dependabot.yml` — еженедельные PR-обновления закреплённых
  версий (`requirements.txt`, `pyproject.toml`) и GitHub Actions;
  раздел в `docs/security.md`.
- **Политика безопасности: процесс patch-release (направление 4,
  п. 4.7)**: таблица поддерживаемых версий (`2.2.x` — поддерживается,
  `2.1.x` — только критические исправления, `< 2.1` — не
  поддерживаются) и пошаговый процесс выпуска security-исправлений
  (триаж → приватный фикс → patch-релиз от тега → GitHub Release +
  advisory → уведомление в CHANGELOG); `SECURITY.md` дополнен.
- **Полный набор защитных заголовков (направление 4, п. 4.3)**:
  `Permissions-Policy: geolocation=(), camera=(), microphone=(),
  interest-cohort=()` на все ответы и
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`
  только при TLS-соединении (по HTTP HSTS браузерами игнорируется);
  проверки в `tests/test_api.py`.
- **Расширения агентского инвентаря (направление 2, п. 2.6)**:
  - `listening_ports` — порты прослушивания на хосте агента
    (`{port, protocol}`; Linux: `/proc/net/{tcp,tcp6,udp,udp6}` без
    субпроцессов, Windows: `Get-NetTCPConnection`/`Get-NetUDPEndpoint`
    с резервом на `netstat -ano`; до 256 записей, дедупликация);
  - `windows_updates` — установленные обновления Windows
    (`Get-HotFix`: `{hotfix_id, installed_on, description}`, до 100);
  - `virtualization` — детект виртуализации `{is_vm, platform,
    evidence}`: строки DMI/CIM (VMware, VirtualBox, QEMU, Xen,
    Hyper-V, KVM), флаг `hypervisor` в `/proc/cpuinfo`, MAC-OUI
    известных платформ; при отсутствии признаков — честное
    «не определено» (`is_vm=false`);
  - `logged_in_users` — залогиненные пользователи (Linux: `who`
    с резервом `users`; Windows: разбор `qwinsta`; до 64 имён);
  - валидация схемы: новые поля необязательны (совместимость со
    старыми агентами), но проверяются при наличии
    (`agent_schema.py`); расширение инвентаря доступно через API
    агентов (`latest_inventory_json`);
  - тесты: `tests/test_agent_inventory_ext.py` (49 тестов: все
    OS-вызовы изолированы моками; покрытие `collector.py` — 100%).
- **SSH host keys как отпечаток устройств (направление 2, п. 2.4)**:
  - зонд `grab_ssh_host_key`: минимальное рукопожатие SSH-2.0 (IDENT +
    KEXINIT + обмен ключами; curve25519-sha256 через cryptography или
    fallback diffie-hellman-group14-sha256 на чистой арифметике)
    без аутентификации сервера; отпечаток в формате `ssh-keygen -lf`;
  - скан сохраняет наблюдения host-key (SSH-порты 22/2222) в таблицу
    `device_ssh_keys` (схема v6); смена отпечатка — событие
    `SSH_KEY_CHANGED` (дефолтный тип уведомлений, дедупликация по
    `notifications.dedup_window_hours`);
  - карточка устройства (`/api/devices/<id>`) содержит массив
    `ssh_keys`; SSH-баннеры попадают в Excel-отчёты
    (`format_banners_for_excel`);
  - тесты: фейковый SSH-сервер (оба kex-пути, тихие отказы),
    хранилище, события снимка, карточка, дефолты уведомлений.
- **Клиент-администратор, фаза 2 — GUI (направление 6.4, PR-D)**:
  - вкладки «Отчёты» (история сканов, скачивание отчёта
    html/xlsx/json/pdf в файл) и «События» (журнал с фильтром по типу);
  - вкладка «Сборки»: загрузка сборки по HTTP из файлового диалога
    (версия, заметки, немедленный promote) — вместо CLI-пути;
  - вкладка «Агенты»: кнопка «Обновить сейчас» — push-триггер
    (`force_update`) с подтверждением;
  - исправление: контроллер читал сборки из поля `builds` вместо
    `items` (вкладка «Сборки» показывала пустой список); заглушка
    тестов приведена к настоящему контракту `/api/v1/agent-builds`;
  - тесты: новые методы контроллера (триггер, загрузка, отчёты/события/
    сканы, валидация формата и идентификаторов).
- **Клиент-администратор, фаза 2: загрузка сборок по HTTP, push-триггер
  обновлений (направление 6.4, PR-C)**:
  - `POST /api/admin/v1/builds` — загрузка сборки агента по HTTP (`multipart/form-data`: файл, версия, заметки, немедленный promote);
    SHA256 и размер вычисляет сервер; предел тела запроса поднят до 64 МиБ;
  - `POST /api/admin/v1/agents/<agent_id>/trigger-update` — push-триггер:
    агентская настройка `force_update`; агент подхватывает её при следующем
    опросе конфигурации и готовит обновление, минуя сравнение версий и
    кулдаун; флаг израсходуется отчётом агента о результате (`POST
    /api/v1/agents/update-status`);
  - агент (`ncheck/agent/updater.py`): `plan_update(force=True)` — принудительная
    подготовка обновления даже при выключенном `auto_update` и равных
    версиях (проверки блока build, SHA256 и pending сохранены);
  - `ncheck.apiclient.ApiClient`: методы `upload_build`, `trigger_agent_update`,
    `list_events`, `list_scans`, `download_report` (данные + имя файла из
    Content-Disposition);
  - тесты: контракты и RBAC новых маршрутов, цепочка триггер → конфигурация
    агента → отчёт о результате, multipart-загрузка с ошибками, force в
    плане обновления, клиентские методы через адаптер test_client.
- **Клиент-администратор — GUI поверх управленческого API
  (направление 6.4, PR-B, MVP)**:
  - пакет `ncheck/admin_gui/`: безголовый контроллер `AdminController`
    (проверка ввода, форматирование данных для таблиц — тестируется в CI
    без дисплея) и оболочка PySide6 (`qt_app.py`, точка входа `ui_qt.py`);
  - вкладки MVP: заявки на регистрацию (одобрение/отклонение), агенты
    (ротация/отзыв токенов, интервал отчётов), API-ключи (выпуск/отзыв;
    ключ показывается один раз), сборки (promote/delete), настройки
    области (глобальные и по агенту) с эффективной конфигурацией;
    автообновление вкладки каждые 30 с, ошибки — в строке состояния;
  - точка входа `ncheck-admin-gui`, extra-зависимость `ncheck[gui]`
    (PySide6 ≥ 6.6, < 7): при отсутствии Qt печатается подсказка
    установки; подключение запоминается в QSettings, приоритет —
    аргументы → `NCHECK_SERVER_URL` / `NCHECK_ADMIN_KEY` → настройки;
  - тесты `tests/test_admin_gui.py`: контроллер через заглушку
    `ApiClient`, приоритеты разбора подключения, компиляция GUI-модулей;
    Qt-оболочка исключена из измерения покрытия (не исполняется в CI).
- **Управленческий API по HTTP и переиспользуемый клиент
  (направление 6.4, PR-A)**:
  - эндпоинты `/api/admin/v1/*` (роль **admin**, журнал аудита):
    одобрение/отклонение заявок на регистрацию агентов, ротация и
    отзыв токенов агентов, настройки области (интервал отчётов,
    автообновление), выпуск/список/отзыв API-ключей, назначение
    целевой и удаление сборок — HTTP-зеркала операций CLI
    `ncheck-server`;
  - модуль `ncheck/apiclient.py`: класс `ApiClient` — переиспользуемый
    клиент управленческого API для GUI-клиентов и скриптов
    автоматизации (единый контракт ошибок `ApiClientError`);
  - тесты: `tests/test_admin_api.py` (матрица RBAC, контракты всех
    маршрутов, сквозная связка клиент ↔ сервер через адаптер);
    покрытие `ncheck/apiclient.py` — 100%.
- **Раздельные порты сервера (изоляция контура агентов)**:
  - настройка `server.agents_port` (по умолчанию 0 — выключено,
    поведение прежнее): при включении `serve` поднимает второй
    слушатель только для эндпоинтов агентов (`/api/v1/agents/*`;
    WSGI-фильтр `make_agents_only_app` в `ncheck/server/app.py`, вне
    агентского префикса — 404 JSON); переопределение — флаг
    `serve --agents-port N` и окружение `NCHECK_SERVER_AGENTS_PORT`;
  - дружелюбная диагностика занятых портов до старта сервера
    (`_check_port_free` в `ncheck/server/cli.py`) вместо неразбираемого
    traceback при занятом порту;
  - документация: таблица `[server]` и переменная окружения в
    `docs/configuration.md`, подраздел в `docs/deployment.md`, заметка
    в `docs/api.md`; `config.toml.example` и сниппет README
    перегенерированы через `scripts/gen_config_example.py`.
- **Обновления агентов с сервера (направление 6.3, pull-модель)**:
  - сервер: таблица `agent_builds` (серверная схема v8) — сборки агента
    (zip + SHA256) хранятся в каталоге `agent-builds/` рядом с БД;
    управление — CLI `ncheck-server agent build upload/list/promote/
    delete/current`; журнал аудита (`agent_build_upload/promote/delete`);
  - эндпоинты агента: `GET /api/v1/agents/config` дополнен полями
    `build` (целевая сборка: версия/sha256/размер/ссылка на скачивание)
    и `auto_update` (настройка `auto_update`, глобально или по агенту,
    по умолчанию true); `GET /api/v1/agents/builds/download` — выдача
    целевого zip (404 — не назначена, 410 — файл отсутствует);
    `POST /api/v1/agents/update-status` — отчёт агента о результате
    обновления; `GET /api/v1/agent-builds` — список сборок (API-ключ);
  - агент: каждый цикл проверяет целевую сборку — при версии новее
    локальной и включённом `auto_update` скачивает архив, сверяет
    SHA256 и размер, распаковывает в `updates/pending/<версия>/`
    (защита от zip-slip); подмену файлов остановленной службы Windows
    выполняет helper PowerShell (остановка службы → перенос каталога
    установки в `updates/previous/` для отката → копирование новой
    сборки → запуск службы, при сбое копия возвращается); результат
    отправляется на сервер в следующем цикле; повтор той же версии —
    не чаще часа; вне службы Windows сообщается только о наличии
    обновления;
  - диагностика и откат: `ncheck-agent update check/status/rollback`
    (откат восстанавливает последнюю копию из `updates/previous/`);
  - HTTP-загрузка сборок и push-триггеры клиента-администратора —
    направление 6.4.
- **Server-driven конфигурация агентов (направление 6.2)**:
  - сервер: таблица `agent_settings` (серверная схема v7) — глобальные
    настройки и переопределения по агенту; команда
    `ncheck-server agent config show/set/reset/list` (`--agent <id>`);
    журнал аудита (`agent_setting_set/unset`);
  - эндпоинт агента `GET /api/v1/agents/config` (Bearer-токен `agnt_`):
    актуальная конфигурация (`report_interval_seconds`). Приоритет:
    настройка агента > глобальная настройка >
    `server.agent_report_interval_seconds` (по умолчанию 300 с);
  - агент: каждый цикл `ncheck-agent run` запрашивает конфигурацию у
    сервера и применяет интервал отчётов на лету (границы 10–86400 с —
    общая константа `ncheck/agent_schema.py`). Ошибки конфигурации
    (недоступность сервера, некорректное значение) цикл не рвут:
    действует последний известный интервал; `--interval` — только
    начальное значение.
- **Агент — служба Windows (направление 6.1)**:
  - сборка агента включает WinSW (`ncheck-agent-service.exe` + конфигурация
    службы «NetworkCheck Agent»): фоновый режим, автозапуск при включении
    компьютера, перезапуск при сбое; `install-service.cmd`/`.ps1` — установка
    службы (легаси-задача Планировщика удаляется автоматически);
  - файл состояния агента и логи службы — `C:\ProgramData\NetworkCheck\`
    (общие для enroll.bat, run-agent.bat и службы; старое состояние из
    `%APPDATA%\NetworkCheck` переносится автоматически);
  - инсталлятор (.iss) ставит службу вместо задачи автозапуска; при удалении
    служба останавливается и удаляется;
  - сборка: WinSW v2.12.0 (self-contained x64) скачивается автоматически с
    проверкой SHA-256; офлайн-сборка — `build_agent.py --winsw <путь>`.
- **Аудит документации API (направление 5, п. 5.2)**: подтверждено, что
  сервер (Flask) не поднимает дефолтные `/docs`, `/redoc` и
  `/openapi.json` — схема API не публикуется ни в одном режиме;
  решение задокументировано в `docs/api.md` (раздел «Документация API
  (OpenAPI)»), поведение закреплено регрессионными тестами
  `tests/test_api.py`.

### Fixed

- **Парсеры не падают на unicode-цифрах (найдено фаззингом, п. 3.5)**:
  `updater.parse_version`, `store._ip_sort_key` и `assets.find_device`
  опирались на `str.isdigit()`, который истинен и для «²»/«１», а `int()`
  принимает только ASCII-цифры — на таких значениях поднимался
  `ValueError`. Теперь требуется ещё и `str.isascii()`; регрессионные
  тесты — в `tests/test_fuzz.py`.

## [2.2.1] - 2026-12-30

### Added

- **Регистрация агентов через заявку с одобрением на сервере**:
  - агент (`ncheck-agent enroll`) генерирует `request_id` (UUID),
    передаёт имя компьютера и ОС и опрашивает состояние заявки до
    решения администратора (`--wait`/`--interval`);
  - сервер: эндпоинты `POST /api/v1/agents/enroll` (создание заявки) и
    `GET /api/v1/agents/enroll/<request_id>` (опрос; после одобрения
    выдаёт постоянный токен агента ровно один раз); CLI
    `ncheck-server agent pending/approve/reject`; журнал аудита
    (`enroll_request_created/approved/rejected`);
  - срок действия заявки — `server.enroll_request_ttl_hours`
    (по умолчанию 24 часа), просроченные заявки удаляются; попытки
    создания заявок ограничены существующим rate limit'ом регистрации.

### Changed

- Повторная регистрация при отозванном/истёкшем токена агента:
  вместо выпуска нового токена регистрации — `ncheck-agent enroll
  --force` и одобрение заявки администратором (сообщения 401 и
  инструкция цикла агента обновлены).

### Removed

- Механизм токенов регистрации (`enr_`): команды
  `ncheck-server token create/list/revoke`, REST `/api/tokens`,
  вкладка «Токены регистрации» дашборда, опция `--token` и переменная
  `NCHECK_ENROLL_TOKEN` у `ncheck-agent enroll`. Таблица
  `agent_enrollment_tokens` сохранена в схемах как legacy.

### Fixed

- Кракозябры в окне регистрации Windows-агента: `enroll.bat` и
  `run-agent.bat` переключают кодовую страницу консоли в UTF-8
  (`chcp 65001`); мастер установки спрашивает IP-адрес и порт сервера
  (порт по умолчанию 8080).

## [2.2.0] - 2026-12-30

### Added

- **Режим «только API» для сервера** (выбор дашборда при установке):
  - настройка `server.dashboard_enabled` (по умолчанию `true`),
    переменная окружения `NCHECK_SERVER_DASHBOARD` и флаг
    `ncheck-server serve --no-dashboard`: при отключении страницы
    «/» и favicon отвечают 404, API работает как прежде — меньше
    поверхность атаки для минимальных инсталляций;
  - опция `--no-dashboard` установщика `deploy/setup_ubuntu.sh`
    (ключ в config.toml + флаг в systemd-юните);
  - подсказка в `docker-compose.yml`;
- **Инсталлятор Windows-клиента (Inno Setup)**: workflow Release
  дополнительно собирает `ncheck-agent-setup-<версия>.exe` — UAC,
  установка в Program Files, регистрация задачи автозапуска
  (SYSTEM) и запуск enroll.bat сразу после установки; тихий режим
  `/SILENT`; удаление убирает задачу автозапуска. Шаблон —
  `deploy/windows/installer/networkcheck-agent.iss`; сборка через
  `deploy/windows/build_agent.py` (автоматически, если найден ISCC).
- **Отчёт о свободных IP-адресах** (направление 1 плана развития):
  - ядро `ncheck/freeips.py` и CLI `ncheck free-ips [--subnet CIDR]
    [--reserved SPEC] [--json FILE]`: честные статусы адреса — `occupied`
    (подтверждён последним сканом), `suspect` (есть в реестре, но сканом
    не подтверждён — возможна статика или выключенное устройство),
    `reserved` (из `free_ips.reserved`), `free` (кандидат на назначение,
    не гарантия); связные блоки свободных адресов; IPv6 честно помечается
    «данные неполные»; подсети крупнее /16 отклоняются;
  - секция конфигурации `[free_ips]` (`reserved`, `notify_threshold`)
    через `scripts/gen_config_example.py`;
  - API `GET /api/free-ips` (роль viewer+, `?subnet=` можно повторять);
  - выгрузка `GET /api/export/free-ips` (роль operator, аудит
    `export_free_ips`): CSV — сводка занятости по подсетям, XLSX — листы
    «Сводка»/«Свободные блоки»/«Подозрительные», JSON — полная структура;
  - вкладка «Свободные IP» дашборда: полоса занятости на подсеть, список
    свободных блоков и suspect-адресов с именами устройств, кнопки
    выгрузки CSV/XLSX/JSON;
  - уведомление о заполнении подсети: событие `SUBNET_BUSY` при
    превышении `free_ips.notify_threshold` (по умолчанию 0.85),
    дедупликация по подсети в окне `notifications.dedup_window_hours`,
    вход в список типов по умолчанию, человекочитаемый текст с процентами.

- **История изменений полей устройств** (направление 2, п. 2.1):
  клиентская миграция схемы v3 — таблица `device_changes`. Каждый скан
  сравнивается с предыдущим снимком, и отклонения по полям (IP, имя
  хоста, понятное имя, MAC, статус, ОС, порты) материализуются в БД
  (`db.detect_device_changes`, запись в `save_snapshot_to_db`): смена IP
  определяется по общему MAC, первый скан и идентичный снимок строк не
  дают.
  - `GET /api/device-changes` — история с фильтрами `device_id`/`field`
    и пагинацией в общем контракте `{items,total,limit,offset}`;
  - карточка устройства: `change_log`/`change_total` в ответе
    `/api/devices/<id>` и раздел «Журнал изменений полей» на дашборде;
  - чтение — `db.query_device_changes`; регрессионные тесты миграций
    переведены на динамическую версию схемы.

- **Метрики доступности устройств** (направление 2, п. 2.2):
  процент сканов «в сети» за окно (по умолчанию 30 дней) из истории
  `scan_devices`/`scan_runs` (`db.device_availability`); устройство
  «в сети» в скане, если его статус `occupied` или `conflict` (то же
  правило, что у событий `DEVICE_ONLINE`/`DEVICE_OFFLINE`).
  - `GET /api/devices` — колонки `availability_pct`/`availability_scans`,
    фильтры `availability_below` (0–100; устройства без сканов в окно
    «проблемными» не попадают) и `availability_days` (1–365),
    сортировка `availability` (устройства без данных — всегда в конце);
  - карточка устройства: объект `availability` в ответе
    `/api/devices/<id>` (процент, число сканов, последний online, точки
    графика до 500) и раздел «Доступность» с графиком на дашборде;
  - дашборд: фильтр «Проблемные» (доступность < 90%) и колонка
    доступности в списке устройств;
  - `/api/export/devices` — те же фильтры доступности, что у
    `/api/devices`.

- **TLS-сертификаты в карточке устройств** (направление 2, п. 2.3):
  клиентская миграция схемы v4 — таблица `device_certificates`: каждый
  скан сохраняет наблюдения сертификатов на HTTPS-портах устройства
  (CN субъекта, issuer, срок действия, SAN; ключ `(device_id, port)` —
  смена IP обновляет строку, `first_seen` сохраняется, `last_seen`
  обновляется).
  - карточка устройства: массив `certificates` в ответе
    `/api/devices/<id>` (порт, subject, issuer, SAN, `not_after` и
    `days_left` — дней до истечения на момент чтения);
  - событие `CERT_EXPIRING`: если срок действия попадает в порог
    `[certificates] warn_days` (по умолчанию 30 дней) или уже истёк,
    пишется с дедупликацией (`notifications.dedup_window_hours`); тип
    добавлен в дефолтный список `notifications.events`; offline-записи
    реестра (устаревшие баннеры) при обработке снимка пропускаются;
  - чтение — `db.query_device_certificates`, расчёт остатка —
    `db.cert_days_left`;
  - новая секция конфига `[certificates]` (`warn_days`, переменная
    окружения `NCHECK_CERT_WARN_DAYS`) — через
    `scripts/gen_config_example.py`;
  - дашборд: бейдж «Истекает сертификат» и фильтр по типу события.

- **Покрытие тестами доведено до 100% строк** пакета `ncheck`:
  добавлено 90 детерминированных офлайн-тестов (14 новых файлов
  `tests/test_cov_*`) — error-ветки записи отчётов (Excel/JSON/PDF/HTML),
  defensive-ветки БД и хранилища сервера (битый `raw_json`, некорректные
  настройки, `sqlite3.Error`, пороговые предупреждения), fallback-ветки
  опциональных зависимостей (hostlens/mac_vendor_lookup/impacket/tomllib),
  сетевые пробы с моками (NetBIOS/LLMNR/TLS/SMB/SNMP), точки входа
  `python -m ncheck[.agent|.server]`; исходники и конфиг покрытия не
  изменялись, `pragma: no cover` не добавлялся. Suite: 1095 тестов,
  6765/6765 строк (`source = ["ncheck"]`).

- **Открытые порты устройств** (ступень 1, PR #37): схема `device_ports`
  и идемпотентная миграция v5; в снапшот добавлен флаг `ports_scanned`
  (фоновый скан без портов не затирает данные ручного `--enable-ports`);
  API `/api/devices` и экспорт с колонкой «Открытые порты» и фильтрами
  `has_ports`/`port`; дашборд — колонка «Порты» в активах, бейджи до
  трёх портов со счётчиком, карточка устройства и отчёты по скану;
  CLI `serve`/`scheduler` — `--enable-ports` и `server.auto_scan_ports`
  (env `NCHECK_SERVER_AUTO_SCAN_PORTS`). Тесты: `test_ports_dashboard.py`.

- **Приватный режим сервера по умолчанию** (`ncheck-server serve`):
  дашборд и API слушают только `127.0.0.1`; привязка к не-loopback
  адресу (`0.0.0.0`, LAN-IP) блокируется без явного подтверждения —
  флаг `--allow-remote` или окружение `NC_ALLOW_REMOTE=1`
  (`ncheck/server/cli.py`, хелпер `_is_loopback_host`). При внешнем bind
  пишется предупреждение в журнал и stderr. Установочный скрипт
  `deploy/setup_ubuntu.sh` передаёт сервису `--allow-remote` для
  не-loopback адреса. Покрытие: `tests/test_server_cli_privacy.py`.

- **Оформление репозитория**: шаблоны issue (баг/улучшение) и Pull
  Request, `CONTRIBUTING.md`, `SECURITY.md` (модель безопасности и
  порядок сообщения об уязвимостях); README — раздел «Безопасность и
  приватность» и актуальные счётчики тестов/покрытия; доки `docs/`
  приведены в соответствие (CLI, конфигурация, безопасность).

### Fixed

- **SYN-скан портов без root под `CAP_NET_RAW`** (сервер/планировщик):
  nmap отказывает raw-сканам (`-sS`), если `geteuid != 0`, даже когда у
  процесса есть `CAP_NET_RAW` — нужны флаг `--privileged` или
  `NMAP_PRIVILEGED=1`. Раньше серверный путь (systemd-юнит с
  `User=ncheck` + `AmbientCapabilities=CAP_NET_RAW`) молча получал ноль
  портов, и устройства не классифицировались по типу. Теперь единая
  точка `ncheck.discovery.prepare_nmap_args` подстраивает аргументы nmap
  под уровень привилегий: root — без изменений; не-root с `CAP_NET_RAW`
  — добавляется `--privileged` (полноценный SYN-скан); не-root без
  capabilities — `-sS` заменяется на `-sT` (TCP-connect) с
  предупреждением. Логика применяется во всех путях (CLI, сервер,
  планировщик, inspection, IPv6); CLI-хелпер
  `_downgrade_syn_scan_for_non_root` стал делегатом к ней.
- **ARP без прав больше не молчит**: при `EPERM` на raw-сокете
  (`ARP-чанк … не удался: [Errno 1] Operation not permitted`) выводится
  одно понятное предупреждение о необходимости root / `CAP_NET_RAW`
  (systemd: `AmbientCapabilities=CAP_NET_RAW`; docker: `cap_add: NET_RAW`
  + `network_mode: host`).
- **HTTP 429 агента больше не тонет в общей ошибке отправки**: новый
  класс `AgentRateLimited` (подкласс `AgentClientError`) — ограничение
  частоты сервера временно, повтор осмысленен. `send_inventory_once`
  при 429 поднимает его сразу (раньше управление падало в ветку
  «Сервер отклонил отчёт» с уровнем ERROR), а цикл `run_agent`
  расценивает это как штатную паузу: WARNING и повтор на следующей
  итерации; `enroll` при 429 сообщает о лимите тем же классом.
- **Мелкие правки по итогам аудита покрытия 100%**:
  - `python -m ncheck` возвращает код входа CLI (`sys.exit(main())`,
    единый стиль с `ncheck.agent`/`ncheck.server`) — раньше результат
    `cli.main()` терялся;
  - IPv6-снимок: классификация NDP-устройств применяется напрямую —
    устройства создаются заново в каждом снимке, защитная ветка
    «класс не применён» была недостижима в естественном потоке и
    удалена; поведение для записей реестра не изменилось;
  - SNMP-проба: избыточный `except (subprocess.TimeoutExpired,
    Exception)` сокращён до `except Exception` (TimeoutExpired —
    подкласс Exception).

## [2.1.3] - 2026-12-27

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

- **Дашборд: PDF-отчёты по скану**: формат `pdf` у
  `/api/reports/download` (кнопка «PDF» во вкладке «Отчёты») и CLI
  `ncheck --pdf FILE`: сводка, сравнение с предыдущим сканом (до 60
  строк) и таблица устройств с цветными статусами, колонтитул
  «стр. N/M». Кириллица — встроенный DejaVu Sans (`ncheck/fonts/`,
  лицензия приложена); генерация — `fpdf2` (новая зависимость).
- **Дашборд: выгрузка сравнения сканов**: `/api/scans/compare/export?a=&b=&format=csv|xlsx|json`
  (роль operator, аудит `export_compare_scans`) и кнопки рядом со
  сводкой сравнения: CSV — плоская таблица групп изменений; XLSX —
  листы «Сводка», «Новые в B», «Исчезли из B», «Изменились»;
  JSON — полная структура `/api/scans/compare`.
- **Дашборд: светлая/тёмная тема**: кнопка в шапке; вся палитра на
  CSS-переменных, выбор сохраняется в localStorage (`ncheck_theme`),
  по умолчанию — системное `prefers-color-scheme`; head-скрипт ставит
  тему до первой отрисовки. Графики и статические снимки следуют теме.

### Changed

- **Рефакторинг шаблона дашборда**: единый файл разделён на части
  `web-src/dashboard.{html,css,js}`; сборщик `scripts/build_dashboard.py`
  (режим `--check` + тест расхождений) детерминированно собирает
  `ncheck/web/dashboard.html` — живой сервер и офлайн-снимки продолжают
  работать с одним самодостаточным файлом (CSP-nonce сохранены).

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