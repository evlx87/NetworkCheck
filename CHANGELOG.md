# Changelog

Все значимые изменения проекта описаны в этом файле.
Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версионирование — [SemVer](https://semver.org/lang/ru/).

## [Unreleased]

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