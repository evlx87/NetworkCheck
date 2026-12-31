# Агенты NetworkCheck

Агент NetworkCheck (`ncheck-agent`) — кроссплатформенный (Linux и
Windows) сборщик инвентаря, который периодически отправляет отчёт о
компьютере на центральный сервер. Агент **только читает** системную
информацию и не выполняет управляющих команд; сырые серийные
идентификаторы не передаются.

## Что собирает агент

Состав отчёта — по фактическому коду `ncheck/agent/collector.py`
(схема — `ncheck/agent_schema.py`, версия `schema_version = 1`):

| Поле | Что содержит |
|---|---|
| `hostname`, `fqdn`, `domain`, `part_of_domain` | имена компьютера и домен (Windows: `Win32_ComputerSystem`; Linux: `realm list` / `USERDNSDOMAIN` / FQDN) |
| `os_family`, `os_name`, `os_version`, `kernel`, `architecture` | семейство и версия ОС, ядро, архитектура |
| `manufacturer`, `model` | производитель и модель (Windows: WMI; Linux: DMI `/sys/class/dmi/id/`) |
| `hardware_id` | **SHA-256** от UUID BIOS / `machine-id` / MAC — сырой серийный номер не передаётся |
| `cpu_model`, `cpu_logical_count` | модель CPU и число логических процессоров |
| `memory_total_bytes` | суммарная физическая память |
| `uptime_seconds` | время работы системы |
| `primary_ip`, `macs`, `network_interfaces` | основной IPv4-адрес, список MAC и интерфейсы (`name`, `mac`, `ips`); интерфейс с основным IP идёт первым |
| `disks` | точки монтирования и `total_bytes`/`used_bytes`/`free_bytes` (Linux: `/`; Windows: буквы дисков C–Z) |
| `listening_ports` | порты прослушивания на хосте агента: `{port, protocol}` (Linux: `/proc/net/{tcp,tcp6,udp,udp6}`; Windows: `Get-NetTCPConnection`/`Get-NetUDPEndpoint`, резерв — `netstat -ano`); до 256 записей |
| `windows_updates` | установленные обновления Windows (`Get-HotFix`): `{hotfix_id, installed_on, description}`, не более 100; на Linux — пустой список |
| `virtualization` | детект виртуализации: `{is_vm, platform, evidence}` — строки DMI/CIM (VMware/VirtualBox/QEMU/Xen/Hyper-V/KVM), флаг `hypervisor` в `/proc/cpuinfo`, MAC-OUI платформ; при отсутствии признаков — честное «не определено» |
| `logged_in_users` | залогиненные пользователи (Linux: `who`, резерв `users`; Windows: `qwinsta`), до 64 имён |

Дополнительно в отчёте: `schema_version`, `agent_version` (версия
пакета), `collected_at` (UTC, ISO 8601). **Список установленного ПО
агент не собирает** — в `collector.py` нет опроса программ; из обновлений
Windows собираются только записи `Get-HotFix` (`windows_updates`).
Серверная часть при приёме отчёта заполняет только профиль устройства
(имя, производитель, тип `windows_pc`/`linux_server`, модель, ОС);
расширения инвентаря (`listening_ports`, `windows_updates`,
`virtualization`, `logged_in_users`) сохраняются в
`latest_inventory_json` агента и доступны через API агентов.

Сервер валидирует отчёт по схеме (`validate_report_payload`):
`schema_version` должен равняться 1, `hostname` обязателен,
`primary_ip` — корректный IPv4, списки ограничены по длине; поля
расширенного инвентаря (п. 2.6) необязательны, но при наличии
проверяются (порт — целое 1–65535, `is_vm` — логическое и т.д.);
при нарушении — HTTP 400. Размер тела запроса ограничен 1 МБ
(иначе — 413).

## Жизненный цикл регистрации

```text
ncheck-agent enroll --server-url URL  →  заявка (request_id UUID), ожидание одобрения
ncheck-server agent pending           →  список заявок (имя ПК, ОС, IP)
ncheck-server agent approve <id>      →  одобрение: агент получает постоянный токен agnt_...
ncheck-agent run --interval N         →  периодические отчёты /api/v1/agents/report
```

1. **Заявка**: `ncheck-agent enroll` генерирует `request_id` (UUID),
   передаёт на `POST /api/v1/agents/enroll` имя компьютера и ОС и
   опрашивает состояние заявки (`GET /api/v1/agents/enroll/<request_id>`)
   до решения администратора. Предел ожидания — `--wait` (по умолчанию
   300 с), интервал опроса — `--interval` (по умолчанию 3 с). Заявка
   действует `server.enroll_request_ttl_hours` часов (по умолчанию 24);
   истёкшая заявка требует нового enroll. Повторный POST с тем же
   `request_id` идемпотентен.
2. **Одобрение**: администратор выполняет `ncheck-server agent
   approve <request_id>` (или `reject`). При одобрении сервер создаёт
   агента (`agent_id` = `agt_` + 16 hex-символов) и выдаёт постоянный
   токен `agnt_` (`secrets.token_urlsafe(32)`, в БД — только хеш);
   токен передаётся агенту при опросе **ровно один раз**. События
   аудита: `enroll_request_created`, `enroll_request_approved`,
   `enroll_request_rejected`.
3. **Файл состояния** (по умолчанию
   `~/.config/NetworkCheck/agent.json`, путь берётся из
   `platformdirs.user_config_dir`; переопределяется `--state-file`)
   содержит `server_url`, `agent_id`, `agent_token`, `enrolled_at`,
   `verify`. Файл пишется с правами `0600`, каталог — `0700`.
   Существующий файл перезаписывается только с `--force`.
4. **Работа**: `ncheck-agent run` шлёт отчёт на
   `POST /api/v1/agents/report` с заголовком
   `Authorization: Bearer <агентский токен>` и спит `--interval`
   секунд (по умолчанию **300**). `--once` — один отчёт и выход.

Команда `ncheck-agent collect` печатает в stdout JSON-отчёт, который
будет отправлен, — удобно для проверки без сервера (`--compact` —
одной строкой).

### Команды агента

| Команда | Назначение |
|---|---|
| `ncheck-agent collect [--compact]` | показать отчёт в stdout |
| `ncheck-agent enroll --server-url URL [--name] [--state-file] [--timeout] [--ca-cert] [--insecure] [--force] [--wait N] [--interval N]` | заявка на регистрацию с ожиданием одобрения |
| `ncheck-agent run [--state-file] [--interval N] [--once] [--timeout]` | отправка отчёта один раз или периодически |
| `ncheck-agent update check/status/rollback [--state-file]` | проверка новых сборок на сервере, результаты обновлений, откат к предыдущей версии (направление 6.3) |
| `ncheck-agent scan [--state-file] [--timeout]` | один проход распределённого сканирования (пункт 5.1): получить назначенные сервером сегменты, просканировать и отправить результаты |

Секретов на клиентской машине нет: агент сам генерирует `request_id`
заявки, а постоянный токен получает только после одобрения
администратором. `--wait`/`--interval` управляют ожиданием одобрения;
`--ca-cert` — PEM-сертификат УЦ для проверки HTTPS; `--insecure`
отключает проверку TLS-сертификата (не для production).

## Управление заявками и агентами на сервере

```bash
ncheck-server agent pending       # заявки на регистрацию: имя ПК, ОС, IP, сроки
ncheck-server agent approve <id>  # одобрить заявку (агент получит токен сам)
ncheck-server agent reject <id>   # отклонить заявку
ncheck-server agent list          # агенты, статусы, last_seen, срок токена
ncheck-server agent rotate <agent_id>   # новый постоянный токен (старый сразу недействителен)
ncheck-server agent revoke <agent_id>   # отозвать агента (токен перестанет приниматься)
```

`agent approve`/`agent reject` пишут в журнал аудита
(`enroll_request_approved`/`enroll_request_rejected`); повторное
одобрение/отклонение той же заявки невозможно («не найдена, истекла
или уже обработана»). `agent rotate` печатает новый токен **один раз**
и пишет `agent_token_rotated`; `agent revoke` — `agent_revoked`.
Повторный отзыв агента идемпотентен (запись аудита не дублируется).

### Срок жизни токена (TTL)

Постоянный токен агента может быть бессрочным или ограниченным по
времени — настройкой сервера:

```toml
[server]
agent_token_ttl_days = 0   # 0 — бессрочно; N — токен истечёт через N дней
```

`token_expires_at` записывается в таблицу `agents` при регистрации
(и не сбрасывается при ротации — ротация меняет только хеш). При
истечении или отзыве сервер отвечает **401** с текстом «Токен агента
отозван или истёк: требуется повторная регистрация — выполните
`ncheck-agent enroll --force`, затем администратор одобряет заявку
(`ncheck-server agent pending / approve`)».

### Поведение при 401

Агент различает два случая (`ncheck/agent/client.py`):

- **неизвестный токен** — «Неизвестный токен агента», 401;
- **отозванный/истёкший** — `AgentTokenRejected`: цикл `run`
  **останавливается** (повторять с тем же токеном бессмысленно) и печатает
  инструкцию повторной регистрации: `ncheck-agent enroll --server-url ...
  --force --state-file <файл>`, затем администратор одобряет заявку
  (`ncheck-server agent pending / approve`).

Прочие ошибки (сеть, 5xx) цикл не прерывают: агент печатает ошибку и
пробует снова через `interval` секунд.

## Server-driven конфигурация (интервал отчётов)

Сервер может задавать интервал отчётов агента на лету (направление
6.2, v2.2.x):

- **Эндпоинт** `GET /api/v1/agents/config` (Bearer-токен агента
  `agnt_`): возвращает актуальную конфигурацию
  `{"ok": true, "config": {"report_interval_seconds": N,
  "auto_update": bool, "build": {...}|null}}`;
- **Приоритет**: настройка агента > глобальная настройка >
  `server.agent_report_interval_seconds` (по умолчанию 300 с);
- **Управление** — на сервере: `ncheck-server agent config set
  report_interval_seconds <N> [--agent <id>]`, а также `show`, `reset`,
  `list` (хранится в таблице `agent_settings`, серверная схема v7);
- **Агент**: каждый цикл `ncheck-agent run` запрашивает конфигурацию у
  сервера и применяет интервал на лету; границы — 10–86400 секунд
  (общая константа `ncheck/agent_schema.py`). Если сервер недоступен
  или значение некорректно, агент продолжает на последнем известном
  интервале; `--interval` — только начальное значение;
- **401** при получении конфигурации ведёт себя как при отправке
  отчёта: отозванный/истёкший токен — цикл останавливается с
  инструкцией повторной регистрации.

## Распределённое сканирование (пункт 5.1)

Агенты могут сканировать не только собственный хост: сервер назначает
им подсети (CIDR), агент сканирует сегмент в своей сети (например, за
NAT) и отправляет результаты на сервер — масштабирование сканирования
за пределы одной машины.

- **Включается на сервере**: `[scan_dispatch] enabled = true`
  (по умолчанию выключено; см. docs/configuration.md). При
  выключенной функции сервер не выдаёт агенту задач.
- **Назначения**: администратор — `ncheck-server scan-dispatch assign
  <CIDR> --agent <agent_id>` (или API
  `POST /api/admin/v1/scan-dispatch/assignments`, роль admin);
  история статусов — `ncheck-server scan-dispatch list` /
  `GET /api/scan-dispatch` (viewer+). Один активный сегмент не может
  быть назначен двум агентам.
- **Цикл агента**: `ncheck-agent run` в каждом цикле забирает задачи
  (`GET /api/v1/agents/scan-tasks`), сканирует подсеть штатным
  `ncheck.scanner` и отправляет результат
  (`POST /api/v1/agents/scan-results`). Ошибки отдельного сегмента не
  прерывают отправку отчётов инвентаря. Ручной один проход —
  `ncheck-agent scan`.
- **Заявка сегмента** действительна `scan_dispatch.claim_ttl_seconds`
  (по умолчанию 3600 с): если агент пропал между получением задачи и
  отправкой результата, сегмент возвращается в очередь.
- **На сервере** результат сохраняется как обычный скан-снимок
  (`scan_runs.mode = 'agent_scan'`, `scan_runs.source_agent_id` —
  агент-источник); устройства пишутся общим реестром (upsert по MAC/
  IP), поэтому дубли не появляются. Повторный отчёт по завершённому
  назначению отклоняется (409).

## Обновления агентов с сервера (направление 6.3)

Обновления — pull-модель: сервер хранит сборки, агенты забирают их сами
(v2.2.x). Автоматически обновляется только служба Windows
«NetworkCheck Agent»; при ручном запуске и на других ОС агент лишь
сообщает о доступном обновлении.

**На стороне сервера:**

- сборки хранятся в каталоге `agent-builds/` рядом с БД (zip + SHA256,
  вычисленный сервером; таблица `agent_builds`, схема v8);
- управление — `ncheck-server agent build`:
  - `upload <zip> --version V [--notes]` — загрузка сборки
    (например, `ncheck-agent-win64-2.2.2.zip` из `agent-dist/`);
  - `promote <id>` — назначить сборку целевой (одновременно одна);
  - `list`, `current`, `delete <id>`;
- все действия пишутся в журнал аудита (`agent_build_upload/promote/delete`).

**На стороне агента** (каждый цикл `run`):

1. конфигурация с сервера содержит `build` новее локальной версии и
   `auto_update` не выключен (`ncheck-server agent config set
   auto_update false [--agent <id>]` — стоп для всего парка или одного
   агента);
2. архив скачивается, сверяются SHA256 и размер, распаковывается в
   `<каталог состояния>/updates/pending/<версия>/` (для службы —
   `C:\ProgramData\NetworkCheck\updates`; защита от zip-slip);
3. helper PowerShell подменяет файлы остановленной службы: остановка →
   перенос каталога установки в `updates/previous/` (копия для отката) →
   копирование новой сборки → запуск службы; при сбое копирования прежняя
   версия возвращается на своё место;
4. результат (`applied`/`failed`) отправляется на сервер в следующем
   цикле (`POST /api/v1/agents/update-status`) и виден администратору;
5. повтор одной версии — не чаще часа (кулдаун); ошибки сети сервера не
   прерывают цикл отчётов.

**Диагностика и откат** (`ncheck-agent update`, файл состояния тот же):

- `check` — есть ли целевая сборка новее текущей и что с `auto_update`;
- `status` — последний результат helper'а, попытки подготовки,
   подготовленные сборки, копии для отката;
- `rollback [--yes]` — восстановить последнюю копию из
   `updates/previous/` (нужны служба Windows и права администратора).

HTTP-загрузка сборок через дашборд и push-триггеры из клиент-администратора
— направление 6.4 (надстройка над той же механикой).

## Offline-детект и история отчётов

- **Offline**: агент считается `offline`, если с `last_seen` прошло
  больше `server.agent_stale_after_seconds` (по умолчанию **900** с).
  Статусы в `agent list` / API: `online`, `offline`, `pending`
  (ещё не отчитался), `revoked`.
- **История отчётов**: на каждого агента в `agent_reports` хранится
  не более `server.report_history_limit` последних отчётов
  (по умолчанию **100**); старые удаляются при записи нового.
- **Связь с реестром**: при приёме отчёта устройство ищется/создаётся
  через `db.upsert_device` — сначала по MAC, затем по IP; в `agents`
  сохраняется `device_id`, `last_ip`, `latest_inventory_json`.

## Установка агента

### Скриптом

```bash
./deploy/install_agent.sh --server-url http://<IP>:8080
```

Опции: `--server-url`, `--prefix DIR` (каталог установки, по умолчанию
`~/.local/share/ncheck-agent`). Скрипт создаёт изолированный venv,
ставит пакет с extras `[agent]` (`requests`, `platformdirs`, `ifaddr`),
при указанном URL выполняет `enroll --force` (агент отправит заявку и
будет ждать одобрения администратора) и **печатает пример
systemd-юнита** (сам юнит не устанавливает):

```ini
[Unit]
Description=NetworkCheck agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=<PREFIX>/.venv/bin/ncheck-agent run --interval 300
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

### Вручную

```bash
python3 -m venv .venv
.venv/bin/pip install ".[agent]"
.venv/bin/ncheck-agent enroll --server-url http://<IP>:8080 \
  --token <ТОКЕН>
.venv/bin/ncheck-agent run --interval 300
```

Агенту не нужны root-привилегии: он только читает системную информацию
и отправляет HTTP-запросы на сервер.

### Автономный exe для Windows (без установки Python)

Начиная с v2.1.2 к каждому GitHub Release прикрепляется портативная сборка
`ncheck-agent-win64-<версия>.zip` (PyInstaller onedir, Windows x64): скопируйте
каталог `ncheck-agent` на целевую машину, запустите `enroll.bat` (регистрация
на сервере), затем `install-service.cmd` от администратора — агент
устанавливается **службой Windows** «NetworkCheck Agent» (WinSW): фоновый
режим, автозапуск при включении компьютера, перезапуск при сбое; легаси-задача
Планировщика удаляется автоматически. Файл состояния и логи — в
`C:\ProgramData\NetworkCheck\`. Подробности и сборка вручную —
в [docs/deployment.md](deployment.md) (раздел «Автономная сборка для Windows»).
