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

Дополнительно в отчёте: `schema_version`, `agent_version` (версия
пакета), `collected_at` (UTC, ISO 8601). **Установленное ПО агент не
собирает** — в `collector.py` нет опроса списка программ; серверная
часть при приёме отчёта заполняет только профиль устройства
(имя, производитель, тип `windows_pc`/`linux_server`, модель, ОС).

Сервер валидирует отчёт по схеме (`validate_report_payload`):
`schema_version` должен равняться 1, `hostname` обязателен,
`primary_ip` — корректный IPv4, списки ограничены по длине; при
нарушении — HTTP 400. Размер тела запроса ограничен 1 МБ (иначе — 413).

## Жизненный цикл токена

```text
ncheck-server token create        →  токен регистрации enr_...  (одноразовый, ограниченный по времени)
ncheck-agent enroll --token ...   →  постоянный токен agnt_...  (файл состояния)
ncheck-agent run --interval N     →  периодические отчёты /api/v1/agents/report
```

1. **Токен регистрации** (`enr_` + 32 случайных байта,
   `secrets.token_urlsafe`) создаётся на сервере командой
   `ncheck-server token create --label "метка"`. Он одноразовый по
   умолчанию (`--max-uses 1`) и действует 60 минут
   (`--expires-minutes`, по умолчанию 60). В БД хранится только
   SHA-256-хеш; сырой токен показывается администратору **один раз**.
2. **Регистрация**: `ncheck-agent enroll` отправляет токен на
   `POST /api/v1/agents/enroll` и получает `agent_id` (`agt_` + 16
   hex-символов) и постоянный токен `agnt_` (тоже `token_urlsafe(32)`,
   в БД — только хеш).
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
| `ncheck-agent enroll --server-url URL [--token T | NCHECK_ENROLL_TOKEN] [--name] [--state-file] [--timeout] [--ca-cert] [--insecure] [--force]` | регистрация на сервере |
| `ncheck-agent run [--state-file] [--interval N] [--once] [--timeout]` | отправка отчёта один раз или периодически |

Токен регистрации лучше передавать через переменную окружения
`NCHECK_ENROLL_TOKEN`, а не через `--token` (иначе он виден в списке
процессов). `--ca-cert` — PEM-сертификат УЦ для проверки HTTPS;
`--insecure` отключает проверку TLS-сертификата (не для production).

## Управление токенами и агентами на сервере

```bash
ncheck-server token list          # токены регистрации: active/expired/revoked, использования
ncheck-server token revoke 2      # отозвать токен регистрации по id
ncheck-server agent list          # агенты, статусы, last_seen, срок токена
ncheck-server agent rotate <agent_id>   # новый постоянный токен (старый сразу недействителен)
ncheck-server agent revoke <agent_id>   # отозвать агента (токен перестанет приниматься)
```

`agent rotate` печатает новый токен **один раз** и пишет в журнал
аудита (`agent_token_rotated`); `agent revoke` — `agent_revoked`;
`token revoke` — `enroll_token_revoked`. Повторный отзыв идемпотентен
(запись аудита не дублируется, команда сообщает «не найден или уже
отозван»).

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
отозван или истёк: требуется повторная регистрация — выпустите новый
токен регистрации (`ncheck-server token create`) и выполните
`ncheck-agent enroll --force`».

### Поведение при 401

Агент различает два случая (`ncheck/agent/client.py`):

- **неизвестный токен** — «Неизвестный токен агента», 401;
- **отозванный/истёкший** — `AgentTokenRejected`: цикл `run`
  **останавливается** (повторять с тем же токеном бессмысленно) и печатает
  инструкцию повторной регистрации: выпустить новый токен регистрации,
  затем `ncheck-agent enroll --server-url ... --token <токен> --force
  --state-file <файл>`.

Прочие ошибки (сеть, 5xx) цикл не прерывают: агент печатает ошибку и
пробует снова через `interval` секунд.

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
./deploy/install_agent.sh --server-url http://<IP>:8080 --token <ТОКЕН>
```

Опции: `--server-url`, `--token` (или переменная `NCHECK_ENROLL_TOKEN`),
`--prefix DIR` (каталог установки, по умолчанию
`~/.local/share/ncheck-agent`). Скрипт создаёт изолированный venv,
ставит пакет с extras `[agent]` (`requests`, `platformdirs`, `ifaddr`),
при наличии токена и URL выполняет `enroll --force` и **печатает
пример systemd-юнита** (сам юнит не устанавливает):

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
на сервере), затем `install-task.cmd` от администратора
(автозапуск при включении компьютера; сам запрашивает UAC и обходит
запрет выполнения PowerShell-скриптов политикой). Подробности и сборка вручную —
в [docs/deployment.md](deployment.md) (раздел «Автономная сборка для Windows»).
