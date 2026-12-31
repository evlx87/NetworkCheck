# Развёртывание NetworkCheck

Руководство по развёртыванию сервера NetworkCheck **2.2.1** и агентов
инвентаризации. Описаны четыре способа установки центрального сервера
(`ncheck-server`, Flask + waitress) и установка агента (`ncheck-agent`).

| Способ | Для кого | Раздел |
|---|---|---|
| Скрипт `deploy/setup_ubuntu.sh` | Ubuntu Server 22.04/24.04, «под ключ» | [Ubuntu Server](#развёртывание-на-ubuntu-server-скриптом) |
| Вручную (venv + pip + waitress) | любая Linux-машина, контроль над установкой | [Ручная установка](#ручная-установка) |
| Docker / docker-compose | контейнеризация, быстро поднять сервер | [Docker](#docker-и-docker-compose) |
| WinSW-служба | Windows-машина с сервером | [Служба Windows](#служба-windows-winsw) |

## Развёртывание на Ubuntu Server (скриптом)

Скрипт `deploy/setup_ubuntu.sh` разворачивает сервер «под ключ» на
виртуальной машине с Ubuntu Server 22.04/24.04. Требуется root. Сеть
передаётся первым аргументом — в CIDR-нотации, адресом и префиксом или
адресом и полной маской:

```bash
git clone https://github.com/evlx87/NetworkCheck.git
cd NetworkCheck
sudo ./deploy/setup_ubuntu.sh 192.168.12.0/24
```

Варианты передачи маски:

```bash
sudo ./deploy/setup_ubuntu.sh 192.168.12.0 24             # префикс
sudo ./deploy/setup_ubuntu.sh 192.168.12.0 255.255.255.0  # полная маска
```

Исходный код можно взять не из каталога скрипта, а из другого пути —
переменная окружения `NCHECK_PROJECT_DIR`.

### Опции скрипта

| Опция | Назначение | По умолчанию | Проверка |
|---|---|---|---|
| `--port N` | порт дашборда/API | `8080` | целое 1–65535 |
| `--host ADDR` | адрес интерфейса: `0.0.0.0` — принимать агентов из сети, `127.0.0.1` — только локально | `0.0.0.0` | — |
| `--interval N` | период фонового сетевого скана, секунды | `600` | целое ≥ 10 |
| `--no-auto-scan` | не запускать фоновый сетевой скан вместе с сервером | — | — |
| `--no-dashboard` | не разворачивать веб-дашборд: только API (страница «/» отвечает 404, работают `/api/*`); ключ пишется в конфиг и дублируется флагом в systemd-юните | — | — |
| `--keep-network` | не требовать аргумент сети: взять `scan.subnet` из существующего `/etc/ncheck/config.toml` (удобно для обновлений) | — | — |
| `--force` | перезаписать существующий `/etc/ncheck/config.toml` | — | — |
| `-h`, `--help` | справка | — | — |

### Что делает скрипт

1. **Системные зависимости**: `python3`, `python3-venv`, `python3-pip`,
   `nmap`, `iproute2`, `rsync`, `ca-certificates`. На Ubuntu 22.04, если
   Python < 3.11, дополнительно ставит Python 3.12 из PPA deadsnakes.
2. **Копирование проекта** в `/opt/ncheck` через `rsync -a --delete`
   (исключаются `.git/`, `.venv/`, `config.toml`, `*.db`, `logs/`,
   `reports/`, кэши и прочий мусор), затем `chown root:root`.
3. **Виртуальное окружение** `/opt/ncheck/.venv` и установка пакета с
   extras `[server]` — WSGI-сервер `waitress` и Flask.
4. **Пользователь и каталоги**: системный пользователь `ncheck`
   (`--system`, shell `/usr/sbin/nologin`) и каталоги:
   `/etc/ncheck` (конфигурация), `/var/lib/ncheck` (SQLite, владелец
   `ncheck`), `/var/log/ncheck` (логи, владелец `ncheck`).
5. **Конфигурация** `/etc/ncheck/config.toml` с указанной сетью
   (`scan.subnet`), путями БД и логов, `server.host/port`,
   `auto_scan`, `scan_interval_seconds`. Существующая конфигурация **не
   перезаписывается** (если не задан `--force`).
6. **systemd-сервис** `ncheck-server` (юнит
   `/etc/systemd/system/ncheck-server.service`), `enable` и `restart`.
   Первый сетевой скан стартует сразу после запуска.

### systemd-сервис и CAP_NET_RAW

Юнит, создаваемый скриптом, запускает `ncheck-server serve` от имени
пользователя `ncheck` с жёстким ограничением привилегий:

```ini
[Service]
Type=simple
User=ncheck
Group=ncheck
WorkingDirectory=/var/lib/ncheck
Environment=NCHECK_CONFIG=/etc/ncheck/config.toml
ExecStart=/opt/ncheck/.venv/bin/ncheck-server serve
Restart=on-failure
RestartSec=5
# Raw-сокеты нужны для ARP-сканирования и nmap -sS
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ncheck /var/log/ncheck
PrivateTmp=true
```

`CAP_NET_RAW` — единственная выдаваемая возможность: raw-сокеты нужны
для ARP-сканирования и `nmap -sS`. Остальные привилегии сняты
(`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`);
на запись открыты только `/var/lib/ncheck` и `/var/log/ncheck`.

Важно: nmap отказывает `-sS` при `geteuid != 0`, даже если у процесса
есть `CAP_NET_RAW` — нужны флаг `--privileged` (до флагов скана) или
переменная `NMAP_PRIVILEGED=1`. Код делает это автоматически:
`ncheck.discovery.prepare_nmap_args` добавляет `--privileged`, когда у
процесса есть `CAP_NET_RAW`, и заменяет `-sS` на `-sT`, когда
capabilities нет. Менять юнит не нужно.

### Каталоги и файлы установки

| Путь | Назначение |
|---|---|
| `/opt/ncheck` | код проекта и `.venv` (владелец root) |
| `/etc/ncheck/config.toml` | конфигурация сервера |
| `/var/lib/ncheck/ncheck.db` | SQLite: устройства, активы, события, отчёты агентов |
| `/var/log/ncheck` | каталог логов (`storage.logs_dir`) |
| `/etc/systemd/system/ncheck-server.service` | юнит сервиса |

### Порты и фаервол

Сервер слушает `--host:--port` (по умолчанию `0.0.0.0:8080`). Снаружи
открывать нужно только порт дашборда/API (по умолчанию **8080/tcp**);
агенты ходят к серверу по этому же HTTP-порту. Пример для `ufw`
(рекомендация — сам скрипт правила не настраивает):

```bash
sudo ufw allow 8080/tcp
sudo ufw reload
```

Если агенты не нужны, запускайте со `--host 127.0.0.1` — тогда сервер
принимает запросы только локально.

### Раздельный порт агентов (server.agents_port)

Для сетевой изоляции контуров можно выделить второй слушатель, который
принимает только эндпоинты агентов (`/api/v1/agents/*`):

```toml
[server]
port = 8080          # дашборд, API, клиент администратора
agents_port = 8081   # только эндпоинты агентов
```

- фаервол: 8081 открывать только для сегмента, где стоят машины агентов,
  8080 — только для административных рабочих мест;
- запросы к не-агентским путям на агентском порту получают 404
  (фильтр путей `make_agents_only_app`);
- **агентам, зарегистрированным до включения разделения, нужно обновить
  URL**: правьте `server_url` в `agent.json` (для службы Windows —
  `C:\ProgramData\NetworkCheck\agent.json`) либо повторите
  `ncheck-agent enroll --force`;
- разделение требует waitress (промышленная зависимость): при её
  отсутствии dev-сервер игнорирует агентский порт с предупреждением;
- занятой порт диагностируется до старта сервера понятным
  сообщением (вместо traceback) — для обоих портов.

### mTLS для агентов (пункт 4.2)

По умолчанию агент аутентифицируется на сервере постоянным Bearer-токеном,
а TLS опционален: агент может проверять сервер собственным ЦС
(`enroll --ca-cert`), продакшен-TLS терминирует reverse proxy. Пункт 4.2
плана развития добавляет **опциональный mutual TLS**: агент проверяет
сервер сертификатом ЦС, а сервер — агента клиентским сертификатом,
выпущенным клиентским ЦС.

#### Где терминируется TLS (важно)

Промышленный WSGI-сервер waitress **вообще не поддерживает TLS**
(ограничение самого waitress): `serve --cert/--key` и mTLS-настройки
работают только со встроенным сервером Flask — когда waitress не
установлен (например, `pip uninstall waitress` или установка без
extras `[server]`). При старте с waitress и TLS-опциями сервер печатает
предупреждение, что они проигнорированы. Итого:

- **встроенный сервер** (без waitress) — полный mTLS «из коробки»:
  `serve --cert/--key --client-ca/--require-client-cert`;
- **waitress (продакшен)** — TLS и проверку клиентских сертификатов
  делегируйте reverse proxy (пример nginx ниже).

#### Генерация сертификатов (openssl)

```bash
# 1. Клиентский ЦС (один на установку; ca.key держать в секрете)
openssl genrsa -out agent-ca.key 4096
openssl req -x509 -new -nodes -key agent-ca.key -sha256 -days 3650 \
    -out agent-ca.pem -subj "/CN=NetworkCheck Agent CA"

# 2. Сертификат сервера (подписан ЦС; SAN — адреса, по которым
#    агенты подключаются)
openssl genrsa -out server.key 4096
openssl req -new -key server.key -out server.csr -subj "/CN=ncheck-server"
printf "subjectAltName=DNS:ncheck.local,IP:192.168.1.10\n" > server.ext
openssl x509 -req -in server.csr -CA agent-ca.pem -CAkey agent-ca.key \
    -CAcreateserial -days 825 -out server.pem -sha256 -extfile server.ext

# 3. Клиентский сертификат каждого агента (CN — идентификатор агента)
openssl genrsa -out agent-pc-01.key 4096
openssl req -new -key agent-pc-01.key -out agent-pc-01.csr \
    -subj "/CN=agent-pc-01"
openssl x509 -req -in agent-pc-01.csr -CA agent-ca.pem -CAkey agent-ca.key \
    -CAcreateserial -days 825 -out agent-pc-01.pem -sha256
```

Серверный TLS-сертификат можно выпустить тем же ЦС (как выше) либо любым
другим ЦС, которому доверяют агенты (`--ca-cert` на стороне агента).

#### Настройка сервера

`config.toml`:

```toml
[server]
# ... остальные настройки сервера ...

[server.ssl]
client_ca_file = "/etc/ncheck/agent-ca.pem"
require_client_cert = true
```

либо флаги (переопределяют конфигурацию):

```bash
ncheck-server serve --cert server.pem --key server.key \
    --client-ca /etc/ncheck/agent-ca.pem --require-client-cert
```

Режимы проверки (`ssl.SSLContext.verify_mode`):

| Настройка | Режим | Поведение |
|---|---|---|
| без `client_ca_file` | — | клиентские сертификаты не запрашиваются (как раньше) |
| `client_ca_file` + `require_client_cert = false` | `CERT_OPTIONAL` | переходный режим: сервер проверяет предъявленный сертификат, но не блокирует агентов без него |
| `client_ca_file` + `require_client_cert = true` | `CERT_REQUIRED` | строгий mTLS: агенты без действительного сертификата отклоняются на рукопожатии |

`require_client_cert = true` без `client_ca_file` — ошибка конфигурации:
сервер не стартует (проверять нечем). Строгий режим выбран осознанно:
`CERT_OPTIONAL` позволял бы обходить проверку, просто не предъявляя
сертификат.

#### Настройка агента

```bash
ncheck-agent enroll --server-url https://ncheck.local:8443 \
    --ca-cert agent-ca.pem \
    --client-cert agent-pc-01.pem --client-key agent-pc-01.key
```

Пара сертификата и ключа проверяется до подключения (задаются вместе,
файлы должны существовать), сохраняется в файл состояния агента и
далее используется **во всех** запросах к серверу: регистрация и опрос
заявки, `GET /api/v1/agents/config`, отчёты, статус обновлений и
скачивание сборок. `--ca-cert`/`--insecure` действуют на те же запросы.
Чтобы изменить TLS-параметры, повторите `ncheck-agent enroll --force`.

#### mTLS через reverse proxy (waitress, продакшен)

nginx терминирует TLS и проверяет клиентские сертификаты тем же ЦС:

```nginx
server {
    listen 8443 ssl;
    ssl_certificate     /etc/ncheck/server.pem;
    ssl_certificate_key /etc/ncheck/server.key;

    ssl_client_certificate /etc/ncheck/agent-ca.pem;
    ssl_verify_client on;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
    }
}
```

Агент в этом случае подключается к `https://ncheck.local:8443` с
`--ca-cert` и `--client-cert/--client-key` как обычно — для него схема
защиты не меняется.

#### Рекомендации

- **Отдельный клиентский сертификат на каждого агента** (CN — имя
  компьютера/идентификатор): упрощает аудит и отзыв отдельных агентов.
- **Отзыв**: CRL/OCSP не поддерживаются — отзыв отдельного агента
  означает ротацию клиентского ЦС (перевыпустить `agent-ca.pem`,
  раздать серверу и агентам) и повторную регистрацию; планируйте
  короткий срок жизни клиентских сертификатов (`-days`) заранее.
- **Защита ключей**: `agent-*.key` и `server.key` — права `0600`,
  владелец — пользователь службы; не коммитить в репозиторий
  (в репозитории есть только `config.toml.example`).
- **Постепенное включение**: сначала `client_ca_file` без
  `require_client_cert` (`CERT_OPTIONAL`), убедиться, что все агенты
  отчитываются, затем включить `require_client_cert = true`.
- Проверка рукопожатия:
  `openssl s_client -connect ncheck.local:8443 -CAfile agent-ca.pem \
   -cert agent-pc-01.pem -key agent-pc-01.key`.

### Мониторинг: /metrics (Prometheus)

Сервер отдаёт агрегированные метрики на `GET /metrics` (text exposition
0.0.4, модуль `ncheck/metrics.py`): длительность и результаты сканов,
ошибки обогащения, доставки уведомлений, события аренды планировщика,
аптайм процесса и число устройств. Эндпоинт публичный (как
`/api/health`) — Prometheus скрапит его без API-ключа; данные — только
агрегированные счётчики, без адресов хостов и ключей. Счётчики
обнуляются при перезапуске сервера (Prometheus учитывает это через
`rate()`/resets). Если `/metrics` не нужен публичному сегменту —
ограничьте порт сервера фаерволлом или закройте путём reverse-proxy.
JSON-эквивалент для виджета «Здоровье сервера» на дашборде —
`/api/health-stats` (требует API-ключ, роль viewer).

### Где логи

- Сервис: `journalctl -u ncheck-server -f` (или `-n 50` при проблемах);
- файловые логи серверного скана — в `/var/log/ncheck`
  (`storage.logs_dir` из `/etc/ncheck/config.toml`).

### Обновление

`/opt/ncheck` — это копия кода **без `.git/`** (исключается при
`rsync`), поэтому `git pull` в нём не сработает. Держите клон
репозитория отдельно (например, `~/ncheck-src`) и обновляйте
повторным запуском скрипта из клона:

```bash
cd ~/ncheck-src
git pull
sudo ./deploy/setup_ubuntu.sh --keep-network
```

`--keep-network` берёт подсеть из существующего
`/etc/ncheck/config.toml`, поэтому аргумент сети передавать не нужно
(без этой опции подсеть всё равно требуется аргументом).

Повторный запуск **обновляет код и перезапускает сервис**:
`rsync -a --delete` синхронизирует `/opt/ncheck` с текущим исходником,
`pip install` переустанавливает пакет, конфигурация сохраняется
(кроме `--force`). Данные в `/var/lib/ncheck` скрипт не трогает;
схему БД сервер мигрирует сам при старте (`store.init_server_db`).

## Ручная установка

Подходит для любой Linux-машины (не только Ubuntu):

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap

cd /path/to/NetworkCheck
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install ".[server]"        # Flask + waitress
```

Extras-набор `[server]` (`pyproject.toml`) добавляет `waitress>=3.0` и
`Flask==3.1.3`; ядро зависимостей (`requirements.txt`) тянет scapy,
openpyxl и остальное, нужное для сканирования.

Запуск и проверка:

```bash
ncheck-server init-db                      # схема БД и серверные миграции
ncheck-server serve                        # waitress: host/port из конфигурации
ncheck-server serve --host 127.0.0.1 --port 8080
ncheck-server serve --no-scheduler         # без фонового сетевого скана
```

`serve` по умолчанию берёт `server.host`/`server.port` из конфигурации,
запускает `init-db`, при `server.auto_scan = true` поднимает фоновый
планировщик скана и обслуживает приложение через **waitress** (встроенный
сервер Flask — только запасной путь без установленного waitress).
Конфигурация ищется в порядке: явный путь → `NCHECK_CONFIG` →
`./config.toml` → `$CWD/config.toml` → `~/.config/ncheck/config.toml` → `/etc/ncheck/config.toml`.

### Автономный планировщик (R12)

Периодический скан можно вынести из процесса сервера:
`ncheck-server scheduler` — отдельная служба/cron, которая сканирует
под арендой в SQLite (`scheduler_leases`, серверная миграция v4). Даже
если работают и процесс сервера (`serve` с `auto_scan = true`), и
автономный планировщик, скан выполнит только один — второй пропускает
тик. Конфигурация остаётся безопасной при нескольких копиях сервиса.

cron (скан каждые 10 минут):

```text
*/10 * * * * cd /opt/ncheck && ncheck-server scheduler --once >> /var/log/ncheck-scheduler.log 2>&1
```

служба systemd (постоянный режим; SIGTERM — graceful-остановка):

```ini
[Unit]
Description=NetworkCheck scan scheduler
After=network.target

[Service]
WorkingDirectory=/opt/ncheck
ExecStart=/opt/ncheck/.venv/bin/ncheck-server scheduler
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

В этом случае серверу удобно задать `auto_scan = false` (или запускать
`serve --no-scheduler`) и оставить скан планировщику.

Для ARP-сканирования из-под systemd нужен `CAP_NET_RAW` (см. юнит выше).
При наличии `CAP_NET_RAW` nmap получает `--privileged` и выполняет
полноценный SYN-скан `-sS` без root; без capabilities скан деградирует
до TCP-connect (`-sS` → `-sT`). Адаптация — в
`ncheck.discovery.prepare_nmap_args` и применяется во всех путях.

## Docker и docker-compose

`Dockerfile` — базовый образ `python:3.12-slim`, установка
`pip install ".[server]"`, каталог `/opt/ncheck`:

```dockerfile
ENV NCHECK_DB=/data/ncheck.db \
    NCHECK_SERVER_HOST=0.0.0.0 \
    NCHECK_SERVER_PORT=8080
VOLUME ["/data"]
EXPOSE 8080
CMD ["sh", "-c", "ncheck-server init-db && exec ncheck-server serve"]
```

Запуск через compose:

```bash
docker compose up -d --build
docker compose exec ncheck-server ncheck-server key create --role admin
```

- Дашборд и API: `http://localhost:8080/`; API-ключ — из команды выше.
- Режим «только API» без веб-дашборда: раскомментируйте `NCHECK_SERVER_DASHBOARD: "false"` в `docker-compose.yml` (страница «/» будет отвечать 404).
- Данные — в томе **`ncheck-data`**, смонтированном в `/data`
  (`/data/ncheck.db`).
- Сервису добавлен `cap_add: NET_RAW`, но этого недостаточно для ARP.

### Ограничения ARP из контейнера

Активный ARP-скан из контейнера требует **host-сети Linux**: в
`docker-compose.yml` закомментирован `network_mode: host`. Чтобы включить
активный скан, раскомментируйте `network_mode: host` **и уберите блок
`ports`** — контейнер выйдет в сетевой стек хоста. Без этого работают
дашборд, API агентов и пассивное обнаружение.

## Служба Windows (WinSW)

Каталог `deploy/windows/` содержит конфигурацию WinSW (`WinSW.xml`) и
установщик `install-service.ps1`.

1. Скачайте **WinSW.exe** (v2.x) с
   <https://github.com/winsw/winsw/releases> и положите рядом со скриптом
   как `ncheck-server-service.exe`.
2. Запустите PowerShell **от администратора** в каталоге `deploy/windows/`:

```powershell
.\install-service.ps1
```

Скрипт создаёт `.venv` в корне репозитория (нужен Python 3.11+ в PATH),
ставит пакет с extras `[server]` и выполняет `ncheck-server-service.exe
install` — служба `ncheck-server` регистрируется с автозапуском.

3. Управление:

```powershell
Start-Service ncheck-server
Stop-Service ncheck-server
```

Параметры службы из `WinSW.xml`: исполняемый файл —
`%BASE%\.venv\Scripts\ncheck-server.exe serve`, рабочий каталог `%BASE%`,
логи — `%BASE%\logs` с ротацией (`log mode="roll"`), `stoptimeout` 15 сек,
перезапуск при сбое через 10 сек. Дашборд — `http://127.0.0.1:8080/`;
API-ключ:

```powershell
.venv\Scripts\ncheck-server.exe key create --role admin
```

## Релизы

Workflow `.github/workflows/release.yml` срабатывает на теги `v*`:

1. установка пакета со всеми extras (`[dev,server,agent]`);
2. тесты (`pytest -q`);
3. сборка wheel + sdist (`python -m build`);
4. smoke-тест колеса в чистом venv: `ncheck --version`, затем
   `pip install "<wheel>[server,agent]"` и `--version` у `ncheck-server`
   и `ncheck-agent`;
5. генерация SBOM: `cyclonedx-py environment` (CycloneDX JSON из
   `pyproject.toml`) → `dist/ncheck-<версия>-sbom.cdx.json`;
6. GitHub Release с артефактами из `dist/` (включая SBOM) и
   автогенерируемыми заметками.

Текущий релиз — `v2.2.1`.

## Установка агента

Агенты ставятся отдельно на каждой целевой машине: скрипт
`deploy/install_agent.sh` или вручную `pip install ".[agent]"`.
Подробности — в [docs/agents.md](agents.md).

### Автономная сборка для Windows (без установки Python)

Начиная с релиза **v2.1.2** workflow `Release` собирает на Windows-ранере
портативный агент `ncheck-agent-win64-<версия>.zip` (PyInstaller onedir:
`ncheck-agent.exe` + `_internal/` + `enroll.bat`, `run-agent.bat`,
`install-service.cmd`, `install-service.ps1`, `ncheck-agent-service.exe`/
`.xml` (WinSW), легаси `install-task.cmd`/`install-task.ps1`, README) и
прикрепляет его к GitHub Release. Python на целевой машине устанавливать
не нужно.

Тот же workflow собирает и **инсталлятор** `ncheck-agent-setup-<версия>.exe` (Inno Setup): двойной щелчок → UAC → агент в Program Files, установка службы «NetworkCheck Agent» (WinSW, SYSTEM) и окно регистрации на сервере (enroll.bat) сразу после установки. Тихий режим: `setup.exe /SILENT` (или `/VERYSILENT`); удаление останавливает и удаляет службу. Шаблон — `deploy/windows/installer/networkcheck-agent.iss`; сборка автоматически, если на машине сборки есть ISCC (Inno Setup 6). WinSW включается в сборку автоматически (скачивание с проверкой SHA-256; офлайн-сборка — `--winsw <путь>`).

1. Скачайте zip из [релизов](https://github.com/evlx87/NetworkCheck/releases)
   и распакуйте каталог `ncheck-agent` (например, в `C:\ncheck-agent`).
2. Запустите `enroll.bat` и укажите IP-адрес сервера и порт (пусто —
   8080): агент отправит заявку и будет ждать одобрения. На сервере
   выполните `ncheck-server agent pending`, затем
   `ncheck-server agent approve <id>`.
3. Для постоянной работы — `install-service.cmd` от администратора (UAC
   запрашивается автоматически): агент устанавливается **службой Windows**
   «NetworkCheck Agent» (WinSW) — фоновый режим, автозапуск при включении,
   перезапуск при сбое; легаси-задача Планировщика удаляется автоматически.
   Для быстрой проверки — `run-agent.bat`. Файл состояния и логи службы —
   в `C:\ProgramData\NetworkCheck\`.

Состав архива и команды — в README внутри каталога `ncheck-agent`.

Сборка вручную (Windows x64, Python 3.11+):

```powershell
python -m pip install pyinstaller
python -m pip install --no-deps dist\ncheck-<версия>-py3-none-any.whl
python -m pip install requests platformdirs ifaddr
python deploy\windows\build_agent.py
# результат: agent-dist\ncheck-agent-win64-<версия>.zip
# + ncheck-agent-setup-<версия>.exe, если установлен Inno Setup 6
```
