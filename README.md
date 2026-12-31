# NetworkCheck

[![CI](https://github.com/evlx87/NetworkCheck/actions/workflows/ci.yml/badge.svg)](https://github.com/evlx87/NetworkCheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)

**NetworkCheck** — консольный сканер локальной IPv4-сети для инвентаризации устройств, наблюдения за изменениями и формирования отчётов.

Пакет умеет обнаруживать хосты через ARP и пассивный трафик, обогащать профили устройств, сканировать порты и баннеры, классифицировать оборудование, вести реестр и историю сканов, строить Excel/JSON/PDF/HTML-отчёты, а также хранить устройства и их активы в SQLite.

> Версия: `2.3.1`. Основная среда — Linux и WSL2 с mirrored-сетью.

> 🔒 **Приватность по умолчанию**: дашборд и API слушают только `127.0.0.1`; внешний адрес (`0.0.0.0`/LAN) требует явного `--allow-remote`. Подробности — в разделе [«Безопасность и приватность»](#безопасность-и-приватность).

## Возможности

- **ARP-обнаружение** хостов в IPv4-подсети: сканирование чанками, определение нескольких MAC на одном IP (конфликт адресов).
- **Пассивное обнаружение** по mDNS, SSDP, LLMNR и NetBIOS.
- **Обогащение профиля**: HostLens, OUI-производитель по MAC, reverse DNS, Windows DNS и NetBIOS в WSL.
- **Сканирование портов** через `python-nmap`, включая параллельный batch-режим.
- **Баннеры и сервисы**: HTTP, TLS-сертификаты, SSH/FTP/SMTP/VNC/MySQL, SSDP/UPnP, TTL, SNMP v2c, SMB.
- **Классификация устройств** по открытым портам и производителю с оценкой уверенности.
- **Реестр и история**: SQLite (`ncheck.db`) — единый источник истины; JSON-реестр и JSON-история мигрируются в базу при первом запуске.
- **Отчёты**: Excel, JSON, PDF и автономный HTML-дашборд; сравнение с предыдущим сканом и выгрузка изменений.
- **Отчёт о свободных IP**: честные статусы адресов (занят/подозрителен/зарезервирован/свободен), связные свободные блоки, CLI `ncheck free-ips`, API и вкладка дашборда; уведомление о заполнении подсети.
- **Инспекция одного или нескольких IP** без изменения реестра и истории.
- **SQLite и активы**: учёт устройств, инвентарные номера, кабинеты, ответственные, экспорт CSV/JSON.
- **Клиент-администратор (GUI, Windows)**: программа `ncheck-admin-gui` (PySide6) для работы с сервером через `/api/admin/v1/*` — сводный дашборд «Обзор» (KPI-карточки сервера), одобрение заявок на регистрацию, агенты и токены, интервалы отчётов, API-ключи, сборки (загрузка по HTTP), отчёты, события, push-триггер обновлений; безголовое ядро покрыто тестами (направление 6.4).
- **Ретенция и агрегаты**: месячные агрегаты `monthly_stats` (онлайн%,
  устройства, события) и сжатие старых строк `scan_devices` с сохранением
  трендов (направление 3, п. 3.4).
- **Топология сети**: SNMP-опрос управляемых коммутаторов (ifTable/FDB) —
  привязка устройств к портам, здания/стойки в активах (направление 5,
  п. 5.3).
- **Распределённое сканирование**: сервер назначает подсети
  enrolled-агентам, агенты сканируют свои сегменты (в т.ч. за NAT)
  (направление 5, п. 5.1).
- **Наблюдаемость и эксплуатация**: `/metrics` (Prometheus) и счётчики
  здоровья сервера (п. 3.2), планировщик backup БД с ротацией и проверкой
  `PRAGMA integrity_check` (п. 3.3).
- **Безопасность**: хеш-цепочка журнала аудита (п. 4.1), mTLS для агентов
  (п. 4.2), предупреждение об истечении API-ключей (п. 4.4), права 0600
  на файл БД (п. 4.5), серверная сессия дашборда (п. 4.8).
- **Мультиязычность дашборда**: русский и английский, переключатель в
  шапке (направление 5, п. 5.6).

## Содержание

- [Требования](#требования)
- [Установка](#установка)
- [Развёртывание на Ubuntu Server](#развёртывание-на-ubuntu-server)
- [Быстрый старт](#быстрый-старт)
- [WSL2](#wsl2)
- [Команды CLI](#команды-cli)
- [Конфигурация](#конфигурация)
- [Файлы и данные](#файлы-и-данные)
- [Отчёты](#отчёты)
- [SQLite и активы](#sqlite-и-активы)
- [Архитектура](#архитектура)
- [Упаковка и дистрибуция](#упаковка-и-дистрибуция)
- [Разработка и тесты](#разработка-и-тесты)
- [Безопасность и приватность](#безопасность-и-приватность)
- [Ограничения](#ограничения)
- [Диагностика проблем](#диагностика-проблем)
- [Направления развития](#направления-развития)
- [Проектная документация](docs/index.md) — справочники по подсистемам: архитектура, данные, конфигурация, API, CLI, отчёты, развёртывание, агенты, безопасность, разработка, диагностика

## Требования

- Python **3.11+** (закреплённые зависимости требуют актуальных версий; CI проверяет 3.11–3.13).
- Linux или WSL2. Для WSL2 рекомендуется mirrored networking.
- `nmap` — для сканирования портов.
- `nmblookup` из `samba-common-bin` — для NetBIOS-имён (опционально).
- `snmpget` из `snmp` — для SNMP-опроса (опционально).
- PowerShell в Windows — для DNS-резолвинга из WSL (опционально).
- Права root (`sudo`) — для ARP и SYN-сканирования.

## Установка

### Debian/Ubuntu и WSL2

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap samba-common-bin snmp iproute2
```

### Виртуальное окружение

```bash
cd /path/to/NetworkCheck
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
```

Команда `pip install -e .` устанавливает зависимости из `requirements.txt` в редакторском режиме и создаёт консольные команды `ncheck`, `ncheck-server` и `ncheck-agent`. Для разработки и линтера: `pip install -e ".[dev]"`.

Для продакшена (WSGI-сервер) — установите серверный набор:

```bash
pip install -e ".[server]"
```

Серверный набор добавляет `Flask` (API) и `waitress` (production WSGI-сервер); фоновый скан остаётся в `ncheck-server`: в процессе сервера либо автономным планировщиком `ncheck-server scheduler` (служба/cron, аренда в SQLite — R12). Обычный `pip install -e .` не тянет `waitress` — это осознанно: серверные зависимости не нужны на клиенте-сканере.

Проверка установки:

```bash
ncheck --help
ncheck --version
ncheck --show-config
ncheck-server --version
ncheck-agent --version
```

Без активации окружения используйте `.venv/bin/ncheck` или `.venv/bin/python -m ncheck`.

## Развёртывание на Ubuntu Server

Скрипт `deploy/setup_ubuntu.sh` разворачивает сервер NetworkCheck «под ключ»
на виртуальной машине с Ubuntu Server 22.04/24.04. При запуске он принимает
адрес сети и маску — в CIDR-нотации или двумя аргументами:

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

### Что делает скрипт

1. Устанавливает системные зависимости (`python3`, `python3-venv`,
   `python3-pip`, `nmap`, `iproute2`, `rsync`). На Ubuntu 22.04, если Python
   < 3.11, дополнительно ставит Python 3.12 из PPA deadsnakes.
2. Копирует проект в `/opt/ncheck` и создаёт виртуальное окружение.
3. Устанавливает пакет с extras `[server]` — WSGI-сервер `waitress`.
4. Создаёт системного пользователя `ncheck` и каталоги: `/etc/ncheck`
   (конфигурация), `/var/lib/ncheck` (SQLite), `/var/log/ncheck`.
5. Генерирует `/etc/ncheck/config.toml` с указанной сетью; существующая
   конфигурация не перезаписывается (если не задан `--force`).
6. Устанавливает и запускает systemd-сервис `ncheck-server` с ограничением
   `CAP_NET_RAW` (нужно для ARP-сканирования и `nmap -sS`). Первый скан
   стартует сразу после запуска.

### Опции скрипта

| Опция | Назначение | По умолчанию |
|---|---|---|
| `--port N` | порт дашборда/API | `8080` |
| `--host ADDR` | адрес интерфейса (`0.0.0.0` — принимать агентов из сети, `127.0.0.1` — только локально) | `0.0.0.0` |
| `--interval N` | период фонового сетевого скана, секунды | `600` |
| `--no-auto-scan` | не запускать фоновый скан | — |
| `--force` | перезаписать `/etc/ncheck/config.toml` | — |

### После установки

- Дашборд и API: `http://<IP-сервера>:8080/`.
- Логи сервиса: `journalctl -u ncheck-server -f`.
- Повторный запуск скрипта обновляет код и перезапускает сервис.

### Подключение агентов

Регистрация — через заявку с одобрением на сервере: секреты на
клиентской машине не вводятся.

На целевой машине установите агент NetworkCheck:

```bash
pip install ".[agent]"
```

и выполните:

```bash
ncheck-agent enroll --server-url http://<IP-сервера>:8080
ncheck-agent run --interval 300
```

Агент отправит заявку и будет ждать одобрения. На сервере:

```bash
ncheck-server agent pending       # заявки: имя ПК, ОС, IP, сроки
ncheck-server agent approve <ID>  # одобрить заявку — агент получит токен сам
ncheck-server agent reject <ID>   # отклонить заявку
```

Управление агентами:

```bash
ncheck-server agent list          # агенты и их статусы
ncheck-server agent rotate <ID>   # ротация постоянного токена агента
ncheck-server agent revoke <ID>   # отозвать агента (закрыть доступ)
```

Постоянный токен агента может иметь срок жизни
(`server.agent_token_ttl_days`). Отозванный или истёкший токен — 401
с инструкцией повторной регистрации; агент останавливает цикл с тем
же уточнением.

### Аутентификация API и роли (RBAC)

Чтение сервера (`/api/*`, кроме `/api/health` и эндпоинтов агентов
`/api/v1/agents/*`) требует API-ключ (этап 4.1). Ключи выпускаются на
сервере и показываются один раз — в БД хранится только их SHA-256-хеш:

```bash
ncheck-server key create --role admin --label "консоль админа"
ncheck-server key create --role viewer --label "дашборд склада" --expires-days 90
ncheck-server key list
ncheck-server key revoke 3
```

Роли (уровни доступа растут: viewer < operator < admin):

| Роль | Что может |
|---|---|
| `viewer` | чтение устройств, агентов, сканов, событий и сводки |
| `operator` | viewer + выгрузка данных (`/api/export/*`) |
| `admin` | operator + журнал аудита (`/api/audit`) |

Ключ передаётся заголовком `Authorization: Bearer nk_...`. Без ключа
API отвечает 401, с недостаточной ролью — 403. Неудачные
аутентификации, выпуск/отзыв ключей и экспорты пишутся в журнал
аудита; срок хранения — `server.audit_retention_days` (по умолчанию
90 дней, 0 — не удалять).

В веб-дашборде ключ вводится в форме входа сверху: сервер создаёт
серверную сессию (httpOnly-cookie `ncheck_session`, TTL —
`server.session_ttl_hours`), ключ в браузере не хранится (п. 4.8).
Токены агентов (`agnt_`, выдаются
при одобрении заявки регистрации) — отдельный контур отчётов,
к ключам RBAC не относятся.

Отключить аутентификацию можно только в доверенной локальной сети:

```toml
[server]
auth_required = false
```

### Клиент-администратор (GUI)

Для администратора Windows есть графическая программа поверх
управленческого API `/api/admin/v1/*` (направление 6.4).
Установка с extra-зависимостью (PySide6 ≥ 6.6):

```bash
pip install "ncheck[gui]"
ncheck-admin-gui --url http://192.168.1.10:8080 --key nk_...
```

Без аргументов программа спросит адрес и ключ в диалоге подключения и
запомнит их в настройках Qt. Приоритет источников: аргументы →
переменные окружения `NCHECK_SERVER_URL` / `NCHECK_ADMIN_KEY` →
сохранённые настройки.

Вкладки:

| Вкладка | Возможности |
|---|---|
| Обзор | KPI-карточки сервера: агенты, устройства, сканы, истекающие ключи, целевая сборка, версия и аптайм; клик по карточке — переход на соответствующую вкладку |
| Заявки | список pending-заявок, одобрение (с меткой) и отклонение |
| Агенты | статусы, ротация и отзыв токенов, интервал отчётов агента, push-триггер обновления |
| API-ключи | выпуск (роль, метка, срок) и отзыв; сырой ключ показывается один раз |
| Сборки | загрузка сборки по HTTP (версия, заметки, promote), назначение целевой и удаление |
| Отчёты | история сканов, скачивание отчёта (html/xlsx/json/pdf) в файл |
| События | журнал событий с фильтром по типу |
| Настройки | глобальные настройки и настройки конкретного агента, эффективная конфигурация |

Одноразовые секреты (новый токен агента, сырой API-ключ) показываются
ровно один раз в диалоге и нигде не сохраняются. Активная вкладка
обновляется автоматически каждые 30 секунд; ошибки сервера видны в
строке состояния. Ядро программы (`ncheck/admin_gui/core.py`) не зависит
от Qt и покрыто тестами. Полный набор направления 6.4 реализован:
заявки, агенты, ключи, сборки (загрузка по HTTP), настройки, отчёты,
события и push-триггер обновлений.

### Уведомления о событиях сети

Сетевые события (конфликты IP, новые устройства, уход в offline,
заполнение подсети выше порога `free_ips.notify_threshold` — `SUBNET_BUSY`,
истечение TLS-сертификатов) пишутся в таблицу `events` и показываются
на вкладке «События / алерты» дашборда; состояние подсетей — также на
вкладке «Свободные IP». По ним сервер рассылает уведомления через
настроенные каналы — webhook, e-mail (SMTP) или Telegram. Секция конфигурации:

```toml
[notifications]
enabled = true
events = ["IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE", "SUBNET_BUSY", "CERT_EXPIRING"]
dedup_window_hours = 24          # окно дедупликации событий
webhook_url = "https://example.com/hook"   # POST JSON
webhook_timeout_seconds = 10
# smtp_host/smtp_from/smtp_to — канал e-mail; smtp_* — SMTP-настройки
# telegram_bot_token + telegram_chat_id — канал Telegram
```

Порог события об истечении сертификата задаётся отдельно:
`[certificates] warn_days` (по умолчанию 30) — если срок действия
TLS-сертификата устройства попадает в этот порог (или уже истёк),
пишется событие `CERT_EXPIRING`.

Дедупликация двухуровневая: одно и то же состояние не создаёт дубль
события в окне `dedup_window_hours`, а событие не доставляется в один
канал дважды (таблица `notification_log`). Ошибки доставки не роняют скан.

Проверить каналы и конфигурацию можно командой:

```bash
ncheck-server notify-test
```

## Быстрый старт

1. Проверьте окружение. Диагностика делает пробный ARP-запрос к первому хосту подсети:

```bash
sudo .venv/bin/ncheck --check
```

2. Посмотрите итоговую конфигурацию:

```bash
.venv/bin/ncheck --show-config
```

3. Запустите полный скан с портами, пассивным наблюдением и отчётами:

```bash
mkdir -p reports
sudo .venv/bin/ncheck \
  --subnet 172.30.96.0/20 \
  --passive-timeout 15 \
  --enable-ports \
  --output reports/network_report.xlsx \
  --json reports/report.json \
  --html reports/dashboard.html \
  --log scan.log
```

Результаты по умолчанию:

| Результат | Путь |
|---|---|
| Excel-отчёт | `network_report.xlsx` или путь из `--output` |
| JSON | только при указании `--json` |
| HTML-дашборд | только при указании `--html` |
| Реестр устройств, история сканов и база | `ncheck.db` (SQLite) |
| Лог | только при указании `--log`; имя без пути → `logs/` |

Флаг `--log scan.log` создаёт `logs/scan.log`. Явный путь с каталогом создаёт этот каталог.

Логи пишутся в `stderr` через стандартный `logging` (логгер `ncheck`), а не в `stdout` — итоговая сводка скана по-прежнему печатается в `stdout`:

- по умолчанию — уровень `INFO` (фазы скана, предупреждения);
- `-v` / `--verbose` — `DEBUG` (в том числе построчные детали обогащения и прогресс ARP);
- `-q` / `--quiet` — только `WARNING` и ошибки (итоговая сводка при этом остаётся);
- `--log FILE` — дополнительно записать лог в файл (формат с отметкой времени, уровнем и именем модуля); `-v/-q` и `--log` можно комбинировать, `-v` и `-q` взаимоисключающи.

## WSL2

Для ARP-сканирования реальной локальной сети виртуальный интерфейс WSL должен видеть тот же L2-сегмент. В WSL2 с NAT обычно видны только виртуальные адреса, поэтому используйте mirrored networking.

В Windows создайте или измените `%UserProfile%\.wslconfig`:

```ini
[wsl2]
networkingMode=mirrored
```

Затем перезапустите WSL из Windows:

```powershell
wsl --shutdown
```

После запуска WSL снова проверьте окружение:

```bash
sudo .venv/bin/ncheck --check
```

Особенности WSL:

- Broadcast-трафик для пассивного обнаружения может не доходить до виртуального интерфейса — это ограничение платформы, а не ошибка сканера.
- Windows DNS через `Resolve-DnsName` и NetBIOS через `nmblookup` используются как fallback при незаполненном имени хоста.
- `--iface` влияет на пассивное прослушивание. Маршрутизацию ARP/Scapy и HostLens нужно проверять через `--check`.

## Команды CLI

Точки входа эквивалентны: `ncheck`, `.venv/bin/ncheck`, `.venv/bin/python -m ncheck`.

### Полный скан подсети

```bash
sudo .venv/bin/ncheck --subnet 192.168.1.0/24
sudo .venv/bin/ncheck -s 192.168.1.0/24 --enable-ports --passive-timeout 10
```

Основные параметры:

| Параметр | По умолчанию | Назначение |
|---|---|---|
| `-s`, `--subnet CIDR` | `scan.subnet` = `172.30.96.0/20` | Сканируемая IPv4-подсеть |
| `-f`, `--history-file FILE` | `scan_history.json` | Устаревший путь к JSON-истории (история хранится в SQLite) |
| `-k`, `--known-file FILE` | `known_devices.json` | Устаревший путь к JSON-реестру (реестр хранится в SQLite) |
| `-o`, `--output FILE` | `network_report.xlsx` | Основной Excel-отчёт |
| `--enrich-mode {fast,normal,deep}` | `fast` | Глубина обогащения HostLens |
| `--passive-timeout N` | `0` | Секунд пассивного прослушивания; `0` — выключено |
| `--iface IFACE` | авто | Интерфейс для пассивного обнаружения |
| `--enable-ports` | выключено | Включить nmap, баннеры, SNMP, SMB, LLMNR |
| `--ports RANGE` | `1-1000` | Диапазон портов для nmap |
| `--nmap-args ARGS` | `-T4 -sS` | Дополнительные аргументы nmap |
| `--no-save` | выключено | Не обновлять реестр, историю и SQLite |
| `--json FILE` | — | Дополнительный JSON-отчёт |
| `--html FILE` | — | Дополнительный HTML-дашборд |
| `--pdf FILE` | — | Дополнительный PDF-отчёт по скану |
| `--log FILE` | — | Дополнительно писать лог в файл (имя без пути → `logs/`) |
| `-v`, `--verbose` | выключено | Подробный лог: `DEBUG` в `stderr` |
| `-q`, `--quiet` | выключено | Тихий режим: только `WARNING` и ошибки в `stderr` |
| `--check` | — | Диагностика окружения и выход |
| `--show-config` | — | Показать активную конфигурацию и выход |

Без `--enable-ports` выполняются ARP, пассивное обнаружение, обогащение профилей и резолвинг имён. Сканирование портов, сбор баннеров, SNMP, SMB и LLMNR в полном скане выполняются только с `--enable-ports`.

Без root CLI автоматически заменяет SYN-скан `-sS` на TCP-connect `-sT`, если находит его в `--nmap-args`.

При обычном полном скане без `--no-save`:

1. Реестр известных устройств читается из SQLite (`devices`, `mac_addresses`; последний профиль — из `scan_devices.raw_json`); из него отсеиваются записи старше срока хранения.
2. Снимок сохраняется в SQLite (`scan_runs`, `scan_devices`, `events`), устройства — в `devices` и `mac_addresses`.
3. Строятся отчёты; сравнение делается с последним снимком из БД до добавления текущего; таймлайн HTML строится по истории из БД.

С `--no-save` отчёты всё равно формируются, но база не изменяется. JSON-реестр и JSON-история сканом не читаются и не пишутся (см. раздел «Файлы и данные»).

### Инспекция IP

```bash
sudo .venv/bin/ncheck --ip 192.168.1.10
sudo .venv/bin/ncheck 192.168.1.10,192.168.1.20 \
  --output reports/inspect.xlsx \
  --json reports/inspect.json
```

Можно указать один адрес позиционно, через `--ip` или несколько адресов через запятую. Инспекция:

- делает ARP-проверку и пассивное прослушивание;
- обогащает профиль, ищет имена через DNS/NetBIOS/LLMNR;
- сканирует порты и собирает баннеры, SNMP, SMB;
- классифицирует устройство и показывает статистику по IP из истории;
- сохраняет Excel-лист «Инспекция IP» и, при `--json`, JSON.

Инспекция только читает реестр и историю (статистика по IP берётся из SQLite) и **ничего не записывает**. HTML в этом режиме не формируется.

Особенности режима: значение `fast` для `--enrich-mode` автоматически повышается до `deep`; диапазон портов, совпадающий с обычным значением по умолчанию (`scan.ports`), заменяется на `scan.inspect_ports` (`1-65535`). Чтобы ограничить порты, укажите явный диапазон, отличный от обычного default, например `--ports 1-500`. Без root `-sS` также заменяется на `-sT`.

Некорректный IP не прерывает обработку остальных адресов: в отчёте для него будет строка с ошибкой.

### Служебные команды

```bash
.venv/bin/ncheck --help
.venv/bin/ncheck --show-config
sudo .venv/bin/ncheck --check
```

`--check` возвращает код 0, если пробный ARP-запрос получил ответ, и 1 иначе.

## Конфигурация

Конфигурация ищется в порядке:

1. Путь, явно переданный в `settings.load_config(path)` / `find_config_file(path)`.
2. `NCHECK_CONFIG`.
3. `./config.toml`.
4. `$CWD/config.toml`.
5. `~/.config/ncheck/config.toml`.
6. `/etc/ncheck/config.toml` (системная установка).

Если явно переданный путь не существует, выбрасывается `FileNotFoundError`. Пример конфигурации — `config.toml.example`. Скопируйте его в `config.toml` и измените значения. Относительные пути в конфигурации разрешаются от текущего рабочего каталога.

Приоритет значений: встроенные значения → `config.toml` → переменные окружения → аргументы CLI.

<!-- NETWORKCHECK:CONFIG-SNIPPET:START -->
Пример `config.toml` — синхронизирован с `settings.DEFAULT_CONFIG`
(генератор: `scripts/gen_config_example.py`; правьте дефолты в коде
или карту комментариев в скрипте, но не этот блок вручную):

```toml
[scan]
# Целевая подсеть для сканирования
subnet = "172.30.96.0/20"
# Список подсетей для сканирования (этап 3.5). Если заполнен — сканируются
# все перечисленные сети (по отдельности, данные не смешиваются); при пустом
# списке используется subnet. Переменная окружения: NCHECK_SUBNETS (через
# запятую). Идентификация устройств общая: сначала по MAC, затем по IP.
subnets = []
# subnets = ["172.30.96.0/20", "192.168.50.0/24"]
# IPv6-подсети тоже допустимы (этап 3.6): обнаружение пассивное —
# по NDP/mDNS-трафику за passive_timeout секунд; при 0 используется 15 с.
# subnets = ["2001:db8::/64"]
# Пассивное наблюдение в секундах.
# 0 — отключено.
passive_timeout = 0
# Диапазон портов для обычного скана
ports = "1-1000"
# Аргументы для nmap
nmap_args = "-T4 -sS"
# Диапазон портов для режима инспекции --ip
inspect_ports = "1-65535"
# Режим обогащения: fast | normal | deep
enrich_mode = "fast"

[storage]
# Файл истории сканирований
# (legacy: только для миграции в SQLite)
history_file = "scan_history.json"
# Файл известных устройств
# (legacy: только для миграции в SQLite)
known_devices_file = "known_devices.json"
# Каталог журналов
logs_dir = "logs"
# Файл базы данных SQLite — единый источник истины
database = "ncheck.db"

[reports]
# Отчёт Excel по умолчанию
default_excel = "network_report.xlsx"

[backup]
# Периодическое резервное копирование базы данных
# (направление 3, п. 3.3): копия через SQLite backup API в
# каталог backup.dir с проверкой PRAGMA integrity_check до и
# после копии и ротацией (хранится keep последних копий).
# Запускается вместе с сервером (serve); ручной запуск —
# ncheck db backup (пригодится и для cron).
enabled = false
# Периодичность резервных копий, часы.
interval_hours = 24
# Сколько последних копий хранить; старые при ротации
# удаляются (сортировка по времени в имени файла).
keep = 7
# Каталог резервных копий; пусто — каталог backups рядом с
# файлом базы (storage.database).
dir = ""
# Проверка PRAGMA integrity_check перед копированием и после
# создания копии: при проблеме исходной базы копия не
# создаётся, неудачная копия удаляется.
integrity_check = true

[scan_dispatch]
# Распределённое сканирование агентами (пункт 5.1 плана
# развития): сервер назначает подсети enrolled-агентам,
# агенты сканируют свои сегменты и отправляют результаты
# на сервер (GET /api/v1/agents/scan-tasks и POST
# /api/v1/agents/scan-results). Назначения — через
# ncheck-server scan-dispatch или API /api/admin/v1/
# scan-dispatch/assignments. false — сервер не выдаёт
# агентам сегменты (функция выключена по умолчанию).
enabled = false
# Время жизни заявки сегмента на агента, секунды: если
# результат не пришёл за этот срок, назначение может быть
# выдано снова (агент мог упасть между получением задачи
# и отправкой отчёта). Переменная окружения:
# NCHECK_SCAN_DISPATCH_CLAIM_TTL.
claim_ttl_seconds = 3600

[server]
# Адрес и порт встроенного HTTP-сервера.
# 127.0.0.1 — только локально; 0.0.0.0 — принимать агентов из сети.
host = "127.0.0.1"
port = 8080
# Отдельный порт только для эндпоинтов агентов
# (/api/v1/agents/*) — сетевая изоляция контура агентов
# от дашборда/API. 0 — выключено (один порт, как раньше).
# При включении serve поднимает второй слушатель: в файрволе
# открывайте его только для сегмента агентов. Флаг:
# serve --agents-port N; окружение NCHECK_SERVER_AGENTS_PORT.
agents_port = 0
# Периодичность фонового сетевого скана сервера, секунды.
scan_interval_seconds = 600
# Через сколько секунд без отчёта агент считается offline.
agent_stale_after_seconds = 900
# Интервал отчётов агента по умолчанию, секунды
# (направление 6.2). Сервер отдаёт его агенту через
# GET /api/v1/agents/config; переопределение — в БД:
# ncheck-server agent config set report_interval_seconds N
# [--agent ID].
agent_report_interval_seconds = 300
# Запускать ли фоновый сетевой скан вместе с сервером.
# false — скан можно вынести в автономный планировщик
# ncheck-server scheduler (служба/cron, аренда — R12).
auto_scan = true
# Сканировать ли открытые порты в фоновых сканах сервера
# (serve/scheduler). Результат виден в дашборде: колонка
# «Порты» в активах, карточка устройства, отчёты по скану.
# Требует установленный nmap; переопределяется флагом
# --enable-ports. Переменная окружения:
# NCHECK_SERVER_AUTO_SCAN_PORTS.
auto_scan_ports = false
# Включать ли веб-дашборд («/») вместе с API.
# false — режим «только API»: страница дашборда не отдаётся
# (404), работают только /api/*. Переменная окружения:
# NCHECK_SERVER_DASHBOARD; флаг команды serve --no-dashboard.
dashboard_enabled = true
# Сколько последних отчётов агента хранить в agent_reports.
report_history_limit = 100
# Требовать ли API-ключ (RBAC) для чтения /api/* (этап 4.1).
# Ключи выпускаются командой ncheck-server key create; дашборд
# спрашивает ключ в форме входа (п. 4.8: серверная сессия,
# ключ в браузере не хранится). Токены агентов
# (/api/v1/agents/*) — отдельный контур, к ним не относится.
# false — открытая модель, только для доверенной сети.
auth_required = true
# Срок хранения журнала аудита в днях: неудачные аутентификации,
# выпуск/отзыв ключей, экспорты данных. 0 — записи не удалять.
audit_retention_days = 90
# Rate limiting /api/* и регистрации (этап 4.2): при превышении — 429
# с заголовком Retry-After. Лимиты считаются по IP в рамках процесса.
rate_limit_enabled = true
api_rate_limit_per_minute = 300
enroll_attempts = 10
enroll_window_minutes = 15
enroll_request_ttl_hours = 24
# Срок жизни постоянного токена агента в днях; 0 — бессрочно (этап 4.2).
# Ротация и отзыв: ncheck-server agent rotate/revoke.
agent_token_ttl_days = 0
# Срок жизни серверной сессии дашборда в часах (пункт 4.8):
# вход по API-ключу (POST /api/login) создаёт сессию с
# httpOnly-cookie; срок продлевается по активности.
session_ttl_hours = 12
# mTLS для агентов (направление 4, п. 4.2): клиентский ЦС,
# которым сервер проверяет сертификаты агентов. Применяется
# встроенным TLS-сервером: waitress TLS не терминирует —
# в продакшене TLS можно терминировать reverse proxy
# (пример с ssl_verify_client — docs/deployment.md,
# раздел «mTLS для агентов»).
[server.ssl]
# PEM-файл клиентского ЦС (проверка сертификатов
# агентов). Пустая строка — проверка выключена.
# Флаг: serve --client-ca FILE; окружение:
# NCHECK_SERVER_CLIENT_CA.
client_ca_file = ""
# client_ca_file = "/etc/ncheck/agent-ca.pem" (абсолютный путь на машине сервера)
# true — клиентский сертификат агента обязателен
# (строгий mTLS, CERT_REQUIRED; без client_ca_file
# сервер не стартует). false + client_ca_file —
# переходный режим: проверяем предъявленный
# сертификат, но не блокируем агентов без него.
# Флаг: serve --require-client-cert; окружение:
# NCHECK_SERVER_REQUIRE_CLIENT_CERT.
require_client_cert = false

[retention]
# Сколько дней хранить запись об устройстве, если оно не появлялось
# в сети; более давние записи отсеиваются при чтении реестра.
known_retention_days = 90
# Направление 3, п. 3.4 «Retention/rollup»: общий выключатель
# периодической задачи ретенции в фоне сервера (serve) — роллапа
# месячных агрегатов (monthly_stats) и сжатия старых строк
# scan_devices. False (по умолчанию) — по расписанию ничего не
# выполняется и ничего не удаляется; ручной запуск — CLI
# `ncheck db retention`.
enabled = false
# Считать/поддерживать месячные агрегаты monthly_stats
# (идемпотентный пересчёт/добор месяцев). При выключенном rollup
# агрегаты за удаляемые сжатием месяцы всё равно пересчитываются
# перед удалением строк — тренды не теряются.
rollup = true
# Сколько месяцев истории scan_devices хранить; 0 — не удалять
# (консервативный дефолт). Строки сканов старше срока удаляются
# после пересчёта агрегатов за эти месяцы; scan_runs сохраняется.
scan_devices_keep_months = 0
# Периодичность задачи ретенции в фоне сервера, часы.
interval_hours = 24

[topology]
# Топология и локация (направление 5, п. 5.3): SNMP-опрос
# управляемых коммутаторов (ifTable + FDB-таблица моста) после
# серверного скана и привязка устройств к портам коммутаторов.
# false (по умолчанию) — опрос только вручную:
# ncheck topology poll.
enabled = false
# IP управляемых коммутаторов для опроса (списком).
# switches = ["10.0.0.1", "10.0.0.2"]
switches = []
# Community SNMP v2c; перебираются по очереди.
communities = ["public"]
# Таймаут SNMP-запроса, секунды.
timeout = 2

[free_ips]
# Адреса, исключаемые из «свободных» в отчёте free-ips: шлюзы,
# DHCP-пулы, серверное оборудование. Форматы: одиночный адрес
# («10.0.0.1»), CIDR («10.0.0.0/28») и диапазон через дефис
# («10.0.0.10-10.0.0.20»). Применяются ко всем подсетям.
reserved = []
# Порог занятости подсети (доля 0..1): при превышении
# после скана фиксируется событие SUBNET_BUSY и
# отправляется уведомление; <= 0 — проверка отключена.
notify_threshold = 0.85

[certificates]
# Направление 2, п. 2.3: порог предупреждения об истечении
# TLS-сертификатов, дни. Если сертификат истекает в пределах этого
# срока (или уже истёк), пишется событие CERT_EXPIRING
# (дедупликация — notifications.dedup_window_hours).
# Переменная окружения: NCHECK_CERT_WARN_DAYS.
warn_days = 30

[agent-updates]
# Подгрузка сборок агентов из репозитория (план v2.4.x,
# п. 4.5): дополнительный источник сборок agent_builds —
# GitHub Releases репозитория (asset-ы
# ncheck-agent-win64-*.zip). Формат "owner/name";
# пусто — синхронизация выключена. Ручной запуск —
# ncheck-server agent build sync, кнопка «Сборки»
# клиент-администратора или POST /api/admin/v1/builds/sync.
source_repo = ""
# Имя переменной окружения с GitHub-токеном: для
# приватных репозиториев и обхода лимитов API. Токен в
# конфиг не хранится; пусто — анонимные запросы.
token_env = ""
# Фоновая синхронизация вместе с сервером (serve); по
# умолчанию выключена. Аренда db-build-sync исключает
# дубли между процессами сервера.
auto_sync = false
# Периодичность фоновой синхронизации, часы.
interval_hours = 24

[notifications]
# Уведомления о сетевых событиях (этап 3.3): конфликты IP, новые
# устройства, уход в offline, заполнение подсети (SUBNET_BUSY),
# истекающие TLS-сертификаты (п. 2.3).
# События берутся из таблицы events; доставка дедуплицируется.
# Канал включается заполнением полей ниже.
enabled = true
# Типы событий, о которых уведомляем; SUBNET_BUSY —
# заполнение подсети выше free_ips.notify_threshold,
# CERT_EXPIRING — истекающие TLS-сертификаты.
events = ["IP_CONFLICT", "DEVICE_NEW", "DEVICE_OFFLINE", "SUBNET_BUSY", "CERT_EXPIRING", "SSH_KEY_CHANGED", "API_KEY_EXPIRING"]
# Окно дедупликации событий, часы: повторное то же состояние не создаёт
# новое событие чаще, чем раз в окно.
dedup_window_hours = 24
# Webhook: POST JSON {"source", "subject", "text", "event"} на URL.
webhook_url = ""
# Таймаут вебхука, секунды.
webhook_timeout_seconds = 10
# E-mail через SMTP. Канал включается, если заполнены все поля.
# smtp_to — списком через запятую.
smtp_host = ""
smtp_port = 587
smtp_user = ""
smtp_password = ""
smtp_from = ""
smtp_to = ""
smtp_starttls = true
smtp_ssl = false
# Telegram: токен бота и chat id задаются только вместе.
telegram_bot_token = ""
telegram_chat_id = ""

[limits]
# Размер чанка для ARP-сканирования
chunk_size = 64
# Таймаут ARP-чанка, секунды
chunk_timeout = 1.0
# Таймаут резолвинга hostname, секунды
hostname_timeout = 1
# Максимум потоков для NetBIOS-резолвинга
netbios_max_workers = 20
# Воркеры для параллельного ARP-сканирования по чанкам (1 — последовательно)
arp_workers = 4
# Максимум одновременных hostlens-запросов при батч-обогащении
enrich_max_concurrent = 32
```
<!-- NETWORKCHECK:CONFIG-SNIPPET:END -->

Переменные окружения:

| Переменная | Параметр |
|---|---|
| `NCHECK_CONFIG` | Путь к файлу конфигурации |
| `NCHECK_SUBNET` | `scan.subnet` |
| `NCHECK_SUBNETS` | `scan.subnets` (список через запятую) |
| `NCHECK_PASSIVE_TIMEOUT` | `scan.passive_timeout` |
| `NCHECK_PORTS` | `scan.ports` |
| `NCHECK_NMAP_ARGS` | `scan.nmap_args` |
| `NCHECK_INSPECT_PORTS` | `scan.inspect_ports` |
| `NCHECK_ENRICH_MODE` | `scan.enrich_mode` |
| `NCHECK_HISTORY_FILE` | `storage.history_file` |
| `NCHECK_KNOWN_FILE` | `storage.known_devices_file` |
| `NCHECK_LOGS_DIR` | `storage.logs_dir` |
| `NCHECK_DB` | `storage.database` |
| `NCHECK_SERVER_HOST` | `server.host` |
| `NCHECK_SERVER_PORT` | `server.port` |
| `NCHECK_SERVER_SCAN_INTERVAL` | `server.scan_interval_seconds` |
| `NCHECK_SERVER_AGENT_STALE_AFTER` | `server.agent_stale_after_seconds` |
| `NCHECK_SERVER_AUTO_SCAN` | `server.auto_scan` |
| `NCHECK_SERVER_AUTH_REQUIRED` | `server.auth_required` |
| `NCHECK_SERVER_AUDIT_RETENTION_DAYS` | `server.audit_retention_days` |
| `NCHECK_SERVER_RATE_LIMIT_ENABLED` | `server.rate_limit_enabled` |
| `NCHECK_SERVER_API_RATE_LIMIT_PER_MIN` | `server.api_rate_limit_per_minute` |
| `NCHECK_SERVER_ENROLL_ATTEMPTS` | `server.enroll_attempts` |
| `NCHECK_SERVER_ENROLL_WINDOW_MINUTES` | `server.enroll_window_minutes` |
| `NCHECK_SERVER_AGENT_TOKEN_TTL_DAYS` | `server.agent_token_ttl_days` |
| `NCHECK_SERVER_REPORT_HISTORY_LIMIT` | `server.report_history_limit` |
| `NCHECK_DEFAULT_REPORT` | `reports.default_excel` |
| `NCHECK_RETENTION_DAYS` | `retention.known_retention_days` |
| `NCHECK_NOTIFY_ENABLED` | `notifications.enabled` |
| `NCHECK_NOTIFY_WEBHOOK_URL` | `notifications.webhook_url` |
| `NCHECK_NOTIFY_DEDUP_HOURS` | `notifications.dedup_window_hours` |
| `NCHECK_NOTIFY_SMTP_HOST` | `notifications.smtp_host` |
| `NCHECK_NOTIFY_SMTP_PORT` | `notifications.smtp_port` |
| `NCHECK_NOTIFY_SMTP_FROM` | `notifications.smtp_from` |
| `NCHECK_NOTIFY_SMTP_TO` | `notifications.smtp_to` |
| `NCHECK_NOTIFY_TELEGRAM_TOKEN` | `notifications.telegram_bot_token` |
| `NCHECK_NOTIFY_TELEGRAM_CHAT` | `notifications.telegram_chat_id` |
| `NCHECK_CHUNK_SIZE` | `limits.chunk_size` |
| `NCHECK_CHUNK_TIMEOUT` | `limits.chunk_timeout` |
| `NCHECK_HOSTNAME_TIMEOUT` | `limits.hostname_timeout` |
| `NCHECK_NETBIOS_MAX_WORKERS` | `limits.netbios_max_workers` |
| `NCHECK_ARP_WORKERS` | `limits.arp_workers` |
| `NCHECK_ENRICH_MAX_CONCURRENT` | `limits.enrich_max_concurrent` |

## Файлы и данные

- `ncheck.db` — SQLite-база: единый источник истины для устройств, активов, событий и запусков сканирования. Реестр известных устройств хранится в `devices` + `mac_addresses` (последний профиль — порты, баннеры, SNMP, SMB — в `scan_devices.raw_json`); история сканов — в `scan_runs` + `scan_devices`. Записи реестра, не появлявшиеся дольше `known_retention_days` (по умолчанию 90 дней), отсеиваются при чтении реестра для скана.
- `known_devices.json` и `scan_history.json` — legacy-файлы прошлых версий: словарь `{ip: запись}` и список снимков. Сканирование их не читает и не пишет; при инициализации базы (`db init`, первый скан) их содержимое автоматически переносится в SQLite, если таблицы пусты (`db.migrate_data_to_db`).
- `reports/`, `network_report.xlsx`, `dashboard.html`, `assets.csv`, `assets.json`, `*.log`, `logs/` — результаты и журналы.
- `config.toml` и файлы состояния исключены в `.gitignore`; не коммитьте реальные данные сети.

Снимок содержит `timestamp`, `subnet`, `ip_version`, `devices`, `online_count`, `offline_count`, `passive_count`, `total_hosts`. В `offline_devices` попадают только записи реестра из сканируемой подсети.

Все метки времени, которые записывает библиотека (`timestamp` снимка и инспекции, `last_seen`/`first_seen`, время в SQLite), — это UTC в ISO 8601 с явным смещением `+00:00` (общий модуль `ncheck/timeutil.py`: `utc_now()`, `now_iso()`, `iso_utc()`, `parse_time()`). Дашборд в браузере сам переводит их в местное время пользователя. Старые метки без пояса в файлах реестра трактуются как локальное время, а в таблице `events` — как UTC (их писала SQLite `datetime('now')`).

## Отчёты

### Excel

Excel — основной отчёт, создаётся всегда при обычном скане. Листы:

- **Сводка** — подсеть, время, количество адресов, online/offline/свободные, конфликты, размер реестра.
- **Все IP** — все адреса подсети, включая свободные; MAC, производитель, тип, модель, ОС, имена, уверенность, порты, HTTP/TLS/простые баннеры, SSDP, TTL, SNMP, SMB, последний контакт и примечание.
- **Сравнение** — добавляется при наличии предыдущего снимка: новые/ушедшие/вернувшиеся устройства, смена MAC, имени, портов, появление и устранение конфликта.
- **Статистика** — распределение по типам, производителям и статусам.

Лист инспекции называется «Инспекция IP».

### JSON

При `--json FILE` сохраняется структура:

```json
{
  "timestamp": "...",
  "subnet": "...",
  "summary": {
    "total_hosts": 4094,
    "online": 10,
    "offline": 2,
    "passive_only": 1,
    "free": 4082,
    "conflicts": 0,
    "known_in_registry": 12
  },
  "devices": [],
  "changes": []
}
```

### HTML-дашборд

При `--html FILE` создаётся автономная HTML-страница без внешних ресурсов: KPI-карточки, диаграммы по типам/производителям/портам, таблица с поиском и фильтрами, последние изменения между снимками. Имена и другие данные из сети экранируются; в JSON внутри страницы безопасно кодируются символы `<`, `>`, `&` и разделители строк.

## SQLite и активы

База создаётся автоматически при обычном полном скане с сохранением, при обращении к командам `assets` или командой `db init`. Путь задаётся `storage.database` / `NCHECK_DB`, по умолчанию `ncheck.db` относительно текущего каталога.

Таблицы:

| Таблица | Назначение |
|---|---|
| `devices` | Устройства: UID, основной MAC, текущий IP, профиль, статус, `first_seen`/`last_seen` |
| `mac_addresses` | Все MAC-адреса устройства с временем наблюдения |
| `assets` | Инвентарные данные, связанные с устройством |
| `labels` | Метки `key/value` для устройства |
| `events` | События, в частности `IP_CONFLICT` |
| `scan_runs` | Заголовки запусков сканирования |
| `scan_devices` | Привязка устройств к запуску и полный исходный JSON устройства |

Идентификация в `upsert_device`: сначала по MAC, затем по текущему IP. При смене основного MAC UID синхронизируется с ним. При сохранении полного снимка конфликтные устройства создают событие `IP_CONFLICT`.

### Команды базы

```bash
.venv/bin/ncheck db init
.venv/bin/ncheck db status
.venv/bin/ncheck db upgrade
.venv/bin/ncheck db migrate --known-file known_devices.json
.venv/bin/ncheck db fix-time
.venv/bin/ncheck db backup            # резервная копия БД
.venv/bin/ncheck db backup --list     # список копий
```

`db backup` создаёт копию базы через SQLite backup API в каталог
`backups` рядом с файлом БД (настраивается секцией `[backup]`:
`backup.dir`, `backup.keep` — сколько последних копий хранить,
`backup.integrity_check` — проверка `PRAGMA integrity_check` до и
после копии). Те же копии автоматически создаёт сервер при
`backup.enabled = true` и `backup.interval_hours` (см. `config.toml.example`);
команду удобно использовать и из cron.

`db migrate` переносит устройства из JSON-реестра в SQLite и создаёт для них пустые карточки активов. При инициализации базы (`db init` и первый скан) из legacy-файлов автоматически переносятся и история сканов, и реестр, если таблицы пусты.

`db upgrade` применяет ещё не применённые миграции схемы клиентской БД, сначала сохраняя резервную копию (`*.vN.bak`).

`db fix-time` переводит уже сохранённые метки времени старых БД в UTC с офсетом `+00:00`: значения без пояса в `devices`, `mac_addresses`, `assets` и `scan_runs` считаются локальным временем (так их писала прежняя версия), в `events.created_at` — UTC. Значения с `Z` или смещением нормализуются к UTC; NULL, пустые и нечитаемые значения не изменяются. Команда идемпотентна (повторный запуск печатает нулевые счётчики), выводит число обновлённых значений по таблицам и не создаёт отсутствующую БД. Рабочую БД перед миграцией стоит сохранить копией.

### Активы

```bash
.venv/bin/ncheck assets list
.venv/bin/ncheck assets list --status занят --location "Офис 2" --format json
.venv/bin/ncheck assets list --unregistered
.venv/bin/ncheck assets show 192.168.1.10
.venv/bin/ncheck assets edit 192.168.1.10 \
  --inventory-number INV-001 \
  --location "Офис 2" \
  --room 204 \
  --department "Бухгалтерия" \
  --responsible "Иванов И.И." \
  --category "Рабочая станция" \
  --usage-status "В эксплуатации" \
  --purchase-date 2025-03-12 \
  --notes "Основной ПК"
.venv/bin/ncheck assets export --format csv --output reports/assets.csv
.venv/bin/ncheck assets export --format json --output reports/assets.json
```

`<target>` в `show`/`edit` — ID, IP, MAC, hostname или friendly name; поиск по id имеет приоритет для числовых строк. При пустом значении параметра поле актива очищается. Доступные поля: `inventory_number`, `location`, `room`, `department`, `responsible_person`, `device_category`, `usage_status`, `purchase_date`, `writeoff_date`, `notes`.

Фильтры `list`/`export`: `--search`, `--status`, `--location`, `--responsible`, `--category`, `--unregistered`. `--search` ищет по IP, hostname, friendly name, производителю, типу и полям актива (инвентарный номер, ответственный, расположение). `--unregistered` выбирает устройства без инвентарного номера. Экспорт по умолчанию: `assets.csv` для CSV (UTF-8 с BOM) или `assets.json` для JSON.

## Архитектура

```text
NetworkCheck/
├── pyproject.toml               # метаданные пакета, extras и entrypoint-ы
├── requirements.txt             # ядро зависимостей (7 пакетов); сервер/агент — extras
├── config.toml.example          # пример конфигурации
├── Dockerfile, docker-compose.yml # контейнер сервера
├── CHANGELOG.md, LICENSE        # история версий и лицензия (MIT)
├── docs/                        # проектная документация (индекс — docs/index.md)
├── ncheck/
│   ├── __init__.py              # __version__
│   ├── __main__.py              # python -m ncheck
│   ├── config.py                # ленивый фасад настроек (импорт без сайд-эффектов)
│   ├── settings.py              # TOML, env, поиск и слияние конфигурации; DEFAULT_CONFIG
│   ├── excel_styles.py          # стили Excel (вынесены из config: импорт настроек не тянет openpyxl)
│   ├── logging_config.py        # configure_logging/reset_logging: логгер ncheck, stderr + FileHandler
│   ├── timeutil.py              # единые UTC-функции: utc_now, now_iso, iso_utc, parse_time
│   ├── utils.py                 # прогресс-бар, сигналы, интерфейсы, WSL
│   ├── classifier.py            # правила классификации по портам/OUI
│   ├── discovery.py             # ARP, пассивный захват, nmap
│   ├── enrichment.py            # HostLens, DNS, NetBIOS, LLMNR, баннеры, SNMP, SMB
│   ├── state.py                 # реестр устройств и история снимков
│   ├── scanner.py               # build_snapshot — оркестратор полного скана
│   ├── inspect.py               # инспекция одного/нескольких IP
│   ├── diagnose.py              # diagnose_environment / --check
│   ├── reports.py               # Excel, JSON, HTML, сравнение, лист инспекции
│   ├── db.py                    # SQLite-схема, upsert, миграция, сохранение снимка, fix-time
│   ├── assets.py                # поиск устройств и CRUD активов
│   ├── admin_cli.py             # команды db (init/status/migrate/upgrade/fix-time)/assets
│   ├── cli.py                   # argparse, main(), маршрутизация команд
│   ├── server/                  # центральный сервер: API, дашборд, планировщик
│   │   ├── app.py               # Flask-приложение, маршруты /api/*, CSP-заголовки
│   │   ├── auth.py              # API-ключи, RBAC, журнал аудита (4.1)
│   │   ├── ratelimit.py         # скользящее окно по IP: 429 + Retry-After (4.2)
│   │   ├── store.py             # серверная SQLite-схема (schema_meta), токены, агенты
│   │   ├── notifications.py     # webhook/SMTP/Telegram с дедупликацией
│   │   ├── scan_service.py      # серверный скан всех подсетей
│   │   ├── scheduler.py         # периодический скан в том же процессе
│   │   └── cli.py               # ncheck-server: serve/scheduler/scan-once/init-db/key/token/agent/notify-test
│   └── agent/                   # агент сбора инвентаря и отчётов на сервер
├── tests/                       # pytest-набор по подсистемам (1933 теста)
│   ├── test_regressions.py      # регрессии: конфиг, время, БД, CLI, логирование
│   ├── test_api.py              # пагинация/фильтры/сортировка API
│   ├── test_auth.py             # API-ключи, RBAC, аудит (4.1)
│   ├── test_tokens.py           # токены агентов, rate limiting (4.2)
│   ├── test_web_ui.py           # дашборд, статический снимок, CSP-заголовки (4.3)
│   ├── test_notifications.py    # доставка и дедупликация уведомлений
│   ├── test_export.py           # экспорт CSV/JSON/XLSX из API
│   ├── test_multi_subnet.py     # мультиподсети (scan.subnets)
│   ├── test_ipv6.py             # пассивное NDP/mDNS-обнаружение
│   ├── test_discovery.py        # ARP/NDP-пути с моками scapy
│   └── test_enrichment.py       # батч-обогащение (hostlens)
├── deploy/                      # развёртывание и установка
│   ├── setup_ubuntu.sh          # сервер «под ключ»: зависимости, venv, systemd, сеть
│   ├── install_agent.sh         # установка агента: venv, enroll, systemd-юнит
│   └── windows/                 # служба Windows: WinSW + install-service.ps1
├── scripts/
│   └── bench.py                 # бенчмарк скана на моках (ARP/обогащение)
├── reports/                     # создаваемые отчёты
└── logs/                        # журналы
```

### Этапы полного скана

1. **ARP** — `scanner.build_snapshot()` вызывает `arp_scan()`; ответы группируются по IP, несколько MAC означают конфликт.
2. **Пассивное обнаружение** (`passive_timeout > 0`) — ищутся IP целевой сети в mDNS/SSDP/LLMNR/NetBIOS; адреса без ARP-ответа помечаются `passive_only`.
3. **Обогащение** — `enrich_device()`: HostLens в выбранном режиме, затем reverse DNS и OUI как fallback.
4. **Имена в WSL** — Windows DNS, затем NetBIOS для неразрешённых адресов.
5. **Порты и классификация** — при `--enable-ports` и наличии nmap; `classify_device()` объединяет порт-правила и OUI.
6. **Баннеры** — HTTP/TLS/простые баннеры, SSDP, ICMP TTL и оценка ОС.
7. **SNMP/SMB/LLMNR** — при включённых портах; SMB только для открытого 445, LLMNR для устройств без имени.
8. **Сборка снимка** — online-устройства и offline-записи реестра текущей подсети; затем CLI сохраняет состояние и формирует отчёты.

## Упаковка и дистрибуция

### Установка по ролям (этап 4.5)

Зависимости разделены: каждая роль ставит только своё.

```bash
pip install .            # ядро сканера (scapy, openpyxl, обогащение)
pip install ".[server]"  # + Flask и waitress (центральный сервер)
pip install ".[agent]"   # + requests, platformdirs, ifaddr (агент)
pip install ".[dev]"     # + ruff, pytest, pytest-cov
```

### Docker

```bash
docker compose up -d --build
docker compose exec ncheck-server ncheck-server key create --role admin
```

Дашборд — `http://localhost:8080/`, данные — в томе `ncheck-data`
(`/data/ncheck.db`). Активный ARP-скан из контейнера требует `NET_RAW`
и host-сети Linux (в `docker-compose.yml` — закомментированный
`network_mode: host`); без него работают дашборд, API агентов и
пассивное обнаружение.

### Служба Windows

Каталог `deploy/windows/`: конфигурация WinSW и установщик
`install-service.ps1`. Скачайте WinSW.exe, положите рядом как
`ncheck-server-service.exe` и запустите скрипт от администратора —
сервер встанет службой `ncheck-server` с автозапуском и логами в `logs\`.

### Скрипт установки агента

```bash
./deploy/install_agent.sh --server-url http://<IP>:8080 --token <ТОКЕН>
```

Создаёт изолированный venv, ставит агента (`[agent]`), регистрирует его
и печатает пример systemd-юнита.

### Релизы

Workflow `.github/workflows/release.yml` по тегу `v*`: тесты, сборка
wheel + sdist, smoke-установка wheel в чистый venv, генерация SBOM
(CycloneDX JSON) и GitHub Release с артефактами (включая
`ncheck-<версия>-sbom.cdx.json`). Текущий релиз — `v2.3.1`.

## Разработка и тесты

```bash
# Быстрая проверка синтаксиса
.venv/bin/python -m compileall -q ncheck tests

# Тесты (pytest + покрытие; сейчас 1933 теста)
.venv/bin/python -m pytest --cov=ncheck --cov-report=term-missing

# Статический анализ (нужен ruff: pip install -e ".[dev]")
.venv/bin/ruff check ncheck tests

# Встроенные самопроверки модулей (не выполняют реальный скан сети)
for module in classifier state reports db utils discovery enrichment inspect diagnose; do
  .venv/bin/python -m "ncheck.$module" || break
done
```

Тесты используют временные файлы/БД и mock-сеть; они проверяют конфигурацию, HostLens API, таймауты сокетов, очистку реестра, статистику истории, подсчёт offline, экранирование HTML, CLI, логирование (чистота `stdout` библиотеки, `assertLogs`, `--log`, идемпотентность настройки), UID в SQLite, время (UTC с `+00:00`, naive/aware в `timeutil.parse_time`, retention, миграция `db fix-time`), миграции схемы клиент/сервер, пагинацию и фильтры API, web-UI и статический снимок, доставку уведомлений с дедупликацией, экспорт CSV/JSON/XLSX, мультиподсети, IPv6-обнаружение, аутентификацию API с ролями RBAC и журналом аудита, жизненный цикл токенов агентов с rate limiting и строгие CSP-заголовки. При добавлении функциональности желательно добавлять тест в `tests/` и запускать все проверки.

Непрерывная интеграция описана в `.github/workflows/ci.yml` (GitHub Actions): Linux-матрица Python 3.11, 3.12 и 3.13 плюс job на windows-latest с Python 3.12. CI выполняет `compileall`, `pytest --cov` (XML-отчёт покрытия загружается артефактом), `ruff check` и smoke-проверку `--version` всех трёх точек входа и `python -m ncheck --version`.

Структура зависимостей: `settings.py` — единственный владелец конфигурации, `config.py` — ленивый фасад (настройки читаются при обращении, импорт без сайд-эффектов); `scanner.py` не импортирует `cli.py`; `cli.py` — единственный общий оркестратор пользовательского сценария и вызывает `configure_logging()`; библиотечные модули только пишут в `logging`, а `print` в них остался лишь в самопроверках `__main__`. Для отчётов и SQLite используйте временные пути в тестах, не рабочий `ncheck.db`. Единый модуль времени — `ncheck/timeutil.py` (без print и логгера): им пользуются `db`, `scanner`, `inspect`, `state`, `assets` и `server/store`; серверные `store.utc_now/iso_utc/parse_time` — те же функции из `timeutil`.

## Безопасность и приватность

NetworkCheck собирает чувствительные данные локальной сети (инвентарь
устройств, MAC-адреса, открытые порты, TLS-сертификаты), поэтому по
умолчанию ориентирован на **локальное** развёртывание:

- **Дашборд и API слушают только `127.0.0.1`** (`server.host`). Сервер
  **откажется стартовать** на внешнем адресе (`0.0.0.0`, LAN-IP) без
  явного подтверждения: флаг `--allow-remote` или окружение
  `NC_ALLOW_REMOTE=1`. Это защищает от случайного раскрытия инвентаря в
  сеть; при осознанном внешнем bind выводится предупреждение.
- **Данные отдают только `/api/*` под аутентификацией**: API-ключи RBAC
  (`server.auth_required = true` по умолчанию), токены агентов, rate
  limiting и журнал аудита. HTML-дашборд — публичная оболочка без данных.
- **HTTPS** — через reverse proxy (рекомендуется) или встроенный
  `--cert`/`--key`.
- Установочный скрипт `deploy/setup_ubuntu.sh` разворачивает сетевой
  сервер (принимает агентов из сети) и потому передаёт сервису
  `--allow-remote`; для локального режима используйте `--host 127.0.0.1`.

Подробная модель безопасности, матрица ролей и чек-лист хардации
продакшена — в [docs/security.md](docs/security.md); сообщение об
уязвимостях — в [SECURITY.md](SECURITY.md).

## Ограничения

- Активный скан (ARP, nmap) — только **IPv4**; IPv6 поддерживается пассивно (NDP/mDNS-обнаружение за `passive_timeout`, отчёты и сравнение).
- ARP и SYN-сканирование требуют root; без него CLI переключает `-sS` на `-sT`, но ARP-скан может не работать.
- В WSL2 без mirrored networking ARP вернёт 0 устройств; пассивный broadcast может не доходить даже в mirrored.
- `--check` проверяет первый хост подсети; если он выключен, диагностика может сообщить о проблеме при работоспособной сети.
- Без `--enable-ports` фазы портов, баннеров, SNMP, SMB и LLMNR полного скана пропускаются.
- `--iface` используется пассивным прослушиванием, а не выбирает интерфейс для всех сетевых библиотек.
- Классификация и TTL — эвристики; уверенность является оценкой, а не гарантией.
- SNMP использует v2c и стандартные community; SMB-опрос анонимный и может не вернуть шары.
- В режиме инспекции `--enrich-mode fast` повышается до `deep`, а диапазон портов, совпадающий с default обычного скана, заменяется на `inspect_ports`.
- CLI-скан не является фоновым демоном и не имеет веб-интерфейса (живой UI даёт `ncheck-server`); HTML-отчёт по `--html` — статический снимок.
- Сканируйте только сети, на которые у вас есть разрешение.

## Диагностика проблем

| Симптом | Что проверить |
|---|---|
| `ARP-скан вернул 0 устройств` | Запуск через `sudo`, правильная подсеть, WSL2 в mirrored networking |
| `--check` возвращает 1 | Проверьте интерфейсы, firewall, доступность выбранного хоста; попробуйте другой IP вручную |
| Порты пустые без root | Запустите `sudo` или укажите `--nmap-args="-T4 -sT"` |
| `python-nmap` не найден | `sudo apt install nmap`, затем `pip install -e .` |
| PowerShell не найден | Установите PowerShell или проверьте `/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe` |
| Нет `snmpget`/`nmblookup` | Установите `snmp` / `samba-common-bin`; без них соответствующие проверки просто пропускаются |
| Ошибка конфигурации TOML | Проверьте синтаксис `config.toml`; путь можно задать через `NCHECK_CONFIG` |
| Нет доступа к файлам состояния | Запускайте из каталога с правами на запись или задайте абсолютные пути в конфигурации |
| Отчёт не создан | Убедитесь, что каталог назначения существует; ошибки Excel/JSON/HTML выводятся в stderr |

## Направления развития

План развития v2.2.x выполнен полностью: направления 1–6 (свободные IP,
обогащение карточек, стабильность и наблюдаемость, безопасность,
прочие векторы, жизненный цикл агента) закрыты через pull request'ы с
зелёным CI — история в `CHANGELOG.md`. Актуальный план развития v2.4.x —
тренды занятости подсетей, мониторинг TLS-сертификатов, видимость
использования API-ключей, восстановление из резервных копий, развитие
клиент-администратора и качество (мутации, фаззинг, бенчмарки) — в
`UPDATE_PLAN.md`.

- покрытие тестов: **1933 теста**, coverage `ncheck/` — **98.5%**;
- выпущены теги `v2.2.0`–`v2.3.1` (агент-служба Windows, server-driven
  конфигурация, pull-обновления агентов, клиент-администратор); wheel/sdist,
  GitHub Release (включая SBOM CycloneDX) и автономный агент
  Windows (`ncheck-agent-win64-*.zip`) собирает release-workflow.
