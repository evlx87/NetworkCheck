# NetworkCheck — план развития

> Составлено по состоянию репозитория на 2026-12-19; **актуализировано 2026-12-27** после слияния PR #1–#24 в `main`, закрытия цели по покрытию, создания документации `docs/` и закрытия риска R12 (аренда планировщика + `ncheck-server scheduler`).
> **Все этапы 0–4 выполнены.** Версия в коде: `ncheck/__init__.py` → `2.1.3`. Все открытые риски закрыты, включая R12.
> Прогон тестов: `.venv/bin/python -m pytest` → **824 passed**, coverage `ncheck/` → **98.1%** (99.1% — до PR #26 с логированием); `ruff check .` → **0 замечаний** (полный набор PEP8 `E/W/F`, длина строки 100).
> Git-репозиторий (`origin` → `git@github.com:evlx87/NetworkCheck.git`, ветка `main`). CI-пайплайн: `.github/workflows/ci.yml` (Linux 3.11–3.13 + Windows 3.12, pytest + coverage + ruff); `.github/workflows/release.yml` (по тегу `v*`: тесты, wheel/sdist, smoke, GitHub Release). Изменения идут через pull request.

---

## 1. Итог по этапам

| Этап | Содержание | PR |
|---|---|---|
| **0. Стабилизация основы** | git-история, CI, `--version`, удаление legacy `server/`, PEP8 (ruff `E/W/F`), единая точка входа `ncheck` (удалён `run.py`), `deploy/setup_ubuntu.sh` (Ubuntu Server, systemd), extras `[server]`/`[agent]`/`[dev]` | #1–#5 |
| **1. Архитектура и единый источник истины** | ленивая конфигурация, `logging` вместо `print`, SQLite как единственный источник истины (миграция JSON), время в UTC (`timeutil.py`, `db fix-time`), миграции схемы (`user_version` + `schema_meta`), статусы-коды с русской локализацией | #7 (+ ветки 1.1–1.6) |
| **2. Производительность сканирования** | конкурентный ARP (`limits.arp_workers`, 3.9× на `/20`), батч-обогащение в одном event loop (`limits.enrich_max_concurrent`, 27.5× на 200 хостах), O(1)-поиск устройств, фазовые тайминги, бенчмарк `scripts/bench.py` | #8 |
| **3. Продукт: API, UI, уведомления, сеть** | пагинация/фильтры/сортировка API (`{items,total,limit,offset}`), единый веб-UI (живой дашборд + статический снимок из одного шаблона, вкладки Активы/История/События/Агенты), уведомления (webhook/SMTP/Telegram, дедупликация), экспорт CSV/JSON/XLSX из API, мультиподсети (`scan.subnets`), IPv6 (пассивное NDP/mDNS-обнаружение, отчёты) | #9–#11, #13 |
| **4. Безопасность и эксплуатация** | 4.1 — аутентификация API ключами + RBAC (viewer/operator/admin) + журнал аудита; 4.2 — жизненный цикл токенов агентов (TTL, ротация, revoke, отзыв токенов регистрации) + rate limiting (429 + Retry-After); 4.3 — строгий CSP без `unsafe-inline` (одноразовый nonce); 4.4 — WSGI через waitress, graceful-планировщик; 4.5 — зависимости по ролям, Dockerfile + docker-compose, служба Windows (WinSW), скрипт установки агента, release-workflow, LICENSE (MIT), CHANGELOG | #14, #15 |

Тесты: переход с unittest на **pytest + coverage** (`tests/` по подсистемам: регрессии, API, auth, токены, web-UI, уведомления, экспорт, мультиподсети, IPv6, discovery, enrichment — 806 тестов); CI гоняет `pytest --cov` на всей матрице.

---

## 2. Оставшаяся работа (фоновая, без жёсткого этапа)

Все запланированные этапы закрыты; ниже — фоновые задачи и направления развития, вливающиеся в обычные PR.

### 2.1. Открытые риски

**Нет** — все идентифицированные риски закрыты.

Закрытые ранее: R1–R9, R11, R13–R27 (включая R15 CSP — 4.3, R18 тесты — pytest+coverage, R19/R20 зависимости — 4.5, R22 упаковка/релизы — 4.5, R26 auth/RBAC/аудит/rate limiting — 4.1/4.2, R27 ретрай уведомлений по каналам); R10 — единый источник дефолтов конфигурации (`scripts/gen_config_example.py` + тест `tests/test_config_sync.py`); **R12 — аренда планировщика + автономный планировщик `ncheck-server scheduler`** (серверная миграция v4, `ncheck/server/lease.py`, таблица `scheduler_leases`; режим `--once` для cron, взаимное исключение через аренду при нескольких копиях сервера/планировщика).

### 2.2. Покрытие тестов (все пробелы закрыты — 99.1%)

Цель «58.1% → ≥70%» закрыта 2026-12-27 (PR #20): **176 → 329 тестов**,
coverage `ncheck/` → **70.6%**; попутно исправлен баг `_linux_cpu_model`
(возвращал `processor : 0` вместо модели CPU на x86).

Раунд 2 (2026-12-27) закрыл все оставшиеся пробелы:
**329 → 547 тестов**, coverage `ncheck/` → **87.9%**:

| Модуль | Было | Стало |
|---|---:|---:|
| `ncheck/enrichment.py` | 26.9% | **92.8%** |
| `ncheck/discovery.py` | 47.1% | **83.3%** |
| `ncheck/agent/client.py` | 49.6% | **99.2%** |
| `ncheck/inspect.py` | 41.1% | **99.4%** |
| `ncheck/server/cli.py` | 54.3% | **91.1%** |
| `ncheck/admin_cli.py` | 56.0% | **97.9%** |

Все новые наборы изолируют внешние зависимости моками (scapy, socket,
subprocess, nmap, impacket, cryptography, hostlens; SQLite — во
временных каталогах), детерминированы и проходят матрицу Linux+Windows CI.

Раунд 3 (2026-12-27) закрыл остаточные пробелы клиентского кода:
**547 → 681 тестов**, coverage `ncheck/` → **95.6%**:

| Модуль | Было | Стало |
|---|---:|---:|
| `ncheck/scanner.py` | 69.5% | **100%** |
| `ncheck/reports.py` | 75.5% | **100%** |
| `ncheck/state.py` | 74.3% | **100%** |
| `ncheck/utils.py` | 74.5% | **100%** |
| `ncheck/cli.py` | 76.4% | **100%** |
| `ncheck/agent_schema.py` | 79.5% | **100%** |
| `ncheck/db.py` | 80.1% | **100%** |

Попутно исправлены два бага миграции данных (найдены тестами раунда 3):
рекурсия `migrate_data_to_db → migrate_known_devices_to_db → init_db`
(щит повторного входа) и `ON CONFLICT(subnet, started_at)` на `scan_runs`
без UNIQUE-констрейнта — миграция `scan_history.json` всегда падала
(заменена на явную проверку дубликатов).

Раунд 4 (2026-12-27) закрыл серверный слой и хвосты:
**681 → 804 теста**, coverage `ncheck/` → **99.1%**:

| Модуль | Было | Стало |
|---|---:|---:|
| `ncheck/server/notifications.py` | 74.7% | **100%** |
| `ncheck/server/store.py` | 88.3% | **100%** |
| `ncheck/server/app.py` | 89.9% | **100%** |
| `ncheck/server/scan_service.py` | 89.8% | **100%** |
| `ncheck/server/ratelimit.py` | 91.7% | **100%** |
| `ncheck/server/auth.py` | 92.9% | **100%** |
| `ncheck/settings.py` | 86.0% | **96.5%** |
| `ncheck/config.py` | 83.3% | **100%** |
| `ncheck/logging_config.py` | 90.5% | **100%** |

Плюс 100% по `admin_cli.py`, `assets.py`, `agent/cli.py`,
`agent/collector.py`, `discovery.py` и `server/cli.py` (хвостовые строки,
закрыты дописанными тестами раунда 4).

Фикс R27 (ретрай уведомлений при частичном сбое каналов, PR #24)
добавил ещё 2 теста: **804 → 806**, покрытие не просело.

Остаточные пробелы (не критично, оставлены осознанно): `enrichment.py`
94.0% — ветки реального железа/сети (устройства hostlens, WSL-резолвинг
на живой машине); `settings.py` 96.5% — строки 25–29, import-цепочка
`tomllib → tomli → None`, недостижима на Python 3.11+ (весь CI-матрикс);
`__main__`-точки входа (0% — исполняются только при прямом запуске
модуля, тестами не покрываются).

### 2.3. Направления развития

- **Активный IPv6**: сейчас только пассивное NDP/mDNS-обнаружение; активный перебор /64 невыполним, но можно развивать пассивный стек и отчёты.
- **Распознавание сервисов** за пределами фиксированных портов (banner-grab по открытым портам, TLS-альп).
- **Релиз `v2.1.1`**: тег `v2.1.1` на `main` (R12 + логирование + документация); `release.yml` собирает wheel/sdist и GitHub Release.
- **Релиз `v2.1.2`**: автономная сборка агента Windows в релизе (PyInstaller onedir, `deploy/windows/build_agent.py`); workflow `Release` прикрепляет к GitHub Release `ncheck-agent-win64-<версия>.zip` — Python на целевой машине не требуется.
- **Smoke-сценарий в nightly**: реальный `ncheck --no-save` в тестовом сегменте, `ncheck-server init-db` → `key create` → `serve`, `ncheck-agent enroll/run` в контейнере.

---

## 3. Метрики успеха (текущие)

| Метрика | Значение |
|---|---|
| Тесты | **824 passed** (pytest + coverage в CI, матрица Linux 3.11–3.13 + Windows 3.12) |
| Покрытие `ncheck/` | **98.1%** (цель ≥70% достигнута и перевыполнена; 99.1% — раунд 4 до логирования PR #26; `lease.py`/`scheduler.py` — 100%) |
| Риск P0 (R1–R6) | **0 открытых** |
| Скан `/20` (4094 адреса) | ARP **3.9×**, обогащение 200 хостов **27.5×** (этап 2, бенчмарк `scripts/bench.py`) |
| Аутентификация API | API-ключи + RBAC + аудит (4.1); 401/403 покрыты тестами |
| Токены агентов | TTL, ротация, revoke, rate limiting enroll (4.2); 429 + Retry-After |
| CSP | строгий, без `unsafe-inline`, nonce-дашборд (4.3) |
| Упаковка | ядро/[server]/[agent]/[dev], Docker, Windows-служба, release-workflow (4.5) |
| Время в БД | 0 naive-меток: библиотека пишет UTC `+00:00`, старые БД — `db fix-time` |
| Хранилище | 1 источник истины — SQLite (JSON — только миграция) |
| Миграции схемы | `PRAGMA user_version` (клиент, v2) + `schema_meta` (сервер), `db upgrade`/`db status` |
| Документация | `docs/` — справочники по подсистемам (индекс `docs/index.md`); правила контрибуции в доках — `docs/development.md` |

---

## 4. Стратегия тестирования (актуально)

1. **Фреймворк:** pytest + pytest-cov (unittest-тесты запускаются как есть). CI: `pytest --cov`, ruff, матрица 3.11–3.13 + Windows 3.12.
2. **Изоляция внешних зависимостей:** моки `srp`/`sniff` (scapy), `nmap.PortScanner`, фейковый `HostLens.identify` (async), Flask `test_client` для сервера, локальный webhook-сервер для уведомлений, monkeypatch `subprocess.run` для OS-вызовов.
3. **Фикстуры `tmp_path`:** временные БД, конфиги; никогда не трогать реальные `ncheck.db`, `config.toml`. Пути в TOML — через `as_posix()` (backslash-пути ломают `tomllib` на Windows).
4. **Покрытые Contract-точки:** API — пагинация/фильтры/сортировка, 401/403/429, RBAC-матрица, аудит; токены агентов — истечение/revoke/пере-enroll; CSP-заголовки в каждом ответе; уведомления — доставка и дедупликация; экспорты — content-type/имя файла; CLI — `--version`, `--show-config`, коды возврата.
5. **Бенчмарки:** `scripts/bench.py` (моки, имитированная задержка I/O), не блокирует PR.