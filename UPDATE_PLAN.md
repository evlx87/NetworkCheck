# NetworkCheck — план развития

> Составлено по состоянию репозитория на 2026-12-19; **актуализировано 2026-12-27** после слияния PR #1–#18 в `main` и закрытия цели по покрытию.
> **Все этапы 0–4 выполнены.** Версия в коде: `ncheck/__init__.py` → `2.1.0`.
> Прогон тестов: `.venv/bin/python -m pytest` → **329 passed** (~13 с), coverage `ncheck/` → **70.6%**; `ruff check .` → **0 замечаний** (полный набор PEP8 `E/W/F`, длина строки 100).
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

Тесты: переход с unittest на **pytest + coverage** (`tests/` по подсистемам: регрессии, API, auth, токены, web-UI, уведомления, экспорт, мультиподсети, IPv6, discovery, enrichment — 176 тестов); CI гоняет `pytest --cov` на всей матрице.

---

## 2. Оставшаяся работа (фоновая, без жёсткого этапа)

Все запланированные этапы закрыты; ниже — фоновые задачи и направления развития, вливающиеся в обычные PR.

### 2.1. Открытые риски

| ID | Проблема | Где | Влияние |
|---|---|---|---|
| R12 | **Планировщик в том же процессе, что и сервер** — частично решено (waitress в проде, `--no-scheduler`, graceful `stop()`) | `ncheck/server/cli.py`, `ncheck/server/app.py` | дубли планировщика при нескольких воркерах |

Закрытые ранее: R1–R9, R11, R13–R26 (включая R15 CSP — 4.3, R18 тесты — pytest+coverage, R19/R20 зависимости — 4.5, R22 упаковка/релизы — 4.5, R26 auth/RBAC/аудит/rate limiting — 4.1/4.2); R10 — единый источник дефолтов конфигурации (`scripts/gen_config_example.py` + тест `tests/test_config_sync.py`).

### 2.2. Покрытие тестов (цель ≥70% достигнута — 70.6%)

Цель «58.1% → ≥70%» закрыта 2026-12-27: **176 → 329 тестов**, coverage
`ncheck/` → **70.6%**. Добавлены наборы с моками OS-вызовов и сети:
`agent/collector` (99.1%), `diagnose` (100%), `utils` (74.5%), `assets`
(96.9%), `classifier` (100%), `server/scheduler` (100%), `agent/cli`
(97.4%); попутно исправлен баг `_linux_cpu_model` (возвращал
`processor : 0` вместо модели CPU на x86).

Оставшиеся пробелы — фоновые, без жёсткого срока (coverage-отчёт
`pytest --cov=ncheck`):

| Модуль | Покрытие | Комментарий |
|---|---:|---|
| `ncheck/enrichment.py` | 26.9% | крупный модуль (554 строки): батч-режим, ошибки отдельных хостов |
| `ncheck/agent/client.py` | 49.6% | HTTP-клиент агента: ошибки транспорта, повторы |
| `ncheck/discovery.py` | 47.1% | ARP/NDP-пути с моками scapy |
| `ncheck/inspect.py` | 41.1% | режим инспекции `--ip` |
| `ncheck/server/cli.py` | 54.3% | команды серверного CLI |
| `ncheck/admin_cli.py` | 56.0% | административные команды |

Хорошее покрытие (не трогать): `timeutil`/`excel_styles` — 100%, `server/auth` — 92.9%, `server/ratelimit` — 91.7%, `logging_config` — 90.5%, `server/app` — 89.9%, `server/scan_service` — 89.8%, `server/store` — 88.3%, `settings` — 80.0%, `db` — 79.8%, `cli` — 76.4%, `reports` — 75.5%.

### 2.3. Направления развития

- **Активный IPv6**: сейчас только пассивное NDP/mDNS-обнаружение; активный перебор /64 невыполним, но можно развивать пассивный стек и отчёты.
- **Распознавание сервисов** за пределами фиксированных портов (banner-grab по открытым портам, TLS-альп).
- **Вынос планировщика** в отдельный сервис/cron (закрывает R12 при нескольких воркерах).
- **Релиз `v2.1.0`**: тег `v2.1.0` стоит на `main` (после фиксов smoke-теста, PR #16–#17); `release.yml` собирает wheel/sdist и GitHub Release.
- **Smoke-сценарий в nightly**: реальный `ncheck --no-save` в тестовом сегменте, `ncheck-server init-db` → `key create` → `serve`, `ncheck-agent enroll/run` в контейнере.

---

## 3. Метрики успеха (текущие)

| Метрика | Значение |
|---|---|
| Тесты | **329 passed** (pytest + coverage в CI, матрица Linux 3.11–3.13 + Windows 3.12) |
| Покрытие `ncheck/` | **70.6%** (цель ≥70% достигнута; оставшиеся пробелы — §2.2) |
| Риск P0 (R1–R6) | **0 открытых** |
| Скан `/20` (4094 адреса) | ARP **3.9×**, обогащение 200 хостов **27.5×** (этап 2, бенчмарк `scripts/bench.py`) |
| Аутентификация API | API-ключи + RBAC + аудит (4.1); 401/403 покрыты тестами |
| Токены агентов | TTL, ротация, revoke, rate limiting enroll (4.2); 429 + Retry-After |
| CSP | строгий, без `unsafe-inline`, nonce-дашборд (4.3) |
| Упаковка | ядро/[server]/[agent]/[dev], Docker, Windows-служба, release-workflow (4.5) |
| Время в БД | 0 naive-меток: библиотека пишет UTC `+00:00`, старые БД — `db fix-time` |
| Хранилище | 1 источник истины — SQLite (JSON — только миграция) |
| Миграции схемы | `PRAGMA user_version` (клиент, v2) + `schema_meta` (сервер), `db upgrade`/`db status` |

---

## 4. Стратегия тестирования (актуально)

1. **Фреймворк:** pytest + pytest-cov (unittest-тесты запускаются как есть). CI: `pytest --cov`, ruff, матрица 3.11–3.13 + Windows 3.12.
2. **Изоляция внешних зависимостей:** моки `srp`/`sniff` (scapy), `nmap.PortScanner`, фейковый `HostLens.identify` (async), Flask `test_client` для сервера, локальный webhook-сервер для уведомлений, monkeypatch `subprocess.run` для OS-вызовов.
3. **Фикстуры `tmp_path`:** временные БД, конфиги; никогда не трогать реальные `ncheck.db`, `config.toml`. Пути в TOML — через `as_posix()` (backslash-пути ломают `tomllib` на Windows).
4. **Покрытые Contract-точки:** API — пагинация/фильтры/сортировка, 401/403/429, RBAC-матрица, аудит; токены агентов — истечение/revoke/пере-enroll; CSP-заголовки в каждом ответе; уведомления — доставка и дедупликация; экспорты — content-type/имя файла; CLI — `--version`, `--show-config`, коды возврата.
5. **Бенчмарки:** `scripts/bench.py` (моки, имитированная задержка I/O), не блокирует PR.