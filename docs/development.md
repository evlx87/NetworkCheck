# Разработка

Окружение, проверки, правила контрибуции и релизов проекта NetworkCheck.

## Окружение разработчика

```bash
cd NetworkCheck
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev,server,agent]"   # ядро + ruff/pytest-cov + серверные и агентские зависимости
```

Требования: Python **3.11+** (закреплённые зависимости требуют актуальных
версий; CI проверяет 3.11–3.13), для ARP-сканирования — root и Linux/WSL2.
Полное описание установки и системных зависимостей (`nmap`, `snmp`,
`samba-common-bin`) — в [README](../README.md#установка).

## Проверки перед коммитом

```bash
# Быстрая проверка синтаксиса
.venv/bin/python -m compileall -q ncheck tests

# Тесты с покрытием (сейчас 1928 тестов, покрытие ncheck/ — 98.5%)
.venv/bin/python -m pytest --cov=ncheck --cov-report=term-missing

# Статический анализ (ruff: PEP8 E/W/F, длина строки 100)
.venv/bin/ruff check ncheck tests

# Smoke всех точек входа
ncheck --version && ncheck-server --version && ncheck-agent --version

# Бенчмарк скана на моках (ARP и обогащение; реальную сеть не трогает)
.venv/bin/python scripts/bench.py
```

Встроенные самопроверки модулей (не выполняют реальный скан сети):

```bash
for module in classifier state reports db utils discovery enrichment inspect diagnose; do
  .venv/bin/python -m "ncheck.$module" || break
done
```

Мутационное тестирование критичных модулей (`server/store.py`,
`server/auth.py`, `freeips.py`) — отдельный контур проверок поверх
покрытия: запускается вручную и перед релизами через
`scripts/run_mutmut.sh`. Подробнее: [mutation-testing.md](mutation-testing.md).

### Конфигурация: единый источник дефолтов

Дефолты конфигурации живут только в `settings.DEFAULT_CONFIG`. Файл
`config.toml.example` и аннотированный TOML-блок в README генерируются
скриптом `scripts/gen_config_example.py`; рассинхрон между кодом и
генерируемыми копиями запрещён тестом `tests/test_config_sync.py`.
Проверка без записи:

```bash
.venv/bin/python scripts/gen_config_example.py --check
```

Правьте дефолты в коде или карту комментариев в скрипте — никогда вручную
в сгенерированных блоках. Подробнее: [configuration.md](configuration.md).

### Локализация дашборда (i18n, пункт 5.6)

Дашборд поддерживает два языка: русский (по умолчанию) и английский. Механизм —
лёгкий i18n без внешних фреймворков, целиком в частях дашборда:

- словарь UI — константа `I18N` в `web-src/dashboard.js` (блок между
  маркерами `I18N-DICTIONARY-BEGIN/END`, формат — валидный JSON);
  переключатель — кнопка `#lang-btn` в шапке, выбор хранится в
  localStorage (`ncheck_lang`), `<html lang>` обновляется при смене;
- статические подписи HTML помечены атрибутами `data-i18n` (текст),
  `data-i18n-title` (подсказка), `data-i18n-placeholder`,
  `data-i18n-aria` (aria-label); русский текст в разметке остаётся
  значением по умолчанию (страница читается и без JS);
- строки, рисуемые JS, берутся из `t('ключ')` (плейсхолдеры —
  `t('ключ', { n: 5 })` → `{n}`) и `tPlural('ключ', n)` (формы
  множественного числа: `.one/.few/.many` для ru, `.one/.other` для en);
- статусы: коды в БД и API — контракт, не менять; слой подписей —
  `DEVICE_STATUS_INFO`/`AGENT_STATUS_INFO` (русские подписи статусов
  устройств соответствуют `ncheck/config.py STATUS_RU`);
- серверные сообщения (ошибки API, Excel/PDF-отчёты, письма) осознанно
  оставлены на русском: дашборд показывает их как есть, клиентский
  i18n их не переводит; детект «Недостаточно прав» в JS завязан на
  русский текст серверной ошибки — при локализации сервера править оба
  места.

Как добавить строку:

1. Добавить ключ в ОБА словаря `I18N.ru` и `I18N.en` (парность ключей
   проверяет тест, расхождение — провал); плейсхолдеры `{имя}` должны
   совпадать в паре.
2. В разметке — `data-i18n*`-атрибут с ключом; в JS — `t()`/`tPlural()`.
3. Пересобрать артефакт: `python scripts/build_dashboard.py`
   (тест `tests/test_dashboard_build.py` роняет PR при расхождении).
4. Полнота словарей и соответствие `STATUS_RU` —
   `tests/test_dashboard_i18n.py`.

Новый язык: добавить словарь в `I18N`, код языка — в `LANGUAGES` и
`LOCALES`; остальные механизмы (переключатель, перерисовка) уже
языко-независимы.

## Правила кода

Изложены в коде и контролируются тестами и линтером:

- `settings.py` — единственный владелец конфигурации; `config.py` — ленивый
  фасад (настройки читаются при обращении, импорт без сайд-эффектов).
- `scanner.py` не импортирует `cli.py`; `cli.py` — единственный общий
  оркестратор пользовательского сценария.
- Библиотечные модули пишут только в `logging`; `print` допустим лишь в
  самопроверках `__main__`.
- Единый модуль времени — `ncheck/timeutil.py` (`utc_now`, `now_iso`,
  `iso_utc`, `parse_time`); библиотека пишет UTC с офсетом `+00:00`.
- Ручки и пути в тестах — только `tmp_path`; реальные `ncheck.db` и
  `config.toml` тесты не трогают. Пути в TOML — через `as_posix()`
  (backslash-пути ломают `tomllib` на Windows).
- Внешние зависимости в тестах изолируются моками: scapy (`srp`/`sniff`),
  `nmap.PortScanner`, `HostLens.identify`, `subprocess.run`, socket-таймауты;
  сервер — Flask `test_client`, уведомления — локальный webhook-сервер.
- При добавлении функциональности добавляйте тест в `tests/` — набор
  организован по подсистемам (регрессии, API, auth, токены, web-UI,
  уведомления, экспорт, мультиподсети, IPv6, discovery, enrichment, …).

## Непрерывная интеграция

`.github/workflows/ci.yml` (GitHub Actions) запускается на push в `main` и
на каждый PR:

| Job | Матрица | Шаги |
|---|---|---|
| `test` | Ubuntu, Python 3.11 / 3.12 / 3.13 | `pip install -e ".[dev,server,agent]"` → `compileall` → `pytest --cov` (XML-отчёт артефактом на 3.12) → `ruff check` → smoke `--version` всех трёх entrypoint'ов и `python -m ncheck --version` |
| `windows-smoke` | windows-latest, Python 3.12 | те же шаги без артефакта покрытия |
| `security-audit` | ubuntu-latest | `pip-audit` по закреплённым зависимостям (база OSV; исключение — GHSA-rr9w-vmjp-9cg9, pillow ImageMath, фикс не выпущен) |

PR мержится только после зелёного CI. Изменения идут через pull request в
`main`; force-push в защищённую историю не используется.

Ночной workflow `.github/workflows/nightly.yml` (ежедневно в 03:17 UTC,
режим `workflow_dispatch` также доступен) выполняет сквозную e2e-цепочку:
`init-db → API-ключ → serve → enroll/одобрение → отчёт агента → реальный
скан ncheck --no-save → graceful stop` (направление 3, п. 3.1).

## Релизы

Workflow `.github/workflows/release.yml` срабатывает по тегу `v*`: прогон
тестов, сборка wheel + sdist, smoke-установка wheel в чистый venv,
генерация SBOM (CycloneDX JSON) и GitHub Release с артефактами (включая
`ncheck-<версия>-sbom.cdx.json`). Версия задаётся в `ncheck/__init__.py`
(`__version__`) и `pyproject.toml`; история версий — [CHANGELOG.md](../CHANGELOG.md).
Текущий релиз — `v2.2.1`.

Порядок выпуска:

1. Обновить `CHANGELOG.md` (секция `[Не опубликовано]` → версия и дата).
2. Поднять `__version__` в `ncheck/__init__.py` (и `pyproject.toml`, если
   задан отдельно).
3. Прогнать полный набор проверок выше.
4. Завести тег `vX.Y.Z` на `main` и запушить — release-workflow соберёт
   артефакты и создаст GitHub Release.

## Документация

Проектная документация живёт в `docs/` (индекс — [docs/index.md](index.md)).
Правила:

- Язык документации — русский, стиль как у README (заголовки, таблицы,
  блоки кода).
- Facts сверяются с кодом: имена команд, опций, эндпоинтов и дефолтов
  берутся из исходников, а не из памяти.
- Канонический аннотированный TOML — один (блок `NETWORKCHECK:CONFIG-SNIPPET`
  в README, генерируется скриптом); в других документах TOML-блок
  не дублируется.
- Обновляйте соответствующий документ в том же PR, что меняет поведение:
  новая опция CLI → `docs/cli-reference.md` и `docs/configuration.md`;
  новый эндпоинт → `docs/api.md` и `docs/security.md` (если требует роли).