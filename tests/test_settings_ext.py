#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Расширенные тесты конфигурационного слоя (покрытие).

Секции:
• ``ncheck/settings.py`` — env-переопределения, ветки валидации/дефолтов,
  кэш, поиск файла конфигурации, ``get_scan_subnets``;
• ``ncheck/config.py`` — ленивый резолвинг фасада (``__getattr__``/``__dir__``);
• ``ncheck/logging_config.py`` — обработчики, уровни, замена конфигурации,
  ветки ошибок открытия файла лога и «глотающих» close().

Изоляция: окружение очищается от всех ``NCHECK_*``, рабочая директория и
``Path.home()`` переносятся в ``tmp_path``; настоящие ``config.toml`` и
``ncheck.db`` не читаются и не пишутся. Состояние логгера восстанавливается.
"""

import io
import logging
import os
import sys
from pathlib import Path

import pytest

from ncheck import config, logging_config, settings


# ---------- Общие фикстуры ----------

@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch, tmp_path):
    """Чистое окружение и временная рабочая директория для каждого теста.

    Убирает все ``NCHECK_*`` переменные, переносит cwd и ``Path.home()``
    в ``tmp_path`` (чтобы тесты не зависели от config.toml разработчика),
    сбрасывает кэш настроек до и после теста штатным ``reset_settings()``.
    """
    for name in [key for key in os.environ if key.startswith("NCHECK_")]:
        monkeypatch.delenv(name, raising=False)

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: fake_home)
    monkeypatch.chdir(tmp_path)

    settings.reset_settings()
    yield
    settings.reset_settings()


@pytest.fixture
def restore_logging():
    """Возвращает логгер ``ncheck`` и полностью восстанавливает его состояние.

    Тесты не должны оставлять глобальных побочных эффектов: набор
    обработчиков, уровень и ``propagate`` возвращаются к значениям,
    снятым до теста.
    """
    logger = logging.getLogger(logging_config.ROOT_LOGGER_NAME)
    saved_handlers = list(logger.handlers)
    saved_level = logger.level
    saved_propagate = logger.propagate
    yield logger
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
    for handler in saved_handlers:
        logger.addHandler(handler)
    logger.setLevel(saved_level)
    logger.propagate = saved_propagate


# ========== settings.py: переменные окружения ==========

def test_env_overrides_apply_casters(monkeypatch):
    """Env-переопределения проходят через строчные/числовые/булевы привидения."""
    monkeypatch.setenv("NCHECK_SUBNET", "10.20.0.0/24")
    monkeypatch.setenv("NCHECK_SUBNETS", "10.1.0.0/24, 192.168.5.0/24,, 172.16.0.0/16")
    monkeypatch.setenv("NCHECK_PASSIVE_TIMEOUT", "42")
    monkeypatch.setenv("NCHECK_SERVER_PORT", "9999")
    monkeypatch.setenv("NCHECK_SERVER_AUTO_SCAN", " OFF ")
    monkeypatch.setenv("NCHECK_SERVER_AUTH_REQUIRED", "yes")
    monkeypatch.setenv("NCHECK_NOTIFY_DEDUP_HOURS", "1.5")
    monkeypatch.setenv("NCHECK_CHUNK_SIZE", "8")
    monkeypatch.setenv("NCHECK_NETBIOS_MAX_WORKERS", "3")
    monkeypatch.setenv("NCHECK_RETENTION_DAYS", "7")
    settings.reset_settings()

    assert settings.get("scan.subnet") == "10.20.0.0/24"
    # Пустые элементы списка отсеиваются, пробелы обрезаются.
    assert settings.get("scan.subnets") == [
        "10.1.0.0/24", "192.168.5.0/24", "172.16.0.0/16",
    ]
    assert settings.get("scan.passive_timeout") == 42
    assert settings.get("server.port") == 9999
    # _to_bool понимает регистр и пробелы.
    assert settings.get("server.auto_scan") is False
    assert settings.get("server.auth_required") is True
    assert settings.get("notifications.dedup_window_hours") == 1.5
    assert settings.get("limits.chunk_size") == 8
    assert settings.get("limits.netbios_max_workers") == 3
    assert settings.get("retention.known_retention_days") == 7


def test_empty_env_value_keeps_default(monkeypatch):
    """Пустая строка в переменной окружения игнорируется (значение не меняется)."""
    monkeypatch.setenv("NCHECK_PORTS", "")
    settings.reset_settings()

    assert settings.get("scan.ports") == settings.DEFAULT_CONFIG["scan"]["ports"]


def test_blank_subnets_env_falls_back_to_single_subnet(monkeypatch):
    """NCHECK_SUBNETS из одних пробелов/запятых даёт пустой список -> fallback."""
    monkeypatch.setenv("NCHECK_SUBNETS", " , , ")
    settings.reset_settings()

    assert settings.get("scan.subnets") == []
    assert settings.get_scan_subnets() == [settings.DEFAULT_CONFIG["scan"]["subnet"]]


def test_invalid_int_env_raises_value_error(monkeypatch):
    """Нечисловое значение числовой переменной -> ValueError с именем переменной."""
    monkeypatch.setenv("NCHECK_SERVER_PORT", "восемь-ноль")

    with pytest.raises(ValueError) as excinfo:
        settings.reset_settings()

    message = str(excinfo.value)
    assert "NCHECK_SERVER_PORT" in message
    assert "некорректное значение" in message
    # Исходное исключение сохранено как причина (raise ... from e).
    assert excinfo.value.__cause__ is not None
    # Убираем битую переменную, чтобы teardown фикстуры мог перезагрузить кэш.
    monkeypatch.delenv("NCHECK_SERVER_PORT", raising=False)


# ========== settings.py: загрузка и кэш ==========

def test_load_config_caches_until_force(tmp_path):
    """Повторный вызов возвращает кэш; force=True перечитывает файл."""
    cfg_file = tmp_path / "config.toml"
    cfg_file.write_text("""[scan]
subnet = "10.0.0.0/24"
""", encoding="utf-8")

    first = settings.load_config(path=cfg_file.as_posix(), force=True)
    assert settings.get_config() is first  # кэш, файл не перечитывается
    assert Path(settings.config_path()) == cfg_file.resolve()

    # Меняем файл: без force кэш остаётся старым.
    cfg_file.write_text("""[scan]
subnet = "10.9.0.0/24"
""", encoding="utf-8")
    assert settings.get("scan.subnet") == "10.0.0.0/24"

    # config.toml лежит в текущей директории — найдётся и при force-перечтении.
    refreshed = settings.load_config(force=True)
    assert refreshed["scan"]["subnet"] == "10.9.0.0/24"


def test_partial_toml_merges_with_defaults(tmp_path):
    """Частичный TOML объединяется со встроенными дефолтами по секциям."""
    db_file = (tmp_path / "custom.db").as_posix()
    cfg_file = tmp_path / "partial.toml"
    cfg_file.write_text(f"""[server]
port = 9999

[storage]
database = "{db_file}"
""", encoding="utf-8")
    settings.load_config(path=cfg_file.as_posix(), force=True)

    assert settings.get("server.port") == 9999
    # Неперекритые ключи секции остаются дефолтными.
    assert settings.get("server.host") == "127.0.0.1"
    assert settings.get("storage.database") == db_file
    assert settings.get("storage.history_file") == "scan_history.json"


def test_missing_toml_module_raises_runtime_error(tmp_path, monkeypatch):
    """Если TOML-парсер отсутствует, загрузка завершается понятной ошибкой."""
    cfg_file = tmp_path / "cfg.toml"
    cfg_file.write_text("""[scan]
subnet = "4.4.4.0/24"
""", encoding="utf-8")
    monkeypatch.setattr(settings, "tomllib", None)

    with pytest.raises(RuntimeError, match="Не найден модуль для чтения TOML"):
        settings.load_config(path=cfg_file.as_posix(), force=True)


def test_broken_toml_raises_runtime_error(tmp_path):
    """Битый TOML -> RuntimeError с именем файла (ветка разбора)."""
    cfg_file = tmp_path / "broken.toml"
    cfg_file.write_text("""[scan
subnet ==== 5.5.5.0/24
""", encoding="utf-8")

    with pytest.raises(RuntimeError, match="Не удалось разобрать"):
        settings.load_config(path=cfg_file.as_posix(), force=True)


def test_without_config_file_defaults_apply():
    """Конфиг-файл не найден: применяются встроенные дефолты, путь — None."""
    settings.reset_settings()

    assert settings.config_path() is None
    assert settings.get("scan.subnet") == settings.DEFAULT_CONFIG["scan"]["subnet"]
    assert settings.get_scan_subnets() == [settings.DEFAULT_CONFIG["scan"]["subnet"]]


def test_config_path_triggers_lazy_load(monkeypatch):
    """config_path() при пустом кэше сам запускает загрузку конфигурации."""
    monkeypatch.setattr(settings, "_CONFIG", None)

    assert settings.config_path() is None
    assert settings._CONFIG is not None


def test_get_falls_back_to_default_config(monkeypatch):
    """get(): отсутствующие пути берутся из DEFAULT_CONFIG, затем default."""
    monkeypatch.setattr(settings, "_CONFIG", {"scan": {"subnet": "10.0.0.0/24"}})

    assert settings.get("scan.subnet") == "10.0.0.0/24"
    assert settings.get("limits.chunk_size") == settings.DEFAULT_CONFIG["limits"]["chunk_size"]
    assert settings.get("totally.unknown.key", "fallback") == "fallback"
    # Путь проходит по загруженному словарю, но заканчивается на скаляре.
    assert settings.get("scan.subnet.deep", "fb") == "fb"


def test_as_dict_returns_independent_copy():
    """as_dict() — глубокая копия: изменения не протекают в настройки."""
    cfg = settings.as_dict()
    cfg["scan"]["subnet"] = "изменено"

    assert settings.get("scan.subnet") != "изменено"


# ========== settings.py: поиск файла конфигурации ==========

def test_ncheck_config_beats_cwd_config(tmp_path, monkeypatch):
    """NCHECK_CONFIG имеет приоритет над ./config.toml."""
    cwd_cfg = tmp_path / "config.toml"
    cwd_cfg.write_text("""[scan]
subnet = "1.1.1.0/24"
""", encoding="utf-8")
    env_cfg = tmp_path / "env-config.toml"
    env_cfg.write_text("""[scan]
subnet = "2.2.2.0/24"
""", encoding="utf-8")
    monkeypatch.setenv("NCHECK_CONFIG", env_cfg.as_posix())

    assert settings.find_config_file() == env_cfg.resolve()


def test_same_candidate_is_checked_once(tmp_path, monkeypatch):
    """Дубликат кандидата (env-путь == ./config.toml) пропускается (seen)."""
    cfg = tmp_path / "config.toml"
    cfg.write_text("""[scan]
subnet = "3.3.3.0/24"
""", encoding="utf-8")
    monkeypatch.setenv("NCHECK_CONFIG", cfg.as_posix())

    assert settings.find_config_file() == cfg.resolve()


def test_find_config_file_explicit_existing(tmp_path):
    """Явно указанный существующий файл возвращается сразу."""
    cfg = tmp_path / "explicit.toml"
    cfg.write_text("[scan]\n", encoding="utf-8")

    assert settings.find_config_file(str(cfg)) == cfg.resolve()


def test_find_config_file_explicit_missing_raises(tmp_path):
    """Явный путь к несуществующему файлу -> FileNotFoundError (не fallback)."""
    missing = tmp_path / "missing.toml"

    with pytest.raises(FileNotFoundError, match="Файл конфигурации не найден"):
        settings.find_config_file(str(missing))


def test_system_config_is_last_candidate(tmp_path, monkeypatch):
    """Системный /etc/ncheck/config.toml находится, если ничего ближе нет."""
    sys_cfg = tmp_path / "system-config.toml"
    sys_cfg.write_text("[scan]\nsubnet = \"9.9.9.0/24\"\n", encoding="utf-8")
    monkeypatch.setattr(settings, "SYSTEM_CONFIG_PATH", sys_cfg)

    assert settings.find_config_file() == sys_cfg.resolve()


def test_local_config_beats_system_config(tmp_path, monkeypatch):
    """Локальный ./config.toml имеет приоритет над системным."""
    local_cfg = tmp_path / "config.toml"
    local_cfg.write_text("[scan]\nsubnet = \"1.1.1.0/24\"\n", encoding="utf-8")
    sys_cfg = tmp_path / "system-config.toml"
    sys_cfg.write_text("[scan]\nsubnet = \"9.9.9.0/24\"\n", encoding="utf-8")
    monkeypatch.setattr(settings, "SYSTEM_CONFIG_PATH", sys_cfg)

    assert settings.find_config_file() == local_cfg.resolve()


def test_no_candidates_returns_none(tmp_path, monkeypatch):
    """Возвращает None, когда ни одного кандидата нет (включая системный)."""
    monkeypatch.setattr(
        settings, "SYSTEM_CONFIG_PATH", tmp_path / "missing-system.toml"
    )

    assert settings.find_config_file() is None


def test_find_config_file_survives_resolve_failure(tmp_path, monkeypatch):
    """Сбой Path.resolve() не ломает поиск: кандидат используется как есть."""
    cfg = tmp_path / "explicit.toml"
    cfg.write_text("[scan]\n", encoding="utf-8")

    def broken_resolve(self, *args, **kwargs):
        raise OSError("resolve недоступен")

    monkeypatch.setattr(Path, "resolve", broken_resolve)
    # Системный кандидат заменяется на заведомо отсутствующий — тест
    # не должен зависеть от того, установлен ли пакет на машине.
    monkeypatch.setattr(
        settings, "SYSTEM_CONFIG_PATH", tmp_path / "missing-system.toml"
    )

    # Ветка explicit: исключение глотается, файл находится без resolve.
    assert settings.find_config_file(str(cfg)) == Path(str(cfg))
    # Ветка цикла: все кандидаты падают в except, файлов нет -> None.
    assert settings.find_config_file() is None


# ========== settings.py: get_scan_subnets ==========

def test_get_scan_subnets_normalizes_and_dedups(monkeypatch):
    """Подсети нормализуются через ipaddress, дубликаты отсеиваются."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "scan": {
            "subnet": "192.168.0.0/24",
            "subnets": ["10.0.0.5/24", "10.0.0.0/24 ", "192.168.0.0/24", "10.0.0.0/24"],
        },
    })

    assert settings.get_scan_subnets() == ["10.0.0.0/24", "192.168.0.0/24"]


def test_get_scan_subnets_accepts_string_list(monkeypatch):
    """Строковое значение subnets разбирается как список через запятую."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "scan": {"subnet": "192.168.0.0/24", "subnets": "10.1.0.0/24, 172.16.0.0/16"},
    })

    assert settings.get_scan_subnets() == ["10.1.0.0/24", "172.16.0.0/16"]


def test_get_scan_subnets_skips_empty_entries(monkeypatch):
    """Пустые записи списка молча пропускаются."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "scan": {"subnet": "192.168.0.0/24", "subnets": ["", " 10.0.0.0/24 "]},
    })

    assert settings.get_scan_subnets() == ["10.0.0.0/24"]


def test_get_scan_subnets_invalid_cidr_raises(monkeypatch):
    """Некорректный CIDR -> ValueError с именем проблемы."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "scan": {"subnet": "192.168.0.0/24", "subnets": ["not.a.cidr"]},
    })

    with pytest.raises(ValueError, match="Некорректная подсеть"):
        settings.get_scan_subnets()


def test_get_scan_subnets_requires_any_subnet(monkeypatch):
    """Если все записи пустые — ошибка «не задана ни одна подсеть»."""
    monkeypatch.setattr(settings, "_CONFIG", {
        "scan": {"subnet": "", "subnets": [""]},
    })

    with pytest.raises(ValueError, match="Не задана ни одна подсеть"):
        settings.get_scan_subnets()


# ========== config.py: ленивый фасад ==========

def test_facade_constants_match_settings():
    """Имена прежних констант резолвятся в те же значения, что и settings.get."""
    assert config.DEFAULT_SUBNET == settings.get("scan.subnet")
    assert config.DB_FILE == settings.get("storage.database")
    assert config.SERVER_PORT == settings.get("server.port")
    assert config.CHUNK_SIZE == settings.DEFAULT_CONFIG["limits"]["chunk_size"]


def test_excel_style_names_resolve_via_facade():
    """Имена стилей Excel проксируются в ncheck.excel_styles (лениво)."""
    from ncheck import excel_styles

    for name in sorted(config._EXCEL_STYLE_NAMES):
        assert getattr(config, name) is getattr(excel_styles, name)


def test_unknown_attribute_raises_attribute_error():
    """Неизвестное имя модуля-фасада -> AttributeError с понятным текстом."""
    with pytest.raises(AttributeError, match="has no attribute"):
        config.NO_SUCH_CONSTANT  # обращение к атрибуту и есть проверка


def test_dir_lists_constants_and_styles():
    """__dir__ содержит константы настроек и имена стилей, отсортирован."""
    names = dir(config)

    assert {"DEFAULT_SUBNET", "SERVER_PORT", "FILL_FREE", "BORDER"} <= set(names)
    assert names == sorted(names)


# ========== logging_config.py ==========

def test_configure_writes_file_and_console(tmp_path, capsys, restore_logging):
    """Конфигурация ставит файловый и консольный обработчики с уровнем."""
    log_file = tmp_path / "app.log"
    logger = logging_config.configure_logging(
        level=logging.WARNING, log_file=str(log_file)
    )

    assert logger.name == logging_config.ROOT_LOGGER_NAME
    assert len(logger.handlers) == 2
    assert all(handler.level == logging.WARNING for handler in logger.handlers)

    logger.warning("файловое предупреждение")
    logger.info("это скрыто")  # ниже уровня WARNING
    for handler in logger.handlers:
        handler.flush()

    text = log_file.read_text(encoding="utf-8")
    assert "файловое предупреждение" in text
    assert "WARNING" in text and "ncheck" in text  # FILE_FORMAT
    assert "это скрыто" not in text

    captured = capsys.readouterr()
    assert "файловое предупреждение" in captured.err
    assert "это скрыто" not in captured.err


def test_reconfigure_replaces_old_handlers(tmp_path, restore_logging):
    """Повторный вызов заменяет прежние обработчики и закрывает старые."""
    first_file = tmp_path / "first.log"
    second_file = tmp_path / "second.log"

    logger = logging_config.configure_logging(level=logging.INFO, log_file=str(first_file))
    old_handlers = list(logger.handlers)

    logging_config.configure_logging(level=logging.INFO, log_file=str(second_file))
    new_handlers = list(logger.handlers)

    assert len(new_handlers) == 2
    assert not (set(map(id, old_handlers)) & set(map(id, new_handlers)))
    # Старые файловые обработчики закрыты (их stream снят); у консольного
    # handler close() базового StreamHandler stream не обнуляет.
    for handler in old_handlers:
        if isinstance(handler, logging.FileHandler):
            assert handler.stream is None

    logger = logging.getLogger(logging_config.ROOT_LOGGER_NAME)
    logger.warning("второй запуск")
    for handler in logger.handlers:
        handler.flush()

    assert "второй запуск" in second_file.read_text(encoding="utf-8")
    assert "второй запуск" not in first_file.read_text(encoding="utf-8")


def test_failed_log_file_keeps_previous_configuration(tmp_path, restore_logging):
    """Ошибка открытия файла лога -> OSError, прежняя конфигурация цела."""
    logger = logging_config.configure_logging(
        level=logging.INFO, log_file=str(tmp_path / "ok.log")
    )
    before = list(logger.handlers)

    bad_path = tmp_path / "no-such-dir" / "app.log"
    with pytest.raises(OSError):
        logging_config.configure_logging(level=logging.INFO, log_file=str(bad_path))

    assert logger.handlers == before


class _BrokenCloseHandler(logging.Handler):
    """Обработчик, у которого close() падает: проверка «глотающей» ветки."""

    def emit(self, record):
        pass

    def close(self):
        raise RuntimeError("close взорвался")


def test_close_error_on_configure_is_swallowed(restore_logging):
    """configure_logging прощает сбой close() у прежнего обработчика."""
    restore_logging.addHandler(_BrokenCloseHandler())

    logger = logging_config.configure_logging()

    assert [type(h).__name__ for h in logger.handlers] == ["_DynamicStderrHandler"]


def test_close_error_on_reset_is_swallowed(restore_logging):
    """reset_logging снимает обработчики даже если close() у них падает."""
    restore_logging.addHandler(_BrokenCloseHandler())

    logging_config.reset_logging()

    assert restore_logging.handlers == []
    assert restore_logging.level == logging.NOTSET
    assert restore_logging.propagate is True


def test_console_handler_follows_current_stderr(monkeypatch, restore_logging):
    """_DynamicStderrHandler на каждый emit берёт актуальный sys.stderr."""
    logging_config.configure_logging(level=logging.INFO)

    buffer = io.StringIO()
    monkeypatch.setattr(sys, "stderr", buffer)
    # Дочерний логгер наследует обработчики родителя ncheck (propagate выключен).
    logging.getLogger("ncheck.child").warning("детское сообщение")

    assert "детское сообщение" in buffer.getvalue()
