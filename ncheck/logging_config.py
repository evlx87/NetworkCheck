"""Настройка логирования NetworkCheck.

Библиотечные модули только пишут в логгеры (``logging.getLogger(__name__)``)
и ничего не печатают в stdout. Обработчики (консоль/файл) настраивают точки
входа — CLI — через :func:`configure_logging`.

Иерархия логгеров: ``ncheck`` → ``ncheck.cli``, ``ncheck.scanner``,
``ncheck.server.app`` и т. д. Все дочерние логгеры наследуют обработчики
родителя ``ncheck``.
"""

import logging
import sys

ROOT_LOGGER_NAME = "ncheck"
CONSOLE_FORMAT = "%(message)s"
FILE_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


class _DynamicStderrHandler(logging.StreamHandler):
    """StreamHandler, который на каждый emit берёт актуальный sys.stderr.

    Позволяет подменять sys.stderr (тесты, перенаправление) уже после
    настройки логирования.
    """

    def emit(self, record):
        self.stream = sys.stderr
        super().emit(record)


def configure_logging(level=logging.INFO, log_file=None):
    """Настраивает логгер ``ncheck``: консоль (stderr) и опционально файл.

    Повторный вызов заменяет прежние обработчики (старые закрываются).
    Возвращает логгер ``ncheck``. Если не удалось открыть ``log_file``,
    выбрасывает OSError, не меняя текущую конфигурацию.
    """
    handlers = []

    # Сначала открываем файл: при ошибке прежняя конфигурация остаётся целой.
    if log_file:
        file_handler = logging.FileHandler(log_file, mode="w", encoding="utf-8")
        file_handler.setLevel(level)
        file_handler.setFormatter(logging.Formatter(FILE_FORMAT))
        handlers.append(file_handler)

    console = _DynamicStderrHandler()
    console.setLevel(level)
    console.setFormatter(logging.Formatter(CONSOLE_FORMAT))
    handlers.append(console)

    logger = logging.getLogger(ROOT_LOGGER_NAME)
    for old in list(logger.handlers):
        logger.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass
    logger.setLevel(level)
    logger.propagate = False
    for handler in handlers:
        logger.addHandler(handler)
    return logger


def reset_logging():
    """Снимает обработчики с логгера ``ncheck`` (для тестов)."""
    logger = logging.getLogger(ROOT_LOGGER_NAME)
    for old in list(logger.handlers):
        logger.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass
    logger.setLevel(logging.NOTSET)
    logger.propagate = True
