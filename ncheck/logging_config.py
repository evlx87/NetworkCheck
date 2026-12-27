"""Настройка логирования NetworkCheck.

Библиотечные модули только пишут в логгеры (``logging.getLogger(__name__)``)
и ничего не печатают в stdout. Обработчики (консоль/файл) настраивают точки
входа — CLI — через :func:`configure_logging`.

Иерархия логгеров: ``ncheck`` → ``ncheck.cli``, ``ncheck.scanner``,
``ncheck.server.app`` и т. д. Все дочерние логгеры наследуют обработчики
родителя ``ncheck``.
"""

import logging
import logging.handlers
import sys

ROOT_LOGGER_NAME = "ncheck"
CONSOLE_FORMAT = "%(message)s"
FILE_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
# Дефолты ротации файла лога: 5 МБ на файл и три резервные копии
# (scan.log.1 … scan.log.3). Логи дописываются между запусками и не
# затираются — это важно для диагностики повторных запусков.
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_BACKUP_COUNT = 3

logger = logging.getLogger(__name__)


class _DynamicStderrHandler(logging.StreamHandler):
    """StreamHandler, который на каждый emit берёт актуальный sys.stderr.

    Позволяет подменять sys.stderr (тесты, перенаправление) уже после
    настройки логирования.
    """

    def emit(self, record):
        self.stream = sys.stderr
        super().emit(record)


def configure_logging(level=logging.INFO, log_file=None,
                      max_bytes=DEFAULT_MAX_BYTES,
                      backup_count=DEFAULT_BACKUP_COUNT):
    """Настраивает логгер ``ncheck``: консоль (stderr) и опционально файл.

    Повторный вызов заменяет прежние обработчики (старые закрываются).
    Возвращает логгер ``ncheck``. Если не удалось открыть ``log_file``,
    выбрасывает OSError, не меняя текущую конфигурацию.

    Файловый обработчик — :class:`~logging.handlers.RotatingFileHandler`:
    запись идёт в конец файла (mode="a"), при достижении ``max_bytes``
    байт файл ротируется с хранением ``backup_count`` резервных копий.
    Ранее использовался FileHandler(mode="w"), и логи затирались при
    каждом запуске. Сигнатура совместима: ``max_bytes`` и ``backup_count``
    — необязательные параметры с дефолтами.
    """
    handlers = []

    # Сначала открываем файл: при ошибке прежняя конфигурация остаётся целой.
    if log_file:
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, mode="a", encoding="utf-8",
            maxBytes=max_bytes, backupCount=backup_count,
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(logging.Formatter(FILE_FORMAT))
        handlers.append(file_handler)

    console = _DynamicStderrHandler()
    console.setLevel(level)
    console.setFormatter(logging.Formatter(CONSOLE_FORMAT))
    handlers.append(console)

    root = logging.getLogger(ROOT_LOGGER_NAME)
    for old in list(root.handlers):
        root.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass
    root.setLevel(level)
    root.propagate = False
    for handler in handlers:
        root.addHandler(handler)
    logger.debug(
        "Логирование настроено: уровень %s, файл %s",
        logging.getLevelName(level), log_file or "только консоль",
    )
    return root


def reset_logging():
    """Снимает обработчики с логгера ``ncheck`` (для тестов)."""
    root = logging.getLogger(ROOT_LOGGER_NAME)
    for old in list(root.handlers):
        root.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass
    root.setLevel(logging.NOTSET)
    root.propagate = True
