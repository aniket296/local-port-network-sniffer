"""Rotating file logger and thread-safe UI status queue handler."""

from __future__ import annotations

import logging
import queue
from logging.handlers import RotatingFileHandler
from pathlib import Path

from src.utils.config import get_log_file_path

LOGGER_NAME = "local_port_sniffer"


class QueueLogHandler(logging.Handler):
    """Thread-safe logging handler that pushes formatted log lines to a queue."""

    def __init__(self, log_queue: queue.Queue[str]) -> None:
        super().__init__()
        self._queue = log_queue

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            self._queue.put_nowait(msg)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(self.format(record))
            except Exception:
                pass
        except Exception:
            self.handleError(record)


def setup_logger(
    log_level: str = "INFO",
    log_file: Path | None = None,
    ui_queue: queue.Queue[str] | None = None,
) -> logging.Logger:
    """Configure and return the application rotating file logger."""
    logger = logging.getLogger(LOGGER_NAME)
    level = getattr(logging, log_level.upper(), logging.INFO)
    logger.setLevel(level)
    logger.propagate = False

    # Clear existing handlers if re-initialized
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    target_file = log_file or get_log_file_path()
    target_file.parent.mkdir(parents=True, exist_ok=True)

    file_formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = RotatingFileHandler(
        filename=str(target_file),
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    if ui_queue is not None:
        ui_handler = QueueLogHandler(ui_queue)
        ui_handler.setLevel(level)
        ui_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        logger.addHandler(ui_handler)

    return logger


def get_logger() -> logging.Logger:
    """Return the configured application logger (initializing defaults if needed)."""
    logger = logging.getLogger(LOGGER_NAME)
    if not logger.handlers:
        return setup_logger()
    return logger
