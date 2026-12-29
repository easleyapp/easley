"""Configure Easley process diagnostics from ``LOG_LEVEL``."""

from __future__ import annotations

import logging
import sys
from typing import TextIO

_LOGGER_NAME = "easley_core"
_HANDLER_MARKER = "_easley_diagnostics_handler"
_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warn": logging.WARNING,
    "error": logging.ERROR,
}


def log_level_value(level: str) -> int:
    """Return the logging level for a validated ``LOG_LEVEL`` value."""
    return _LEVELS.get(level.lower(), logging.INFO)


def configure_logging(
    level: str, *, stream: TextIO | None = None
) -> logging.Logger:
    """Apply ``LOG_LEVEL`` to Easley diagnostics without duplicate handlers.

    Configures only the ``easley_core`` logger. Access logs and third-party
    HTTP, SQL and SMTP tracing stay at their defaults. Replacing an existing
    handler installed by this function keeps repeated startup calls idempotent.
    """
    logger = logging.getLogger(_LOGGER_NAME)
    for handler in list(logger.handlers):
        if getattr(handler, _HANDLER_MARKER, False):
            logger.removeHandler(handler)
            handler.close()
    handler = logging.StreamHandler(sys.stderr if stream is None else stream)
    setattr(handler, _HANDLER_MARKER, True)
    handler.setFormatter(
        logging.Formatter("%(levelname)s %(name)s: %(message)s")
    )
    logger.addHandler(handler)
    logger.setLevel(log_level_value(level))
    return logger
