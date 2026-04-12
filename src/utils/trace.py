"""Lightweight trace/logging helper for DockerPulse.

Call ``setup_logging(verbose=True)`` once (from the Typer app callback) to
enable DEBUG output.  Each module gets its own named sub-logger via
``get_logger()``.

Normal usage (verbose=False): WARNING level → silent in practice.
Verbose usage (-v):            DEBUG level  → timestamped trace lines.
"""

import logging

from rich.logging import RichHandler

_ROOT = "dockerpulse"


def setup_logging(verbose: bool) -> None:
    """Configure the root 'dockerpulse' logger.

    Safe to call multiple times; subsequent calls are no-ops.
    """
    logger = logging.getLogger(_ROOT)
    if logger.handlers:
        return  # already configured (e.g. called twice, or in tests)
    level = logging.DEBUG if verbose else logging.WARNING
    handler = RichHandler(
        show_path=False,
        markup=False,
        rich_tracebacks=False,
        log_time_format="[%X]",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.setLevel(level)
    logger.addHandler(handler)
    logger.propagate = False


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the 'dockerpulse' namespace.

    Example: get_logger("trivy") → logging.Logger("dockerpulse.trivy")
    """
    return logging.getLogger(f"{_ROOT}.{name}")
