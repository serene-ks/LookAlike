from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from typing import Iterator


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


@contextmanager
def measure_latency_ms() -> Iterator[dict[str, float]]:
    """Context manager recording elapsed wall-clock milliseconds."""
    bucket = {"ms": 0.0}
    start = time.perf_counter()
    try:
        yield bucket
    finally:
        bucket["ms"] = round((time.perf_counter() - start) * 1000.0, 2)
