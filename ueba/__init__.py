"""STRAXIOM Phase 5 deterministic statistical UEBA v1 package (D-037)."""

from __future__ import annotations

from typing import Any

__all__ = [
    "DEFAULT_ANOMALY_THRESHOLD",
    "SCHEMA_VERSION",
    "UEBABaseline",
    "score_ecs_event",
    "time_split_events",
    "ueba_lookup",
]


def __getattr__(name: str) -> Any:
    if name in (
        "DEFAULT_ANOMALY_THRESHOLD",
        "SCHEMA_VERSION",
        "UEBABaseline",
        "time_split_events",
    ):
        from ueba import model

        return getattr(model, name)
    if name in ("score_ecs_event", "ueba_lookup"):
        from ueba import lookup

        return getattr(lookup, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
