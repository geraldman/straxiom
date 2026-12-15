"""Deterministic statistical UEBA v1 baseline model for STRAXIOM (D-037).

Trains an unsupervised rarity baseline on benign normalized ``ecs_events``
records (supporting both OpenObserve flattened underscore keys and nested
ECS JSON / dotted keys) across four features:

1. ``login_hour``: UTC hour (0..23) per ``(host_name, user_name)`` (fallback ``host_name``)
   on authentication events.
2. ``source_ip``: ``source_ip`` per ``(host_name, user_name)`` (fallback ``host_name``)
   on authentication and network events.
3. ``process_name``: ``process_name`` (or basename of ``process_executable``) per
   ``host_name`` and ``(host_name, user_name)``.
4. ``parent_child``: ``(process_parent_name, process_name)`` pairs per ``host_name``
   on process events.

Relative rarity math (monotonic, bounded in ``[0.0, 1.0]``):
- If a profile has ``total == 0`` baseline events for a feature, the feature is
  marked ``"no_baseline"`` rather than silently scored ``0.0`` or ``1.0``.
- If a value is completely unseen (``count == 0`` with ``total > 0``): ``score = 1.0``.
- If ``count > 0``: compare ``count`` against the uniform-expected count
  ``typical = max(1.0, total / max(1, num_unique))``:
  - ``ratio = count / typical``
  - If ``ratio >= 1.0`` (seen at or above typical frequency): ``score = 0.0``.
  - If ``ratio < 1.0``: ``score = round(1.0 - ratio, 4)``.

Combined score across applicable numeric features:
``rarity_score = round(max(scores) * 0.7 + mean(scores) * 0.3, 4)``.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Mapping

SCHEMA_VERSION = "1.0"
DEFAULT_ANOMALY_THRESHOLD = 0.70

_COMPACT_TZ_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def _clean_str(value: Any) -> str | None:
    """Return a stripped non-empty, non-placeholder string or None."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or cleaned == "-":
        return None
    return cleaned


def _basename(path: str | None) -> str | None:
    """Extract filename basename across POSIX and Windows path separators."""
    cleaned = _clean_str(path)
    if cleaned is None:
        return None
    normalized = cleaned.replace("\\", "/").rstrip("/")
    if not normalized:
        return None
    name = normalized.rsplit("/", 1)[-1].strip()
    return name if name and name != "-" else None


def _extract_raw(
    event: Mapping[str, Any],
    flat_key: str,
    dotted_path: tuple[str, ...],
) -> Any:
    """Read an ECS field from flat underscore, flat dotted, or nested dict form."""
    if flat_key in event and event[flat_key] is not None:
        return event[flat_key]
    dotted_key = ".".join(dotted_path)
    if dotted_key in event and event[dotted_key] is not None:
        return event[dotted_key]
    cursor: Any = event
    for part in dotted_path:
        if not isinstance(cursor, Mapping) or part not in cursor:
            return None
        cursor = cursor[part]
    return cursor


def _extract_category(event: Mapping[str, Any]) -> str | None:
    """Extract normalized lowercase event.category (handles string or 1-element list)."""
    raw = _extract_raw(event, "event_category", ("event", "category"))
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    cleaned = _clean_str(raw)
    return cleaned.lower() if cleaned is not None else None


def parse_event_timestamp(event: Mapping[str, Any]) -> datetime | None:
    """Parse ``_timestamp`` (OpenObserve epoch us) or ``@timestamp`` (RFC 3339) to UTC datetime."""
    raw = event.get("_timestamp")
    if raw is None:
        raw = event.get("@timestamp")
    if raw is None:
        return None

    if isinstance(raw, bool):
        return None

    if isinstance(raw, (int, float)):
        return _epoch_to_utc(float(raw))

    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        # Numeric epoch encoded as string
        try:
            numeric = float(text)
        except ValueError:
            numeric = None
        if numeric is not None:
            return _epoch_to_utc(numeric)

        # RFC 3339 / ISO 8601 string
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        else:
            text = _COMPACT_TZ_RE.sub(r"\1:\2", text)
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    return None


def _epoch_to_utc(value: float) -> datetime | None:
    """Convert epoch seconds, milliseconds, microseconds, or nanoseconds to UTC datetime."""
    abs_val = abs(value)
    if abs_val >= 1e17:
        seconds = value / 1e9
    elif abs_val >= 1e14:
        seconds = value / 1e6
    elif abs_val >= 1e11:
        seconds = value / 1e3
    else:
        seconds = value
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def extract_ecs_features(event: Mapping[str, Any]) -> dict[str, Any]:
    """Extract normalized UEBA v1 fields from an OpenObserve or nested ECS event."""
    dt = parse_event_timestamp(event)
    event_category = _extract_category(event)

    host_name = _clean_str(_extract_raw(event, "host_name", ("host", "name")))
    if host_name is None:
        host_name = _clean_str(_extract_raw(event, "agent_name", ("agent", "name")))

    user_name = _clean_str(_extract_raw(event, "user_name", ("user", "name")))

    process_name = _basename(
        _clean_str(_extract_raw(event, "process_name", ("process", "name")))
    )
    if process_name is None:
        process_name = _basename(
            _clean_str(
                _extract_raw(event, "process_executable", ("process", "executable"))
            )
        )

    process_parent_name = _basename(
        _clean_str(
            _extract_raw(event, "process_parent_name", ("process", "parent", "name"))
        )
    )
    if process_parent_name is None:
        process_parent_name = _basename(
            _clean_str(
                _extract_raw(
                    event,
                    "process_parent_executable",
                    ("process", "parent", "executable"),
                )
            )
        )

    source_ip = _clean_str(_extract_raw(event, "source_ip", ("source", "ip")))

    login_hour_utc: int | None = None
    if event_category == "authentication" and dt is not None:
        login_hour_utc = dt.hour

    return {
        "timestamp": dt,
        "event_category": event_category,
        "host_name": host_name,
        "user_name": user_name,
        "process_name": process_name,
        "process_parent_name": process_parent_name,
        "source_ip": source_ip,
        "login_hour_utc": login_hour_utc,
    }


def _format_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_relative_rarity(count: int, total: int, num_unique: int) -> tuple[float, float]:
    """Compute relative rarity score in [0.0, 1.0] and the typical baseline count.

    Caller must ensure ``total > 0``.
    """
    typical = max(1.0, total / max(1, num_unique))
    if count <= 0:
        return 1.0, round(typical, 4)
    ratio = count / typical
    if ratio >= 1.0:
        return 0.0, round(typical, 4)
    return round(1.0 - ratio, 4), round(typical, 4)


def combine_feature_scores(scores: Iterable[float]) -> float:
    """Combine applicable numeric feature rarity scores into an overall score in [0.0, 1.0]."""
    values = list(scores)
    if not values:
        raise ValueError("combine_feature_scores requires at least one numeric score")
    peak = max(values)
    mean = sum(values) / len(values)
    return round(peak * 0.7 + mean * 0.3, 4)


def time_split_events(
    events: Iterable[Mapping[str, Any]],
    train_ratio: float = 0.7,
) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    """Chronologically split events into ``(train_events, test_events)`` with zero leakage.

    Events are sorted ascending by their parsed UTC timestamp so that
    ``max(train_ts) <= min(test_ts)``. Raises ``ValueError`` if ``train_ratio``
    is outside ``(0, 1)`` or any event lacks a valid timestamp.
    """
    if not (0.0 < train_ratio < 1.0):
        raise ValueError(f"train_ratio must be strictly between 0 and 1, got {train_ratio}")

    stamped: list[tuple[datetime, int, Mapping[str, Any]]] = []
    for idx, event in enumerate(events):
        dt = parse_event_timestamp(event)
        if dt is None:
            raise ValueError(f"Event at index {idx} is missing a valid _timestamp or @timestamp")
        stamped.append((dt, idx, event))

    stamped.sort(key=lambda item: (item[0], item[1]))
    split_idx = int(len(stamped) * train_ratio)
    train_events = [item[2] for item in stamped[:split_idx]]
    test_events = [item[2] for item in stamped[split_idx:]]
    return train_events, test_events


def _increment(table: dict[str, int], key: str) -> None:
    table[key] = table.get(key, 0) + 1


class UEBABaseline:
    """Unsupervised deterministic frequency baseline for STRAXIOM UEBA v1."""

    def __init__(
        self,
        *,
        schema_version: str = SCHEMA_VERSION,
        trained_at_utc: str | None = None,
        train_event_count: int = 0,
        time_range_utc: list[str | None] | None = None,
        host_event_counts: dict[str, int] | None = None,
        host_login_hours: dict[str, dict[str, int]] | None = None,
        host_user_login_hours: dict[str, dict[str, dict[str, int]]] | None = None,
        host_source_ips: dict[str, dict[str, int]] | None = None,
        host_user_source_ips: dict[str, dict[str, dict[str, int]]] | None = None,
        host_processes: dict[str, dict[str, int]] | None = None,
        host_user_processes: dict[str, dict[str, dict[str, int]]] | None = None,
        host_parent_child: dict[str, dict[str, dict[str, int]]] | None = None,
    ) -> None:
        self.schema_version = schema_version
        self.trained_at_utc = trained_at_utc or _format_utc(datetime.now(timezone.utc))
        self.train_event_count = int(train_event_count)
        self.time_range_utc: list[str | None] = (
            list(time_range_utc) if time_range_utc is not None else [None, None]
        )
        self.host_event_counts: dict[str, int] = host_event_counts or {}
        self.host_login_hours: dict[str, dict[str, int]] = host_login_hours or {}
        self.host_user_login_hours: dict[str, dict[str, dict[str, int]]] = (
            host_user_login_hours or {}
        )
        self.host_source_ips: dict[str, dict[str, int]] = host_source_ips or {}
        self.host_user_source_ips: dict[str, dict[str, dict[str, int]]] = (
            host_user_source_ips or {}
        )
        self.host_processes: dict[str, dict[str, int]] = host_processes or {}
        self.host_user_processes: dict[str, dict[str, dict[str, int]]] = (
            host_user_processes or {}
        )
        self.host_parent_child: dict[str, dict[str, dict[str, int]]] = (
            host_parent_child or {}
        )

    @classmethod
    def fit(
        cls,
        events: Iterable[Mapping[str, Any]],
        *,
        trained_at_utc: str | None = None,
    ) -> "UEBABaseline":
        """Fit a new UEBA baseline from an iterable of benign ECS event dicts."""
        baseline = cls(trained_at_utc=trained_at_utc)
        baseline.update(events)
        return baseline

    def update(self, events: Iterable[Mapping[str, Any]]) -> None:
        """Ingest benign ECS event dicts into this baseline's frequency tables."""
        min_dt = (
            parse_event_timestamp({"@timestamp": self.time_range_utc[0]})
            if self.time_range_utc[0]
            else None
        )
        max_dt = (
            parse_event_timestamp({"@timestamp": self.time_range_utc[1]})
            if self.time_range_utc[1]
            else None
        )

        for event in events:
            if not isinstance(event, Mapping):
                continue
            self.train_event_count += 1
            feat = extract_ecs_features(event)

            dt: datetime | None = feat["timestamp"]
            if dt is not None:
                if min_dt is None or dt < min_dt:
                    min_dt = dt
                if max_dt is None or dt > max_dt:
                    max_dt = dt

            host = feat["host_name"]
            if host is None:
                continue

            _increment(self.host_event_counts, host)
            category = feat["event_category"]
            user = feat["user_name"]
            proc = feat["process_name"]
            parent = feat["process_parent_name"]
            src_ip = feat["source_ip"]
            login_hour = feat["login_hour_utc"]

            # 1. Login hour rarity (authentication events)
            if login_hour is not None:
                hour_key = str(login_hour)
                _increment(self.host_login_hours.setdefault(host, {}), hour_key)
                if user is not None:
                    user_hours = self.host_user_login_hours.setdefault(host, {}).setdefault(
                        user, {}
                    )
                    _increment(user_hours, hour_key)

            # 2. Source host / IP rarity (authentication / network events)
            if src_ip is not None and category in ("authentication", "network", None):
                _increment(self.host_source_ips.setdefault(host, {}), src_ip)
                if user is not None:
                    user_ips = self.host_user_source_ips.setdefault(host, {}).setdefault(
                        user, {}
                    )
                    _increment(user_ips, src_ip)

            # 3. Process rarity (per host and per host+user)
            if proc is not None:
                _increment(self.host_processes.setdefault(host, {}), proc)
                if user is not None:
                    user_procs = self.host_user_processes.setdefault(host, {}).setdefault(
                        user, {}
                    )
                    _increment(user_procs, proc)

            # 4. Parent-child process pair rarity (process events)
            if parent is not None and proc is not None and category in ("process", None):
                parent_map = self.host_parent_child.setdefault(host, {}).setdefault(
                    parent, {}
                )
                _increment(parent_map, proc)

        self.time_range_utc = [_format_utc(min_dt), _format_utc(max_dt)]

    def host_event_count(self, host_name: str) -> int:
        """Return total baseline training events seen for ``host_name``."""
        return self.host_event_counts.get(host_name, 0)

    def _profiles_payload(self) -> dict[str, Any]:
        return {
            "host_event_counts": self.host_event_counts,
            "host_login_hours": self.host_login_hours,
            "host_user_login_hours": self.host_user_login_hours,
            "host_source_ips": self.host_source_ips,
            "host_user_source_ips": self.host_user_source_ips,
            "host_processes": self.host_processes,
            "host_user_processes": self.host_user_processes,
            "host_parent_child": self.host_parent_child,
        }

    def compute_sha256(self) -> str:
        """Compute deterministic SHA-256 over schema version, counts, time range, and profiles."""
        canonical = json.dumps(
            {
                "schema_version": self.schema_version,
                "train_event_count": self.train_event_count,
                "time_range_utc": self.time_range_utc,
                "profiles": self._profiles_payload(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this baseline to a JSON-compatible dictionary with integrity metadata."""
        return {
            "schema_version": self.schema_version,
            "trained_at_utc": self.trained_at_utc,
            "train_event_count": self.train_event_count,
            "time_range_utc": list(self.time_range_utc),
            "baseline_sha256": self.compute_sha256(),
            "profiles": self._profiles_payload(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "UEBABaseline":
        """Deserialize a baseline dict and verify ``baseline_sha256`` if present."""
        if not isinstance(data, Mapping):
            raise ValueError("Baseline payload must be a JSON object")

        schema_version = str(data.get("schema_version", SCHEMA_VERSION))
        if schema_version != SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported UEBA baseline schema_version: {schema_version!r} "
                f"(expected {SCHEMA_VERSION!r})"
            )

        profiles = data.get("profiles")
        if not isinstance(profiles, Mapping):
            raise ValueError("Baseline payload is missing 'profiles' mapping")

        time_range = data.get("time_range_utc", [None, None])
        if not isinstance(time_range, list) or len(time_range) != 2:
            raise ValueError("Baseline 'time_range_utc' must be a 2-element list")

        baseline = cls(
            schema_version=schema_version,
            trained_at_utc=data.get("trained_at_utc"),
            train_event_count=int(data.get("train_event_count", 0)),
            time_range_utc=[time_range[0], time_range[1]],
            host_event_counts=_copy_1d_counts(profiles.get("host_event_counts", {})),
            host_login_hours=_copy_2d_counts(profiles.get("host_login_hours", {})),
            host_user_login_hours=_copy_3d_counts(
                profiles.get("host_user_login_hours", {})
            ),
            host_source_ips=_copy_2d_counts(profiles.get("host_source_ips", {})),
            host_user_source_ips=_copy_3d_counts(
                profiles.get("host_user_source_ips", {})
            ),
            host_processes=_copy_2d_counts(profiles.get("host_processes", {})),
            host_user_processes=_copy_3d_counts(
                profiles.get("host_user_processes", {})
            ),
            host_parent_child=_copy_3d_counts(profiles.get("host_parent_child", {})),
        )

        expected_sha = data.get("baseline_sha256")
        if expected_sha is not None:
            actual_sha = baseline.compute_sha256()
            if actual_sha != expected_sha:
                raise ValueError(
                    f"Baseline integrity check failed: expected sha256 {expected_sha}, "
                    f"computed {actual_sha}"
                )
        return baseline

    def save(self, path: str | Path) -> Path:
        """Persist this baseline as deterministic LF-terminated JSON."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        return target

    @classmethod
    def load(cls, path: str | Path) -> "UEBABaseline":
        """Load and validate a persisted UEBA baseline JSON file."""
        target = Path(path)
        with target.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return cls.from_dict(data)


def _copy_1d_counts(raw: Any) -> dict[str, int]:
    if not isinstance(raw, Mapping):
        raise ValueError("Expected count mapping")
    return {str(k): int(v) for k, v in raw.items()}


def _copy_2d_counts(raw: Any) -> dict[str, dict[str, int]]:
    if not isinstance(raw, Mapping):
        raise ValueError("Expected nested count mapping")
    return {str(k): _copy_1d_counts(v) for k, v in raw.items()}


def _copy_3d_counts(raw: Any) -> dict[str, dict[str, dict[str, int]]]:
    if not isinstance(raw, Mapping):
        raise ValueError("Expected 3-level nested count mapping")
    return {str(k): _copy_2d_counts(v) for k, v in raw.items()}


def _load_events_jsonl(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no} of {path}: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"Expected JSON object on line {line_no} of {path}")
            events.append(record)
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m ueba.model",
        description="Fit and serialize a deterministic STRAXIOM UEBA v1 baseline.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    fit_parser = subparsers.add_parser(
        "fit",
        help="Train a UEBA baseline from a benign ECS JSONL file.",
    )
    fit_parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to input ECS JSONL file.",
    )
    fit_parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Path to write serialized baseline JSON.",
    )
    fit_parser.add_argument(
        "--train-ratio",
        type=float,
        default=None,
        help="Optional chronological split ratio in (0, 1) to fit only the earlier slice.",
    )

    args = parser.parse_args(argv)
    if args.command == "fit":
        events = _load_events_jsonl(args.input)
        if args.train_ratio is not None:
            events, _ = time_split_events(events, train_ratio=args.train_ratio)
        baseline = UEBABaseline.fit(events)
        baseline.save(args.output)
        summary = {
            "output": str(args.output),
            "train_event_count": baseline.train_event_count,
            "hosts": sorted(baseline.host_event_counts.keys()),
            "time_range_utc": baseline.time_range_utc,
            "baseline_sha256": baseline.compute_sha256(),
        }
        print(json.dumps(summary, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
