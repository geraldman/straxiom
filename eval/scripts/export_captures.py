"""OpenObserve v1.1.2 live capture exporter for STRAXIOM Phase 6.

Reads UTC ground-truth label JSON files produced by ``lab/ansible/attack.yml``
and ``eval/scripts/run-benign.ps1``, queries OpenObserve ``_search`` with
paginated SQL over padded UTC windows, deterministically deduplicates rows,
and writes one ``<run_id>.jsonl`` file per run plus ``export_summary.json``.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_STREAM_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def parse_utc_to_us(ts: str) -> int:
    """Parse an ISO-8601/RFC3339 UTC timestamp string to epoch microseconds."""
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("Timestamp must be a non-empty string.")
    normalized = ts.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp: {ts!r}") from exc
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone offset or 'Z': {ts!r}")
    delta = dt.astimezone(timezone.utc) - _EPOCH_UTC
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def row_dedup_key(row: dict[str, Any]) -> str:
    """Return a deterministic SHA-256 deduplication key for an exported row."""
    parts = [
        str(row.get("_timestamp", "")),
        str(row.get("event_original", "")),
        str(row.get("process_pid", "")),
        str(row.get("file_path", "")),
        str(row.get("rule_id", "")),
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def _basic_auth_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _validate_stream(stream: str) -> str:
    if not _STREAM_RE.match(stream):
        raise ValueError(f"Invalid OpenObserve stream name: {stream!r}")
    return stream


def o2_search(
    base_url: str,
    org: str,
    sql: str,
    start_us: int,
    end_us: int,
    user: str,
    password: str,
    offset: int = 0,
    size: int = 1000,
    timeout: int = 30,
) -> list[dict[str, Any]]:
    """Execute one paginated OpenObserve ``_search`` SQL query and return hits."""
    url = f"{base_url.rstrip('/')}/api/{urllib.parse.quote(org)}/_search"
    payload = {
        "query": {
            "sql": sql,
            "start_time": int(start_us),
            "end_time": int(end_us),
            "from": int(offset),
            "size": int(size),
        }
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": _basic_auth_header(user, password),
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"OpenObserve HTTP {exc.code} on POST {url}: {body[:400]}"
        ) from exc
    hits = parsed.get("hits", []) if isinstance(parsed, dict) else []
    return hits if isinstance(hits, list) else []


def _export_window_with_stats(
    openobserve_url: str,
    org: str,
    stream: str,
    start_us: int,
    end_us: int,
    user: str,
    password: str,
    page_size: int = 1000,
    timeout: int = 30,
    max_pages: int = 500,
    search_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Fetch all paginated rows in ``[start_us, end_us]`` and deduplicate them."""
    safe_stream = _validate_stream(stream)
    if page_size < 1:
        raise ValueError("page_size must be >= 1")
    if end_us < start_us:
        raise ValueError(f"end_us ({end_us}) must be >= start_us ({start_us})")

    fn = search_fn or o2_search
    sql = f'SELECT * FROM "{safe_stream}" ORDER BY _timestamp ASC'

    seen: set[str] = set()
    unique_rows: list[dict[str, Any]] = []
    raw_count = 0
    offset = 0

    for _ in range(max_pages):
        hits = fn(
            base_url=openobserve_url,
            org=org,
            sql=sql,
            start_us=start_us,
            end_us=end_us,
            user=user,
            password=password,
            offset=offset,
            size=page_size,
            timeout=timeout,
        )
        if not hits:
            break
        raw_count += len(hits)
        for row in hits:
            if not isinstance(row, dict):
                continue
            key = row_dedup_key(row)
            if key not in seen:
                seen.add(key)
                unique_rows.append(row)
        if len(hits) < page_size:
            break
        offset += len(hits)

    return unique_rows, raw_count


def export_window(
    openobserve_url: str,
    org: str,
    stream: str,
    start_us: int,
    end_us: int,
    user: str,
    password: str,
    page_size: int = 1000,
    timeout: int = 30,
    max_pages: int = 500,
    search_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Export and deterministically deduplicate OpenObserve rows for one UTC window."""
    rows, _ = _export_window_with_stats(
        openobserve_url=openobserve_url,
        org=org,
        stream=stream,
        start_us=start_us,
        end_us=end_us,
        user=user,
        password=password,
        page_size=page_size,
        timeout=timeout,
        max_pages=max_pages,
        search_fn=search_fn,
    )
    return rows


def export_runs(
    labels_dir: Path | str,
    output_dir: Path | str,
    openobserve_url: str,
    org: str,
    stream: str,
    user: str,
    password: str,
    pad_before_s: float = 5.0,
    pad_after_s: float = 5.0,
    page_size: int = 1000,
    timeout: int = 30,
    search_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Export one JSONL capture file per non-dry-run label JSON plus export_summary.json."""
    _validate_stream(stream)
    if pad_before_s < 0 or pad_after_s < 0:
        raise ValueError("pad_before_s and pad_after_s must be >= 0.")

    labels_path = Path(labels_dir)
    out_path = Path(output_dir)
    if not labels_path.is_dir():
        raise FileNotFoundError(f"Labels directory not found: {labels_path}")
    out_path.mkdir(parents=True, exist_ok=True)

    pad_before_us = int(round(pad_before_s * 1_000_000))
    pad_after_us = int(round(pad_after_s * 1_000_000))

    label_files = sorted(labels_path.glob("*.json"))
    exported_runs: list[dict[str, Any]] = []
    skipped_dry_runs: list[dict[str, Any]] = []
    total_exported_events = 0

    for label_file in label_files:
        data = json.loads(label_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object in label file: {label_file}")

        run_id = str(data.get("run_id") or label_file.stem)
        if not _SAFE_RUN_ID_RE.match(run_id):
            raise ValueError(f"Unsafe run_id {run_id!r} in {label_file}")

        if bool(data.get("dry_run", False)):
            skipped_dry_runs.append(
                {
                    "run_id": run_id,
                    "label": data.get("label", ""),
                    "label_file": label_file.name,
                    "reason": "dry_run",
                }
            )
            continue

        start_utc = data.get("start_utc")
        end_utc = data.get("flush_end_utc") or data.get("end_utc")
        if not start_utc or not end_utc:
            raise ValueError(
                f"Label file {label_file} missing start_utc or flush_end_utc/end_utc."
            )

        query_start_us = parse_utc_to_us(str(start_utc)) - pad_before_us
        query_end_us = parse_utc_to_us(str(end_utc)) + pad_after_us

        rows, raw_count = _export_window_with_stats(
            openobserve_url=openobserve_url,
            org=org,
            stream=stream,
            start_us=query_start_us,
            end_us=query_end_us,
            user=user,
            password=password,
            page_size=page_size,
            timeout=timeout,
            search_fn=search_fn,
        )

        jsonl_path = out_path / f"{run_id}.jsonl"
        with jsonl_path.open("w", encoding="utf-8", newline="\n") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True, ensure_ascii=True) + "\n")

        total_exported_events += len(rows)
        run_summary: dict[str, Any] = {
            "run_id": run_id,
            "label": data.get("label", ""),
            "label_file": label_file.name,
            "output_jsonl": jsonl_path.name,
            "start_utc": str(start_utc),
            "window_end_utc": str(end_utc),
            "query_start_us": query_start_us,
            "query_end_us": query_end_us,
            "raw_event_count": raw_count,
            "exported_event_count": len(rows),
            "duplicates_removed": raw_count - len(rows),
        }
        if "technique_id" in data:
            run_summary["technique_id"] = data["technique_id"]
        if isinstance(data.get("segments"), list):
            run_summary["segment_count"] = len(data["segments"])
        exported_runs.append(run_summary)

    exported_at_utc = (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    summary = {
        "exported_at_utc": exported_at_utc,
        "openobserve_url": openobserve_url,
        "org": org,
        "stream": stream,
        "pad_before_s": float(pad_before_s),
        "pad_after_s": float(pad_after_s),
        "total_label_files": len(label_files),
        "exported_runs_count": len(exported_runs),
        "skipped_dry_runs_count": len(skipped_dry_runs),
        "total_exported_events": total_exported_events,
        "runs": exported_runs,
        "skipped_dry_runs": skipped_dry_runs,
    }

    summary_path = out_path / "export_summary.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export OpenObserve v1.1.2 ecs_events for labeled STRAXIOM runs."
    )
    parser.add_argument(
        "--openobserve-url",
        default=os.environ.get("OPENOBSERVE_URL", "http://127.0.0.1:5080"),
        help="OpenObserve base URL (default: $OPENOBSERVE_URL or http://127.0.0.1:5080).",
    )
    parser.add_argument(
        "--org",
        default=os.environ.get("OPENOBSERVE_ORG", "default"),
        help="OpenObserve organization (default: default).",
    )
    parser.add_argument(
        "--stream",
        default="ecs_events",
        help="Source OpenObserve stream (default: ecs_events).",
    )
    parser.add_argument(
        "--labels-dir",
        default="eval/labels/runs",
        help="Directory containing ground-truth run label JSON files.",
    )
    parser.add_argument(
        "--output-dir",
        default="eval/captures/raw",
        help="Output directory for per-run JSONL files and export_summary.json.",
    )
    parser.add_argument(
        "--pad-before-s",
        type=float,
        default=5.0,
        help="Seconds to pad before each run's start_utc (default: 5.0).",
    )
    parser.add_argument(
        "--pad-after-s",
        type=float,
        default=5.0,
        help="Seconds to pad after each run's flush_end_utc (default: 5.0).",
    )
    parser.add_argument(
        "--page-size",
        type=int,
        default=1000,
        help="OpenObserve _search page size (default: 1000).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP request timeout in seconds (default: 30).",
    )
    args = parser.parse_args(argv)

    user = os.environ.get("ZO_ROOT_USER_EMAIL", "")
    password = os.environ.get("ZO_ROOT_USER_PASSWORD", "")
    if not user or not password:
        print(
            "Error: ZO_ROOT_USER_EMAIL and ZO_ROOT_USER_PASSWORD must be set.",
            file=sys.stderr,
        )
        return 2

    summary = export_runs(
        labels_dir=args.labels_dir,
        output_dir=args.output_dir,
        openobserve_url=args.openobserve_url,
        org=args.org,
        stream=args.stream,
        user=user,
        password=password,
        pad_before_s=args.pad_before_s,
        pad_after_s=args.pad_after_s,
        page_size=args.page_size,
        timeout=args.timeout,
    )
    print(
        f"Exported {summary['exported_runs_count']} run(s) "
        f"({summary['total_exported_events']} event(s), "
        f"skipped {summary['skipped_dry_runs_count']} dry run(s)) -> {args.output_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
