"""Deterministic OpenObserve SQL rule runner for STRAXIOM Phase 5.

Executes compiled Sigma 2.0 SQL rules against OpenObserve ``v1.1.2`` with zero
LLM involvement and writes idempotent alert records to the ``alerts`` stream.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from detections.converter import CompiledRule, compile_rules_dir


def _basic_auth_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _http_json(
    method: str,
    url: str,
    user: str,
    password: str,
    payload: Any | None = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": _basic_auth_header(user, password),
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"OpenObserve HTTP {exc.code} on {method} {url}: {body[:400]}"
        ) from exc


def o2_search(
    base_url: str,
    org: str,
    sql: str,
    start_us: int,
    end_us: int,
    user: str,
    password: str,
    size: int = 200,
    timeout: int = 30,
) -> list[dict[str, Any]]:
    """Run an OpenObserve ``_search`` SQL query and return the ``hits`` list."""
    url = f"{base_url.rstrip('/')}/api/{urllib.parse.quote(org)}/_search"
    body = {
        "query": {
            "sql": sql,
            "start_time": int(start_us),
            "end_time": int(end_us),
            "from": 0,
            "size": int(size),
        }
    }
    _, resp = _http_json("POST", url, user, password, payload=body, timeout=timeout)
    hits = resp.get("hits", [])
    return hits if isinstance(hits, list) else []


def o2_ingest(
    base_url: str,
    org: str,
    stream: str,
    records: list[dict[str, Any]],
    user: str,
    token: str,
    timeout: int = 30,
) -> dict[str, Any]:
    """Ingest a batch of JSON records into an OpenObserve stream."""
    if not records:
        return {"code": 200, "status": []}
    url = (
        f"{base_url.rstrip('/')}/api/{urllib.parse.quote(org)}/"
        f"{urllib.parse.quote(stream)}/_json"
    )
    _, resp = _http_json("POST", url, user, token, payload=records, timeout=timeout)
    if isinstance(resp, dict):
        for item in resp.get("status", []):
            if isinstance(item, dict) and int(item.get("failed", 0)) > 0:
                raise RuntimeError(
                    f"OpenObserve ingest reported {item.get('failed')} failed record(s) "
                    f"on stream '{stream}': {item.get('error', 'unknown error')}"
                )
        return resp
    return {}


def o2_delete_stream(
    base_url: str,
    org: str,
    stream: str,
    user: str,
    password: str,
    timeout: int = 30,
) -> dict[str, Any]:
    """Delete a temporary OpenObserve logs stream."""
    url = (
        f"{base_url.rstrip('/')}/api/{urllib.parse.quote(org)}/streams/"
        f"{urllib.parse.quote(stream)}?type=logs"
    )
    _, resp = _http_json("DELETE", url, user, password, timeout=timeout)
    return resp if isinstance(resp, dict) else {}


def _us_to_rfc3339(epoch_us: Any, fallback: datetime) -> str:
    if isinstance(epoch_us, (int, float)) and epoch_us > 0:
        dt = datetime.fromtimestamp(float(epoch_us) / 1_000_000.0, tz=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    return fallback.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_alert_id(rule: CompiledRule, hit: dict[str, Any]) -> str:
    """Compute a deterministic, idempotent alert ID (``alrt_<24 hex>``)."""
    if rule.is_correlation:
        gb_vals = [str(hit.get(col, "")) for col in rule.group_by]
        parts = [
            "corr",
            rule.rule_id,
            *gb_vals,
            str(hit.get("first_seen", "")),
            str(hit.get("last_seen", "")),
            str(hit.get("hit_count", "")),
        ]
    else:
        parts = [
            "evt",
            rule.rule_id,
            str(hit.get("_timestamp", "")),
            str(hit.get("host_name", "")),
            str(hit.get("event_code", "")),
            str(hit.get("process_entity_id", hit.get("process_pid", ""))),
            str(hit.get("file_path", "")),
            str(hit.get("process_command_line", "")),
            str(hit.get("event_original", "")),
        ]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]
    return f"alrt_{digest}"


def build_alert_record(
    rule: CompiledRule,
    hit: dict[str, Any],
    detected_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a deterministic STRAXIOM alert document from a rule hit."""
    now = detected_at or datetime.now(timezone.utc)
    detected_iso = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    ts_raw = hit.get("last_seen") if rule.is_correlation else hit.get("_timestamp")
    event_ts_iso = _us_to_rfc3339(ts_raw, now)
    matched_count = int(hit.get("hit_count", 1)) if rule.is_correlation else 1
    return {
        "@timestamp": detected_iso,
        "event_timestamp": event_ts_iso,
        "alert_id": compute_alert_id(rule, hit),
        "rule_id": rule.rule_id,
        "rule_title": rule.title,
        "severity": rule.level,
        "technique_id": rule.technique_id or "",
        "host_name": str(hit.get("host_name") or ""),
        "user_name": str(hit.get("user_name") or ""),
        "source_ip": str(hit.get("source_ip") or ""),
        "matched_count": matched_count,
        "event_original": str(hit.get("event_original") or ""),
        "matched_event": dict(hit),
    }


def run_rules(
    openobserve_url: str,
    org: str,
    stream: str,
    alerts_stream: str,
    rules_dir: Path | str,
    window_minutes: int,
    search_user: str,
    search_password: str,
    ingest_token: str | None = None,
    dry_run: bool = False,
    size: int = 200,
) -> list[dict[str, Any]]:
    """Execute all compiled Sigma rules over ``[now - window, now]``."""
    compiled = compile_rules_dir(rules_dir, table=stream)
    now = datetime.now(timezone.utc)
    start_dt = now - timedelta(minutes=window_minutes)
    start_us = int(start_dt.timestamp() * 1_000_000)
    end_us = int(now.timestamp() * 1_000_000)

    alerts: list[dict[str, Any]] = []
    for rule in compiled:
        hits = o2_search(
            base_url=openobserve_url,
            org=org,
            sql=rule.sql,
            start_us=start_us,
            end_us=end_us,
            user=search_user,
            password=search_password,
            size=size,
        )
        for hit in hits:
            alerts.append(build_alert_record(rule, hit, detected_at=now))

    if alerts and not dry_run:
        if not ingest_token:
            raise RuntimeError(
                "O2_INGEST_TOKEN is required to write alerts (D-029); pass --dry-run to preview."
            )
        o2_ingest(
            base_url=openobserve_url,
            org=org,
            stream=alerts_stream,
            records=alerts,
            user=search_user,
            token=ingest_token,
        )

    return alerts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute STRAXIOM Sigma SQL rules against OpenObserve."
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
        help="Source telemetry stream to query (default: ecs_events).",
    )
    parser.add_argument(
        "--alerts-stream",
        default="alerts",
        help="Destination OpenObserve stream for alerts (default: alerts).",
    )
    parser.add_argument(
        "--rules-dir",
        default="detections/rules",
        help="Directory containing Sigma YAML rules (default: detections/rules).",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=15,
        help="Lookback window in minutes (default: 15).",
    )
    parser.add_argument(
        "--size",
        type=int,
        default=200,
        help="Maximum hits returned per rule query (default: 200).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Query OpenObserve and print alerts without writing to alerts stream.",
    )
    args = parser.parse_args(argv)

    user = os.environ.get("ZO_ROOT_USER_EMAIL", "")
    password = os.environ.get("ZO_ROOT_USER_PASSWORD", "")
    ingest_token = os.environ.get("O2_INGEST_TOKEN", "")
    if not user or not password:
        print(
            "Error: ZO_ROOT_USER_EMAIL and ZO_ROOT_USER_PASSWORD must be set.",
            file=sys.stderr,
        )
        return 2

    alerts = run_rules(
        openobserve_url=args.openobserve_url,
        org=args.org,
        stream=args.stream,
        alerts_stream=args.alerts_stream,
        rules_dir=args.rules_dir,
        window_minutes=args.window_minutes,
        search_user=user,
        search_password=password,
        ingest_token=ingest_token or None,
        dry_run=args.dry_run,
        size=args.size,
    )

    mode = "DRY-RUN" if args.dry_run else f"WRITTEN->{args.alerts_stream}"
    print(f"[{mode}] Generated {len(alerts)} alert(s) over last {args.window_minutes}m from '{args.stream}'.")
    for alert in alerts:
        summary = {
            "alert_id": alert["alert_id"],
            "@timestamp": alert["@timestamp"],
            "rule_title": alert["rule_title"],
            "severity": alert["severity"],
            "technique_id": alert["technique_id"],
            "host_name": alert["host_name"],
            "user_name": alert["user_name"],
            "source_ip": alert["source_ip"],
            "matched_count": alert["matched_count"],
        }
        print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
