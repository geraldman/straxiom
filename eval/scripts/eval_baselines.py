"""Phase 6 Step 5 baseline evaluation harness (B0 Sigma + B1 Sigma/UEBA v1).

Evaluates STRAXIOM detection baselines against a labeled dataset v1 JSONL file:

- **B0 (Sigma Rules Only):** Replays every case's ECS events into an isolated
  temporary OpenObserve v1.1.2 stream (shifting ``@timestamp`` to current UTC
  while preserving exact relative inter-event offsets and leaving
  ``event_original`` / ``event.original`` byte-for-byte untouched), executes
  all compiled Sigma SQL rules from ``detections/rules/``, maps single-event
  and correlation hits back to ``case_id``, computes per-rule and overall
  detection metrics, and deletes the temporary stream in ``finally``.
- **B1 (Sigma + UEBA v1):** Fits ``ueba.model.UEBABaseline`` strictly on
  chronologically split ``routine_benign`` events (zero attack or hard-negative
  contamination), or loads a frozen baseline via ``--baseline-in``, scores
  held-back ``routine_benign``, ``hard_negative``, ruled ``attack``, and
  unruled ``attack`` classes, computes distribution statistics and exact
  Mann-Whitney U ROC-AUC, and reports combined ``B0`` vs ``B1`` detection and
  alert rates.
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable, Iterable, Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ueba.lookup import score_ecs_event
from ueba.model import (
    DEFAULT_ANOMALY_THRESHOLD,
    UEBABaseline,
    parse_event_timestamp,
    time_split_events,
)

VALID_LABEL_CLASSES = frozenset({"attack", "routine_benign", "hard_negative"})
DEFAULT_ANCHOR_END_OFFSET_SECONDS = 10.0
DEFAULT_MAX_CASE_SPAN_SECONDS = 4 * 3600.0  # 4h, safely inside OpenObserve 5h cutoff
DEFAULT_INGEST_BATCH_SIZE = 500


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path | str | None) -> str | None:
    if path is None:
        return None
    target = Path(path)
    if not target.is_file():
        return None
    digest = hashlib.sha256()
    with target.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_provenance(repo_root: Path = REPO_ROOT) -> tuple[str, bool | None]:
    """Return ``(git_commit_sha, git_dirty)`` via read-only git commands."""
    commit = "unknown"
    dirty: bool | None = None
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            commit = proc.stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if status.returncode == 0:
            dirty = bool(status.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return commit, dirty


def load_cases_jsonl(path: Path | str) -> list[dict[str, Any]]:
    """Load and validate dataset v1 JSONL case records."""
    target = Path(path)
    cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    with target.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_no} of {target}: {exc}"
                ) from exc
            if not isinstance(record, dict):
                raise ValueError(
                    f"Expected JSON object on line {line_no} of {target}"
                )
            case_id = record.get("case_id")
            if not isinstance(case_id, str) or not case_id.strip():
                raise ValueError(
                    f"Missing or invalid 'case_id' on line {line_no} of {target}"
                )
            if case_id in seen_ids:
                raise ValueError(f"Duplicate case_id {case_id!r} in {target}")
            label_class = record.get("label_class")
            if label_class not in VALID_LABEL_CLASSES:
                raise ValueError(
                    f"Invalid label_class {label_class!r} for case {case_id!r} "
                    f"(expected one of {sorted(VALID_LABEL_CLASSES)})"
                )
            trigger = record.get("trigger_event")
            if not isinstance(trigger, dict):
                raise ValueError(
                    f"Case {case_id!r} is missing a dict 'trigger_event'"
                )
            ctx = record.get("context_events")
            if ctx is not None and not isinstance(ctx, list):
                raise ValueError(
                    f"Case {case_id!r} has non-list 'context_events'"
                )
            seen_ids.add(case_id)
            cases.append(record)
    return cases


def load_events_jsonl(path: Path | str) -> list[dict[str, Any]]:
    """Load raw ECS event JSON objects from a JSONL file."""
    target = Path(path)
    events: list[dict[str, Any]] = []
    with target.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_no} of {target}: {exc}"
                ) from exc
            if not isinstance(record, dict):
                raise ValueError(
                    f"Expected JSON object on line {line_no} of {target}"
                )
            events.append(record)
    return events


def _canonical_json(obj: Mapping[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def collect_case_events(case: Mapping[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return ``(events, trigger_ref)`` for a case, ensuring trigger is included once.

    ``trigger_ref`` is the exact dict reference inside ``events`` corresponding
    to ``case["trigger_event"]`` so callers can track it by object identity.
    """
    trigger = case["trigger_event"]
    trigger_key = _canonical_json(trigger)
    context = case.get("context_events") or []

    events: list[dict[str, Any]] = []
    trigger_ref: dict[str, Any] | None = None
    for item in context:
        if not isinstance(item, dict):
            continue
        events.append(item)
        if trigger_ref is None and _canonical_json(item) == trigger_key:
            trigger_ref = item

    if trigger_ref is None:
        events.append(trigger)
        trigger_ref = trigger

    return events, trigger_ref


def _extract_ecs_field(event: Mapping[str, Any], flat_key: str) -> Any:
    """Read an ECS field from flat underscore, dotted, or nested dict layout."""
    if flat_key in event and event[flat_key] is not None:
        return event[flat_key]
    parts = flat_key.split("_")
    if len(parts) >= 2:
        dotted = ".".join(parts)
        if dotted in event and event[dotted] is not None:
            return event[dotted]
        cursor: Any = event
        for part in parts:
            if not isinstance(cursor, Mapping) or part not in cursor:
                cursor = None
                break
            cursor = cursor[part]
        if cursor is not None:
            return cursor
    return None


def shift_case_events(
    case: Mapping[str, Any],
    base_now: datetime,
    *,
    anchor_end_offset_seconds: float = DEFAULT_ANCHOR_END_OFFSET_SECONDS,
    max_span_seconds: float = DEFAULT_MAX_CASE_SPAN_SECONDS,
) -> tuple[list[dict[str, Any]], datetime | None]:
    """Deep-copy and timestamp-shift all events in a case for OpenObserve replay.

    - Rewrites ``@timestamp`` so the latest event lands at
      ``base_now - anchor_end_offset_seconds`` and every earlier event preserves
      its exact relative microsecond offset to that latest event.
    - Removes stale ``_timestamp`` so OpenObserve v1.1.2 ingests ``@timestamp``
      without tripping its 5-hour ingest cutoff.
    - Leaves ``event_original``, ``event.original``, and ``host_name``/``host.name``
      completely untouched.
    - Tags each replayed event with ``straxiom_case_id = case["case_id"]``.

    Returns ``(shifted_events, earliest_shifted_dt)``.
    """
    raw_events, _ = collect_case_events(case)
    parsed_dts = [parse_event_timestamp(ev) for ev in raw_events]
    valid_dts = [dt for dt in parsed_dts if dt is not None]

    now_utc = base_now.astimezone(timezone.utc)
    anchor_end = now_utc - timedelta(seconds=float(anchor_end_offset_seconds))

    max_dt: datetime | None = None
    if valid_dts:
        max_dt = max(valid_dts)
        min_dt = min(valid_dts)
        span_s = (max_dt - min_dt).total_seconds()
        if span_s > max_span_seconds:
            raise ValueError(
                f"Case {case['case_id']!r} event span ({span_s:.1f}s) exceeds "
                f"max_span_seconds ({max_span_seconds:.1f}s) for OpenObserve 5h cutoff."
            )

    shifted: list[dict[str, Any]] = []
    earliest_dt: datetime | None = None
    case_id = str(case["case_id"])

    for raw_ev, dt in zip(raw_events, parsed_dts):
        ev = copy.deepcopy(raw_ev)
        delta = (dt - max_dt) if (dt is not None and max_dt is not None) else timedelta(0)
        new_dt = anchor_end + delta
        ev["@timestamp"] = _format_utc(new_dt)
        ev.pop("_timestamp", None)
        ev["straxiom_case_id"] = case_id
        shifted.append(ev)
        if earliest_dt is None or new_dt < earliest_dt:
            earliest_dt = new_dt

    return shifted, earliest_dt


def _safe_div(num: float, denom: float) -> float:
    return (num / denom) if denom else 0.0


def _compute_f1(precision: float, recall: float) -> float:
    denom = precision + recall
    return (2.0 * precision * recall / denom) if denom else 0.0


def _percentile(sorted_values: list[float], q: float) -> float | None:
    """Linear-interpolated percentile over a sorted list (matches NumPy linear)."""
    if not sorted_values:
        return None
    n = len(sorted_values)
    if n == 1:
        return float(sorted_values[0])
    pos = q * (n - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    frac = pos - lo
    return float(sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo]))


def compute_roc_auc(
    pos_scores: Iterable[float],
    neg_scores: Iterable[float],
) -> float | None:
    """Compute exact Mann-Whitney U ROC-AUC with average mid-ranks for ties.

    Pure stdlib ``O(N log N)`` implementation. Returns ``None`` when either
    ``pos_scores`` or ``neg_scores`` is empty.
    """
    pos = [float(x) for x in pos_scores if x is not None]
    neg = [float(x) for x in neg_scores if x is not None]
    n1 = len(pos)
    n0 = len(neg)
    if n1 == 0 or n0 == 0:
        return None

    combined: list[tuple[float, int]] = [(s, 1) for s in pos] + [(s, 0) for s in neg]
    combined.sort(key=lambda item: item[0])

    rank_sum_pos = 0.0
    total = len(combined)
    i = 0
    while i < total:
        j = i + 1
        val = combined[i][0]
        while j < total and combined[j][0] == val:
            j += 1
        # 1-based ranks span (i + 1) .. j inclusive -> mean rank = (i + 1 + j) / 2.0
        avg_rank = (i + 1 + j) / 2.0
        pos_in_tie = sum(combined[k][1] for k in range(i, j))
        rank_sum_pos += pos_in_tie * avg_rank
        i = j

    u_stat = rank_sum_pos - (n1 * (n1 + 1)) / 2.0
    auc = u_stat / (n1 * n0)
    return round(min(1.0, max(0.0, auc)), 6)


def summarize_rarity_scores(
    results: Iterable[Mapping[str, Any]],
    threshold: float = DEFAULT_ANOMALY_THRESHOLD,
) -> dict[str, Any]:
    """Compute distribution summary for a collection of ``score_ecs_event`` outputs."""
    items = list(results)
    count = len(items)
    numeric: list[float] = []
    cold_start_count = 0
    anomaly_count = 0

    for item in items:
        score = item.get("rarity_score")
        if item.get("cold_start") or score is None:
            cold_start_count += 1
        else:
            val = float(score)
            numeric.append(val)
            if val >= threshold:
                anomaly_count += 1

    numeric.sort()
    median = _percentile(numeric, 0.50)
    p95 = _percentile(numeric, 0.95)
    max_val = float(numeric[-1]) if numeric else None

    return {
        "count": count,
        "scored_count": len(numeric),
        "cold_start_count": cold_start_count,
        "median": round(median, 4) if median is not None else None,
        "p95": round(p95, 4) if p95 is not None else None,
        "max": round(max_val, 4) if max_val is not None else None,
        "anomaly_count": anomaly_count,
        "anomaly_rate_at_0_70": round(_safe_div(anomaly_count, count), 6),
        "threshold": float(threshold),
    }


def _wait_for_indexed_rows(
    base_url: str,
    org: str,
    stream: str,
    expected_count: int,
    start_us: int,
    end_us: int,
    user: str,
    password: str,
    wait_seconds: int,
    search_fn: Callable[..., list[dict[str, Any]]],
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    deadline = time.monotonic() + wait_seconds
    sql = f'SELECT COUNT(*) AS cnt FROM "{stream}"'
    last_count = 0
    last_err: str | None = None
    while True:
        try:
            hits = search_fn(
                base_url=base_url,
                org=org,
                sql=sql,
                start_us=start_us,
                end_us=end_us,
                user=user,
                password=password,
                size=1,
            )
            if hits:
                last_count = int(hits[0].get("cnt", 0))
                if last_count >= expected_count:
                    return last_count
        except Exception as exc:
            last_err = str(exc)
        if time.monotonic() >= deadline:
            break
        sleep_fn(0.5)
    raise RuntimeError(
        f"Timed out waiting for {expected_count} rows in '{stream}' "
        f"(observed={last_count}, last_err={last_err})"
    )


def _scope_correlation_sql_by_case(sql: str) -> str | None:
    """Rewrite a compiled correlation SQL query to also group by ``straxiom_case_id``.

    Used only when a matched correlation key (e.g., ``source_ip``) appears in
    more than one case so cross-case events cannot falsely combine or attribute.
    """
    upper = sql.upper()
    if not upper.startswith("SELECT ") or " GROUP BY " not in upper:
        return None
    gb_idx = upper.find(" GROUP BY ")
    return (
        "SELECT straxiom_case_id, "
        + sql[len("SELECT "):gb_idx]
        + " GROUP BY straxiom_case_id, "
        + sql[gb_idx + len(" GROUP BY "):]
    )


def _compute_per_rule_metrics(
    rule_name: str,
    technique_id: str,
    matched_cases: set[str],
    cases: list[dict[str, Any]],
) -> dict[str, Any]:
    pos_cases = {
        c["case_id"]
        for c in cases
        if rule_name in (c.get("expected_sigma_rules") or [])
    }
    routine_benign_cases = {
        c["case_id"] for c in cases if c["label_class"] == "routine_benign"
    }
    hard_negative_cases = {
        c["case_id"] for c in cases if c["label_class"] == "hard_negative"
    }
    other_attack_cases = {
        c["case_id"] for c in cases if c["label_class"] == "attack"
    } - pos_cases

    tp_ids = sorted(pos_cases & matched_cases)
    fn_ids = sorted(pos_cases - matched_cases)
    fp_routine_ids = sorted(routine_benign_cases & matched_cases)
    fp_hn_ids = sorted(hard_negative_cases & matched_cases)
    cross_attack_ids = sorted(other_attack_cases & matched_cases)

    tp = len(tp_ids)
    fn = len(fn_ids)
    fp_routine = len(fp_routine_ids)
    tn_routine = len(routine_benign_cases) - fp_routine
    fp_hn = len(fp_hn_ids)
    tn_hn = len(hard_negative_cases) - fp_hn
    fp = fp_routine + fp_hn
    tn = tn_routine + tn_hn

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _compute_f1(precision, recall)
    fpr_all = _safe_div(fp, fp + tn)
    fpr_routine = _safe_div(fp_routine, len(routine_benign_cases))
    fpr_hn = _safe_div(fp_hn, len(hard_negative_cases))

    return {
        "rule_name": rule_name,
        "technique_id": technique_id or "N/A",
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "fp_routine_benign": fp_routine,
        "tn_routine_benign": tn_routine,
        "fp_hard_negative": fp_hn,
        "tn_hard_negative": tn_hn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "fpr_all": round(fpr_all, 6),
        "fpr_routine_benign": round(fpr_routine, 6),
        "fpr_hard_negative": round(fpr_hn, 6),
        "cross_rule_attack_match_count": len(cross_attack_ids),
        "cross_rule_attack_case_ids": cross_attack_ids,
        "fp_case_ids": sorted(fp_routine_ids + fp_hn_ids),
        "fn_case_ids": fn_ids,
    }


def compute_b0_overall(
    cases: list[dict[str, Any]],
    case_matched_rules: Mapping[str, list[str]],
    per_rule_metrics: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute case-level overall B0 detection metrics plus rule micro/macro averages."""
    attack_all = [c for c in cases if c["label_class"] == "attack"]
    attack_ruled = [c for c in attack_all if bool(c.get("is_ruled_technique"))]
    attack_unruled = [c for c in attack_all if not bool(c.get("is_ruled_technique"))]
    routine_benign = [c for c in cases if c["label_class"] == "routine_benign"]
    hard_negative = [c for c in cases if c["label_class"] == "hard_negative"]

    def _alerted_count(subset: list[dict[str, Any]]) -> int:
        return sum(1 for c in subset if bool(case_matched_rules.get(c["case_id"])))

    tp = _alerted_count(attack_all)
    fn = len(attack_all) - tp
    tp_ruled = _alerted_count(attack_ruled)
    tp_unruled = _alerted_count(attack_unruled)
    fp_routine = _alerted_count(routine_benign)
    tn_routine = len(routine_benign) - fp_routine
    fp_hn = _alerted_count(hard_negative)
    tn_hn = len(hard_negative) - fp_hn
    fp = fp_routine + fp_hn
    tn = tn_routine + tn_hn

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _compute_f1(precision, recall)
    fpr_all = _safe_div(fp, fp + tn)
    fpr_routine = _safe_div(fp_routine, len(routine_benign))
    fpr_hn = _safe_div(fp_hn, len(hard_negative))

    # Micro/macro averages across individual rules
    r_tp = sum(m["tp"] for m in per_rule_metrics)
    r_fp = sum(m["fp"] for m in per_rule_metrics)
    r_fn = sum(m["fn"] for m in per_rule_metrics)
    r_tn = sum(m["tn"] for m in per_rule_metrics)
    micro_p = _safe_div(r_tp, r_tp + r_fp)
    micro_r = _safe_div(r_tp, r_tp + r_fn)
    micro_f1 = _compute_f1(micro_p, micro_r)
    micro_fpr = _safe_div(r_fp, r_fp + r_tn)

    n_rules = len(per_rule_metrics)
    macro_p = _safe_div(sum(m["precision"] for m in per_rule_metrics), n_rules)
    macro_r = _safe_div(sum(m["recall"] for m in per_rule_metrics), n_rules)
    macro_f1 = _safe_div(sum(m["f1"] for m in per_rule_metrics), n_rules)
    macro_fpr = _safe_div(sum(m["fpr_all"] for m in per_rule_metrics), n_rules)

    return {
        "case_level": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "fpr_all": round(fpr_all, 6),
            "fpr_routine_benign": round(fpr_routine, 6),
            "fpr_hard_negative": round(fpr_hn, 6),
            "attack_all": {
                "detected": tp,
                "total": len(attack_all),
                "detection_rate": round(_safe_div(tp, len(attack_all)), 6),
            },
            "attack_ruled": {
                "detected": tp_ruled,
                "total": len(attack_ruled),
                "detection_rate": round(_safe_div(tp_ruled, len(attack_ruled)), 6),
            },
            "attack_unruled": {
                "detected": tp_unruled,
                "total": len(attack_unruled),
                "detection_rate": round(_safe_div(tp_unruled, len(attack_unruled)), 6),
            },
            "routine_benign": {
                "alerted": fp_routine,
                "total": len(routine_benign),
                "alert_rate": round(fpr_routine, 6),
            },
            "hard_negative": {
                "alerted": fp_hn,
                "total": len(hard_negative),
                "alert_rate": round(fpr_hn, 6),
            },
        },
        "rule_micro_avg": {
            "tp": r_tp,
            "fp": r_fp,
            "fn": r_fn,
            "tn": r_tn,
            "precision": round(micro_p, 6),
            "recall": round(micro_r, 6),
            "f1": round(micro_f1, 6),
            "fpr_all": round(micro_fpr, 6),
        },
        "rule_macro_avg": {
            "rule_count": n_rules,
            "precision": round(macro_p, 6),
            "recall": round(macro_r, 6),
            "f1": round(macro_f1, 6),
            "fpr_all": round(macro_fpr, 6),
        },
    }


def evaluate_b0(
    cases: list[dict[str, Any]],
    *,
    openobserve_url: str,
    org: str,
    stream: str,
    rules_dir: Path | str,
    search_user: str,
    search_password: str,
    ingest_token: str,
    wait_seconds: int = 30,
    search_size: int = 5000,
    keep_stream: bool = False,
    base_now: datetime | None = None,
    ingest_batch_size: int = DEFAULT_INGEST_BATCH_SIZE,
    compile_rule_fn: Callable[[Path | str, str], list[Any]] | None = None,
    ingest_fn: Callable[..., dict[str, Any]] | None = None,
    search_fn: Callable[..., list[dict[str, Any]]] | None = None,
    delete_stream_fn: Callable[..., dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, list[str]]]:
    """Run live B0 Sigma rule evaluation against OpenObserve v1.1.2."""
    if compile_rule_fn is None:
        from detections.converter import compile_rule_file

        compile_rule_fn = lambda p, tbl: compile_rule_file(p, table=tbl)
    if ingest_fn is None or search_fn is None or delete_stream_fn is None:
        from detections.runner import o2_delete_stream, o2_ingest, o2_search

        ingest_fn = ingest_fn or o2_ingest
        search_fn = search_fn or o2_search
        delete_stream_fn = delete_stream_fn or o2_delete_stream

    rdir = Path(rules_dir)
    rule_files = sorted(
        p for p in rdir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not rule_files:
        raise RuntimeError(f"No Sigma rule files found in {rdir}")

    compiled_rules: list[tuple[str, Any]] = []
    for rule_path in rule_files:
        compiled_list = compile_rule_fn(rule_path, stream)
        if len(compiled_list) != 1:
            raise RuntimeError(
                f"Expected 1 compiled rule from {rule_path.name}, got {len(compiled_list)}"
            )
        compiled_rules.append((rule_path.stem, compiled_list[0]))

    now = (base_now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    batch: list[dict[str, Any]] = []
    earliest_dt: datetime | None = None
    case_events_by_id: dict[str, list[dict[str, Any]]] = {}

    for case in cases:
        shifted, case_earliest = shift_case_events(case, now)
        batch.extend(shifted)
        case_events_by_id[case["case_id"]] = shifted
        if case_earliest is not None and (
            earliest_dt is None or case_earliest < earliest_dt
        ):
            earliest_dt = case_earliest

    start_anchor = min(
        now - timedelta(minutes=30),
        (earliest_dt - timedelta(minutes=5)) if earliest_dt is not None else now - timedelta(minutes=30),
    )
    start_us = int(start_anchor.timestamp() * 1_000_000)
    end_us = int((now + timedelta(minutes=5)).timestamp() * 1_000_000)

    case_matched_rules: dict[str, list[str]] = {c["case_id"]: [] for c in cases}
    per_rule_metrics: list[dict[str, Any]] = []
    valid_case_ids = set(case_matched_rules.keys())

    try:
        for offset in range(0, len(batch), max(1, ingest_batch_size)):
            chunk = batch[offset : offset + max(1, ingest_batch_size)]
            ingest_fn(
                base_url=openobserve_url,
                org=org,
                stream=stream,
                records=chunk,
                user=search_user,
                token=ingest_token,
            )

        if batch:
            _wait_for_indexed_rows(
                base_url=openobserve_url,
                org=org,
                stream=stream,
                expected_count=len(batch),
                start_us=start_us,
                end_us=end_us,
                user=search_user,
                password=search_password,
                wait_seconds=wait_seconds,
                search_fn=search_fn,
                sleep_fn=sleep_fn,
            )

        effective_size = max(int(search_size), len(batch) + 100)
        for rule_name, rule in compiled_rules:
            hits = search_fn(
                base_url=openobserve_url,
                org=org,
                sql=rule.sql,
                start_us=start_us,
                end_us=end_us,
                user=search_user,
                password=search_password,
                size=effective_size,
            )
            matched_cases: set[str] = set()
            if getattr(rule, "is_correlation", False):
                gb_cols = list(getattr(rule, "group_by", None) or ["source_ip"])
                key_to_cases: dict[tuple[str, ...], set[str]] = {}
                for cid, evs in case_events_by_id.items():
                    for ev in evs:
                        vals = tuple(
                            str(_extract_ecs_field(ev, col) or "") for col in gb_cols
                        )
                        if all(vals):
                            key_to_cases.setdefault(vals, set()).add(cid)

                ambiguous_keys: set[tuple[str, ...]] = set()
                for hit in hits:
                    hit_cid = str(hit.get("straxiom_case_id") or "")
                    if hit_cid in valid_case_ids:
                        matched_cases.add(hit_cid)
                        continue
                    key = tuple(str(hit.get(col) or "") for col in gb_cols)
                    if not all(key):
                        continue
                    candidates = key_to_cases.get(key, set())
                    if len(candidates) == 1:
                        matched_cases.update(candidates)
                    elif len(candidates) > 1:
                        ambiguous_keys.add(key)

                if ambiguous_keys:
                    scoped_sql = _scope_correlation_sql_by_case(rule.sql)
                    if scoped_sql is not None:
                        scoped_hits = search_fn(
                            base_url=openobserve_url,
                            org=org,
                            sql=scoped_sql,
                            start_us=start_us,
                            end_us=end_us,
                            user=search_user,
                            password=search_password,
                            size=effective_size,
                        )
                        for hit in scoped_hits:
                            hit_cid = str(hit.get("straxiom_case_id") or "")
                            if hit_cid in valid_case_ids:
                                matched_cases.add(hit_cid)
                    else:
                        for key in ambiguous_keys:
                            matched_cases.update(key_to_cases.get(key, set()))
            else:
                for hit in hits:
                    cid = str(hit.get("straxiom_case_id") or "")
                    if cid in valid_case_ids:
                        matched_cases.add(cid)

            for cid in sorted(matched_cases):
                case_matched_rules[cid].append(rule_name)

            per_rule_metrics.append(
                _compute_per_rule_metrics(
                    rule_name=rule_name,
                    technique_id=getattr(rule, "technique_id", None) or "N/A",
                    matched_cases=matched_cases,
                    cases=cases,
                )
            )
    finally:
        if not keep_stream:
            try:
                delete_stream_fn(
                    base_url=openobserve_url,
                    org=org,
                    stream=stream,
                    user=search_user,
                    password=search_password,
                )
            except Exception as exc:
                print(
                    f"Warning: failed to delete temporary stream '{stream}': {exc}",
                    file=sys.stderr,
                )

    b0_overall = compute_b0_overall(cases, case_matched_rules, per_rule_metrics)
    return per_rule_metrics, b0_overall, case_matched_rules


def evaluate_ueba_and_b1(
    cases: list[dict[str, Any]],
    *,
    case_matched_rules: Mapping[str, list[str]] | None = None,
    baseline_in: Path | str | None = None,
    baseline_out: Path | str | None = None,
    extra_benign_events: list[dict[str, Any]] | None = None,
    train_ratio: float = 0.7,
    threshold: float = DEFAULT_ANOMALY_THRESHOLD,
) -> tuple[UEBABaseline, dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Fit (or load) UEBA v1 baseline with zero contamination and evaluate B1.

    Returns ``(baseline, ueba_metrics, b1_overall, case_results)``.
    """
    if baseline_in is not None and baseline_out is not None:
        raise ValueError("Cannot specify both baseline_in and baseline_out.")

    # Partition cases and assert zero contamination in routine_benign training pool
    routine_benign_cases = [c for c in cases if c["label_class"] == "routine_benign"]
    hard_negative_cases = [c for c in cases if c["label_class"] == "hard_negative"]
    attack_all_cases = [c for c in cases if c["label_class"] == "attack"]
    attack_ruled_cases = [
        c for c in attack_all_cases if bool(c.get("is_ruled_technique"))
    ]
    attack_unruled_cases = [
        c for c in attack_all_cases if not bool(c.get("is_ruled_technique"))
    ]

    for c in routine_benign_cases:
        assert c["label_class"] == "routine_benign", (
            f"Contamination detected: non-benign case {c['case_id']!r} in UEBA pool"
        )

    benign_pool: list[dict[str, Any]] = []
    trigger_id_by_benign_case: dict[str, int] = {}
    for c in routine_benign_cases:
        evs, trigger_ref = collect_case_events(c)
        benign_pool.extend(evs)
        trigger_id_by_benign_case[c["case_id"]] = id(trigger_ref)

    if extra_benign_events:
        benign_pool.extend(extra_benign_events)

    train_event_count = 0
    train_time_range: list[str | None] = [None, None]
    test_time_range: list[str | None] = [None, None]
    benign_train_case_ids: set[str] = set()
    routine_benign_test_events: list[Mapping[str, Any]] = []
    routine_benign_test_cases: list[dict[str, Any]] = []

    if baseline_in is not None:
        baseline = UEBABaseline.load(baseline_in)
        train_event_count = baseline.train_event_count
        train_time_range = list(baseline.time_range_utc)
        routine_benign_test_cases = list(routine_benign_cases)
        routine_benign_test_events = [c["trigger_event"] for c in routine_benign_cases]
        test_dts = [
            dt
            for ev in routine_benign_test_events
            if (dt := parse_event_timestamp(ev)) is not None
        ]
        if test_dts:
            test_time_range = [_format_utc(min(test_dts)), _format_utc(max(test_dts))]
    else:
        if len(benign_pool) < 2:
            raise ValueError(
                f"Need at least 2 routine_benign events for chronological UEBA split, "
                f"got {len(benign_pool)}"
            )
        train_events, test_events = time_split_events(
            benign_pool, train_ratio=train_ratio
        )
        if not train_events or not test_events:
            raise ValueError(
                f"Chronological split produced empty train ({len(train_events)}) or "
                f"test ({len(test_events)}) slice with train_ratio={train_ratio}"
            )
        train_dts = [parse_event_timestamp(e) for e in train_events]
        test_dts = [parse_event_timestamp(e) for e in test_events]
        max_train_dt = max(dt for dt in train_dts if dt is not None)
        min_test_dt = min(dt for dt in test_dts if dt is not None)
        assert max_train_dt <= min_test_dt, (
            f"Chronological leakage: max(train_ts)={max_train_dt} > min(test_ts)={min_test_dt}"
        )
        train_time_range = [
            _format_utc(min(dt for dt in train_dts if dt is not None)),
            _format_utc(max_train_dt),
        ]
        test_time_range = [
            _format_utc(min_test_dt),
            _format_utc(max(dt for dt in test_dts if dt is not None)),
        ]

        baseline = UEBABaseline.fit(train_events)
        train_event_count = baseline.train_event_count
        if baseline_out is not None:
            baseline.save(baseline_out)

        test_event_ids = {id(ev) for ev in test_events}
        routine_benign_test_events = list(test_events)
        for c in routine_benign_cases:
            cid = c["case_id"]
            if trigger_id_by_benign_case[cid] in test_event_ids:
                routine_benign_test_cases.append(c)
            else:
                benign_train_case_ids.add(cid)

    # Score every case (trigger_event primary, context_events max secondary)
    b0_skipped = case_matched_rules is None
    case_score_by_id: dict[str, dict[str, Any]] = {}
    case_results: list[dict[str, Any]] = []

    for c in cases:
        cid = c["case_id"]
        trigger_res = score_ecs_event(baseline, c["trigger_event"], threshold=threshold)
        ctx_events = c.get("context_events") or []
        ctx_scores: list[float] = []
        ctx_any_anomalous = False
        for ev in ctx_events:
            if not isinstance(ev, dict):
                continue
            cres = score_ecs_event(baseline, ev, threshold=threshold)
            if cres["rarity_score"] is not None:
                ctx_scores.append(float(cres["rarity_score"]))
            if cres["is_anomalous"]:
                ctx_any_anomalous = True
        ctx_max = round(max(ctx_scores), 4) if ctx_scores else None

        matched_rules = list(case_matched_rules.get(cid, [])) if case_matched_rules is not None else []
        b0_alert = bool(matched_rules)
        ueba_anomalous = bool(trigger_res["is_anomalous"])
        b1_alert = b0_alert or ueba_anomalous

        case_score_by_id[cid] = trigger_res
        case_results.append(
            {
                "case_id": cid,
                "label_class": c["label_class"],
                "technique_id": c.get("technique_id"),
                "hard_negative_type": c.get("hard_negative_type"),
                "is_ruled_technique": bool(c.get("is_ruled_technique")),
                "expected_sigma_rules": list(c.get("expected_sigma_rules") or []),
                "b0_matched_rules": matched_rules,
                "b0_alert": b0_alert,
                "ueba_rarity_score": trigger_res["rarity_score"],
                "ueba_is_anomalous": ueba_anomalous,
                "ueba_cold_start": bool(trigger_res["cold_start"]),
                "ueba_context_max_rarity_score": ctx_max,
                "ueba_context_any_anomalous": ctx_any_anomalous,
                "b1_alert": b1_alert,
                "in_ueba_train_slice": cid in benign_train_case_ids,
            }
        )

    # Score held-back routine_benign chronological test events
    benign_test_event_results = [
        score_ecs_event(baseline, ev, threshold=threshold)
        for ev in routine_benign_test_events
    ]
    benign_test_case_results = [
        case_score_by_id[c["case_id"]] for c in routine_benign_test_cases
    ]
    hn_results = [case_score_by_id[c["case_id"]] for c in hard_negative_cases]
    atk_ruled_results = [case_score_by_id[c["case_id"]] for c in attack_ruled_cases]
    atk_unruled_results = [case_score_by_id[c["case_id"]] for c in attack_unruled_cases]
    atk_all_results = [case_score_by_id[c["case_id"]] for c in attack_all_cases]

    benign_test_scores = [
        r["rarity_score"] for r in benign_test_event_results if r["rarity_score"] is not None
    ]
    hn_scores = [r["rarity_score"] for r in hn_results if r["rarity_score"] is not None]
    atk_all_scores = [
        r["rarity_score"] for r in atk_all_results if r["rarity_score"] is not None
    ]
    atk_unruled_scores = [
        r["rarity_score"] for r in atk_unruled_results if r["rarity_score"] is not None
    ]

    ueba_metrics = {
        "fitted_from_dataset": baseline_in is None,
        "train_ratio": float(train_ratio) if baseline_in is None else None,
        "threshold": float(threshold),
        "train_event_count": train_event_count,
        "test_benign_event_count": len(routine_benign_test_events),
        "routine_benign_train_case_count": len(benign_train_case_ids),
        "routine_benign_test_case_count": len(routine_benign_test_cases),
        "train_time_range_utc": train_time_range,
        "test_time_range_utc": test_time_range,
        "zero_contamination_verified": True,
        "distributions": {
            "routine_benign_test": summarize_rarity_scores(
                benign_test_event_results, threshold=threshold
            ),
            "routine_benign_test_cases": summarize_rarity_scores(
                benign_test_case_results, threshold=threshold
            ),
            "hard_negative": summarize_rarity_scores(hn_results, threshold=threshold),
            "attack_ruled": summarize_rarity_scores(
                atk_ruled_results, threshold=threshold
            ),
            "attack_unruled": summarize_rarity_scores(
                atk_unruled_results, threshold=threshold
            ),
            "attack_all": summarize_rarity_scores(atk_all_results, threshold=threshold),
        },
        "roc_auc": {
            "attack_all_vs_routine_benign_test": compute_roc_auc(
                atk_all_scores, benign_test_scores
            ),
            "attack_unruled_vs_routine_benign_test": compute_roc_auc(
                atk_unruled_scores, benign_test_scores
            ),
            "attack_all_vs_hard_negative": compute_roc_auc(atk_all_scores, hn_scores),
        },
    }

    # Combined B1 (B0 OR ueba_is_anomalous) case-level comparison
    by_cid = {r["case_id"]: r for r in case_results}

    def _slice_comparison(subset: list[dict[str, Any]]) -> dict[str, Any]:
        total = len(subset)
        b0_cnt = sum(1 for c in subset if by_cid[c["case_id"]]["b0_alert"])
        b1_cnt = sum(1 for c in subset if by_cid[c["case_id"]]["b1_alert"])
        b0_rate = _safe_div(b0_cnt, total)
        b1_rate = _safe_div(b1_cnt, total)
        return {
            "total": total,
            "b0_alerts": b0_cnt,
            "b1_alerts": b1_cnt,
            "b0_rate": round(b0_rate, 6),
            "b1_rate": round(b1_rate, 6),
            "delta_rate": round(b1_rate - b0_rate, 6),
        }

    b1_atk_ruled = _slice_comparison(attack_ruled_cases)
    b1_atk_unruled = _slice_comparison(attack_unruled_cases)
    b1_atk_all = _slice_comparison(attack_all_cases)
    b1_hn = _slice_comparison(hard_negative_cases)
    b1_benign_test = _slice_comparison(routine_benign_test_cases)

    tp_b1 = b1_atk_all["b1_alerts"]
    fn_b1 = b1_atk_all["total"] - tp_b1
    fp_b1 = b1_benign_test["b1_alerts"] + b1_hn["b1_alerts"]
    tn_b1 = (b1_benign_test["total"] - b1_benign_test["b1_alerts"]) + (
        b1_hn["total"] - b1_hn["b1_alerts"]
    )
    p_b1 = _safe_div(tp_b1, tp_b1 + fp_b1)
    r_b1 = _safe_div(tp_b1, tp_b1 + fn_b1)
    f1_b1 = _compute_f1(p_b1, r_b1)
    fpr_b1 = _safe_div(fp_b1, fp_b1 + tn_b1)

    b1_overall = {
        "b0_skipped": b0_skipped,
        "tp": tp_b1,
        "fp": fp_b1,
        "fn": fn_b1,
        "tn": tn_b1,
        "precision": round(p_b1, 6),
        "recall": round(r_b1, 6),
        "f1": round(f1_b1, 6),
        "fpr_all": round(fpr_b1, 6),
        "attack_ruled": b1_atk_ruled,
        "attack_unruled": b1_atk_unruled,
        "attack_all": b1_atk_all,
        "hard_negative": b1_hn,
        "routine_benign": b1_benign_test,
    }

    return baseline, ueba_metrics, b1_overall, case_results


def format_b0_per_rule_markdown(
    per_rule_metrics: list[dict[str, Any]],
    b0_overall: dict[str, Any],
) -> str:
    """Format per-rule B0 metrics as a Markdown table."""
    lines = [
        "### B0 (Sigma Rules Only) — Per-Rule Metrics",
        "",
        "| Rule | Technique | TP | FP | FN | TN | Precision | Recall | F1 | FPR (All) | FPR (Routine) | FPR (Hard-Neg) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in per_rule_metrics:
        lines.append(
            f"| `{m['rule_name']}` | `{m['technique_id']}` | {m['tp']} | {m['fp']} | "
            f"{m['fn']} | {m['tn']} | {m['precision'] * 100:.1f}% | {m['recall'] * 100:.1f}% | "
            f"{m['f1'] * 100:.1f}% | {m['fpr_all'] * 100:.1f}% | "
            f"{m['fpr_routine_benign'] * 100:.1f}% | {m['fpr_hard_negative'] * 100:.1f}% |"
        )
    micro = b0_overall["rule_micro_avg"]
    macro = b0_overall["rule_macro_avg"]
    lines.append(
        f"| **MICRO TOTAL** | **{macro['rule_count']} rules** | **{micro['tp']}** | "
        f"**{micro['fp']}** | **{micro['fn']}** | **{micro['tn']}** | "
        f"**{micro['precision'] * 100:.1f}%** | **{micro['recall'] * 100:.1f}%** | "
        f"**{micro['f1'] * 100:.1f}%** | **{micro['fpr_all'] * 100:.1f}%** | — | — |"
    )
    lines.append(
        f"| **MACRO AVG** | **{macro['rule_count']} rules** | — | — | — | — | "
        f"**{macro['precision'] * 100:.1f}%** | **{macro['recall'] * 100:.1f}%** | "
        f"**{macro['f1'] * 100:.1f}%** | **{macro['fpr_all'] * 100:.1f}%** | — | — |"
    )
    return "\n".join(lines)


def format_b0_vs_b1_markdown(
    ueba_metrics: dict[str, Any],
    b1_overall: dict[str, Any],
) -> str:
    """Format UEBA v1 distributions, ROC-AUC, and B0 vs B1 summary tables."""
    lines = [
        "### UEBA v1 Rarity Distributions & ROC-AUC",
        "",
        "| Class | Count | Cold-Start | Median | P95 | Max | Anomaly Rate (>=0.70) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    dist = ueba_metrics["distributions"]
    for key in (
        "routine_benign_test",
        "hard_negative",
        "attack_ruled",
        "attack_unruled",
        "attack_all",
    ):
        d = dist[key]
        med = f"{d['median']:.4f}" if d["median"] is not None else "N/A"
        p95 = f"{d['p95']:.4f}" if d["p95"] is not None else "N/A"
        mx = f"{d['max']:.4f}" if d["max"] is not None else "N/A"
        lines.append(
            f"| `{key}` | {d['count']} | {d['cold_start_count']} | "
            f"{med} | {p95} | {mx} | {d['anomaly_rate_at_0_70'] * 100:.1f}% |"
        )

    roc = ueba_metrics["roc_auc"]
    lines.append("")
    for name, val in roc.items():
        rendered = f"{val:.4f}" if val is not None else "N/A"
        lines.append(f"- **ROC-AUC ({name}):** `{rendered}`")

    b0_note = " (B0 skipped: `--offline-ueba-only`)" if b1_overall["b0_skipped"] else ""
    lines.extend(
        [
            "",
            f"### B0 vs B1 (Sigma + UEBA v1) Case-Level Summary{b0_note}",
            "",
            "| Slice | Total | B0 Alerts | B0 Rate | B1 Alerts | B1 Rate | Delta |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for label, key in (
        ("attack_ruled", "attack_ruled"),
        ("attack_unruled (novel)", "attack_unruled"),
        ("attack_all", "attack_all"),
        ("hard_negative (L2 flood)", "hard_negative"),
        ("routine_benign (test slice)", "routine_benign"),
    ):
        s = b1_overall[key]
        lines.append(
            f"| `{label}` | {s['total']} | {s['b0_alerts']} | {s['b0_rate'] * 100:.1f}% | "
            f"{s['b1_alerts']} | {s['b1_rate'] * 100:.1f}% | {s['delta_rate'] * 100:+.1f}% |"
        )
    return "\n".join(lines)


def _infer_split(cases: list[dict[str, Any]], override: str | None) -> str:
    if override:
        return override
    splits = sorted({str(c.get("split")) for c in cases if c.get("split")})
    if len(splits) == 1:
        return splits[0]
    if not splits:
        return "unknown"
    return "+".join(splits)


def run_evaluation(
    *,
    dataset_path: Path | str,
    rules_dir: Path | str = "detections/rules",
    manifest_path: Path | str | None = None,
    split_override: str | None = None,
    versions_yml_path: Path | str = "lab/versions.yml",
    openobserve_url: str = "http://127.0.0.1:5080",
    org: str = "default",
    stream: str | None = None,
    search_user: str = "",
    search_password: str = "",
    ingest_token: str = "",
    wait_seconds: int = 30,
    search_size: int = 5000,
    keep_stream: bool = False,
    extra_benign_jsonl: Path | str | None = None,
    train_ratio: float = 0.7,
    ueba_threshold: float = DEFAULT_ANOMALY_THRESHOLD,
    baseline_in: Path | str | None = None,
    baseline_out: Path | str | None = None,
    output_json: Path | str | None = None,
    offline_ueba_only: bool = False,
    compile_rule_fn: Callable[[Path | str, str], list[Any]] | None = None,
    ingest_fn: Callable[..., dict[str, Any]] | None = None,
    search_fn: Callable[..., list[dict[str, Any]]] | None = None,
    delete_stream_fn: Callable[..., dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Orchestrate B0 + B1 evaluation and optionally persist the JSON artifact."""
    utc_started_at = _format_utc(datetime.now(timezone.utc))
    dataset_p = Path(dataset_path)
    cases = load_cases_jsonl(dataset_p)
    extra_benign = (
        load_events_jsonl(extra_benign_jsonl) if extra_benign_jsonl is not None else None
    )

    b0_per_rule: list[dict[str, Any]] | None = None
    b0_overall: dict[str, Any] | None = None
    case_matched_rules: dict[str, list[str]] | None = None

    if not offline_ueba_only:
        eval_stream = stream or f"ecs_events_eval_b0_{int(time.time())}"
        b0_per_rule, b0_overall, case_matched_rules = evaluate_b0(
            cases,
            openobserve_url=openobserve_url,
            org=org,
            stream=eval_stream,
            rules_dir=rules_dir,
            search_user=search_user,
            search_password=search_password,
            ingest_token=ingest_token or search_password,
            wait_seconds=wait_seconds,
            search_size=search_size,
            keep_stream=keep_stream,
            compile_rule_fn=compile_rule_fn,
            ingest_fn=ingest_fn,
            search_fn=search_fn,
            delete_stream_fn=delete_stream_fn,
            sleep_fn=sleep_fn,
        )

    baseline, ueba_metrics, b1_overall, case_results = evaluate_ueba_and_b1(
        cases,
        case_matched_rules=case_matched_rules,
        baseline_in=baseline_in,
        baseline_out=baseline_out,
        extra_benign_events=extra_benign,
        train_ratio=train_ratio,
        threshold=ueba_threshold,
    )

    utc_finished_at = _format_utc(datetime.now(timezone.utc))
    git_commit, git_dirty = _git_provenance(REPO_ROOT)

    effective_baseline_path = (
        str(baseline_out)
        if baseline_out is not None
        else (str(baseline_in) if baseline_in is not None else None)
    )
    versions_path = Path(versions_yml_path)
    if not versions_path.is_absolute() and not versions_path.exists():
        versions_path = REPO_ROOT / versions_yml_path

    artifact: dict[str, Any] = {
        "schema_version": "1.0",
        "mode": "offline_ueba_only" if offline_ueba_only else "full_b0_b1",
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "versions_yml_sha256": _sha256_file(versions_path),
        "dataset_path": str(dataset_p),
        "dataset_sha256": _sha256_file(dataset_p),
        "dataset_manifest_sha256": _sha256_file(manifest_path),
        "split": _infer_split(cases, split_override),
        "extra_benign_jsonl_path": (
            str(extra_benign_jsonl) if extra_benign_jsonl is not None else None
        ),
        "extra_benign_jsonl_sha256": _sha256_file(extra_benign_jsonl),
        "baseline_path": effective_baseline_path,
        "baseline_sha256": baseline.compute_sha256(),
        "baseline_file_sha256": _sha256_file(effective_baseline_path),
        "utc_started_at": utc_started_at,
        "utc_finished_at": utc_finished_at,
        "dataset_case_counts": {
            "total": len(cases),
            "attack_all": sum(1 for c in cases if c["label_class"] == "attack"),
            "attack_ruled": sum(
                1
                for c in cases
                if c["label_class"] == "attack" and bool(c.get("is_ruled_technique"))
            ),
            "attack_unruled": sum(
                1
                for c in cases
                if c["label_class"] == "attack" and not bool(c.get("is_ruled_technique"))
            ),
            "routine_benign": sum(
                1 for c in cases if c["label_class"] == "routine_benign"
            ),
            "hard_negative": sum(
                1 for c in cases if c["label_class"] == "hard_negative"
            ),
        },
        "b0_per_rule": b0_per_rule,
        "b0_overall": b0_overall,
        "ueba_metrics": ueba_metrics,
        "b1_overall": b1_overall,
        "case_results": case_results,
    }

    if output_json is not None:
        out_path = Path(output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)

    return artifact


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate STRAXIOM B0 (Sigma SQL on OpenObserve v1.1.2) and "
            "B1 (Sigma + UEBA v1) baselines on a dataset v1 JSONL file."
        )
    )
    parser.add_argument(
        "--dataset",
        required=True,
        help="Path to dataset v1 JSONL file (e.g. eval/datasets/v1_dev.jsonl).",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="Optional path to dataset manifest.json for SHA-256 provenance.",
    )
    parser.add_argument(
        "--split",
        default=None,
        help="Optional split name override (dev or held_out); auto-inferred by default.",
    )
    parser.add_argument(
        "--rules-dir",
        default="detections/rules",
        help="Directory containing Sigma YAML rules (default: detections/rules).",
    )
    parser.add_argument(
        "--versions-yml",
        default="lab/versions.yml",
        help="Path to lab/versions.yml for provenance hashing (default: lab/versions.yml).",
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
        default=None,
        help="Isolated temporary OpenObserve stream name (auto-generated by default).",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=30,
        help="Max seconds to wait for OpenObserve indexing (default: 30).",
    )
    parser.add_argument(
        "--search-size",
        type=int,
        default=5000,
        help="Minimum _search hits size per rule query (default: 5000).",
    )
    parser.add_argument(
        "--keep-stream",
        action="store_true",
        help="Keep the temporary OpenObserve evaluation stream after the run.",
    )
    parser.add_argument(
        "--extra-benign-jsonl",
        default=None,
        help=(
            "Optional JSONL of additional chronological routine_benign ECS events "
            "included in the UEBA time_split_events pool."
        ),
    )
    parser.add_argument(
        "--train-ratio",
        type=float,
        default=0.7,
        help="Chronological train split ratio for UEBA baseline fitting (default: 0.7).",
    )
    parser.add_argument(
        "--ueba-threshold",
        type=float,
        default=DEFAULT_ANOMALY_THRESHOLD,
        help=f"UEBA anomaly threshold in [0, 1] (default: {DEFAULT_ANOMALY_THRESHOLD}).",
    )
    parser.add_argument(
        "--baseline-out",
        default=None,
        help="Path to save the fitted UEBA v1 baseline JSON (e.g. ueba/baseline_v1.json).",
    )
    parser.add_argument(
        "--baseline-in",
        default=None,
        help="Path to load an existing frozen UEBA v1 baseline JSON without re-fitting.",
    )
    parser.add_argument(
        "--output-json",
        default=None,
        help="Path to write deterministic LF JSON results artifact.",
    )
    parser.add_argument(
        "--offline-ueba-only",
        action="store_true",
        help="Skip live OpenObserve B0 queries and run only UEBA/B1 evaluation.",
    )
    args = parser.parse_args(argv)

    if args.baseline_in and args.baseline_out:
        print(
            "Error: --baseline-in and --baseline-out are mutually exclusive.",
            file=sys.stderr,
        )
        return 2

    user = os.environ.get("ZO_ROOT_USER_EMAIL", "")
    password = os.environ.get("ZO_ROOT_USER_PASSWORD", "")
    ingest_token = os.environ.get("O2_INGEST_TOKEN") or password

    if not args.offline_ueba_only and (not user or not password):
        print(
            "Error: ZO_ROOT_USER_EMAIL and ZO_ROOT_USER_PASSWORD must be set "
            "(or pass --offline-ueba-only).",
            file=sys.stderr,
        )
        return 2

    artifact = run_evaluation(
        dataset_path=args.dataset,
        rules_dir=args.rules_dir,
        manifest_path=args.manifest,
        split_override=args.split,
        versions_yml_path=args.versions_yml,
        openobserve_url=args.openobserve_url,
        org=args.org,
        stream=args.stream,
        search_user=user,
        search_password=password,
        ingest_token=ingest_token,
        wait_seconds=args.wait_seconds,
        search_size=args.search_size,
        keep_stream=args.keep_stream,
        extra_benign_jsonl=args.extra_benign_jsonl,
        train_ratio=args.train_ratio,
        ueba_threshold=args.ueba_threshold,
        baseline_in=args.baseline_in,
        baseline_out=args.baseline_out,
        output_json=args.output_json,
        offline_ueba_only=args.offline_ueba_only,
    )

    if artifact["b0_per_rule"] is not None and artifact["b0_overall"] is not None:
        print(format_b0_per_rule_markdown(artifact["b0_per_rule"], artifact["b0_overall"]))
        print()
    print(format_b0_vs_b1_markdown(artifact["ueba_metrics"], artifact["b1_overall"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
