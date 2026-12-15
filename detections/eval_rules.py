"""Live OpenObserve v1.1.2 detection evaluation harness for STRAXIOM Phase 5.

Replays labeled attack and benign ECS fixtures into an isolated temporary
OpenObserve stream (rewriting ``@timestamp`` to current UTC to respect
OpenObserve's 5-hour ingest cutoff), runs the unmodified compiled Sigma SQL for
every rule, reports per-rule TP/FP/FN/TN/Precision/Recall/FPR, and deletes the
temporary stream on exit.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from detections.converter import CompiledRule, compile_rule_file
from detections.runner import o2_delete_stream, o2_ingest, o2_search


@dataclass
class RuleEvalMetrics:
    rule_name: str
    technique_id: str
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom else 0.0

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return (self.fp / denom) if denom else 0.0

    @property
    def passed(self) -> bool:
        return self.fn == 0 and self.fp == 0 and self.tp > 0


def _stamp_event(
    raw_event: dict[str, Any],
    base_now: datetime,
    offset_seconds: int,
    eval_host_tag: str,
) -> dict[str, Any]:
    event = copy.deepcopy(raw_event)
    ts = base_now + timedelta(seconds=offset_seconds)
    event["@timestamp"] = ts.isoformat().replace("+00:00", "Z")
    host = event.get("host")
    if not isinstance(host, dict):
        host = {}
        event["host"] = host
    host["name"] = eval_host_tag
    return event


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
) -> int:
    deadline = time.monotonic() + wait_seconds
    sql = f'SELECT COUNT(*) AS cnt FROM "{stream}"'
    last_count = 0
    last_err: str | None = None
    while time.monotonic() < deadline:
        try:
            hits = o2_search(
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
                val = hits[0].get("cnt", 0)
                last_count = int(val)
                if last_count >= expected_count:
                    return last_count
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise RuntimeError(
        f"Timed out waiting for {expected_count} rows in '{stream}' "
        f"(observed={last_count}, last_err={last_err})"
    )


def _format_markdown_table(metrics: list[RuleEvalMetrics]) -> str:
    lines = [
        "| Rule | Technique | TP | FP | FN | TN | Precision | Recall | FPR | Status |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    tot_tp = tot_fp = tot_fn = tot_tn = 0
    for m in metrics:
        tot_tp += m.tp
        tot_fp += m.fp
        tot_fn += m.fn
        tot_tn += m.tn
        status = "PASS" if m.passed else "FAIL"
        lines.append(
            f"| `{m.rule_name}` | `{m.technique_id}` | {m.tp} | {m.fp} | {m.fn} | {m.tn} | "
            f"{m.precision * 100:.1f}% | {m.recall * 100:.1f}% | {m.fpr * 100:.1f}% | {status} |"
        )
    overall = RuleEvalMetrics("TOTAL", "ALL", tot_tp, tot_fp, tot_fn, tot_tn)
    overall_status = "PASS" if all(m.passed for m in metrics) else "FAIL"
    lines.append(
        f"| **TOTAL** | **{len(metrics)} rules** | **{tot_tp}** | **{tot_fp}** | "
        f"**{tot_fn}** | **{tot_tn}** | **{overall.precision * 100:.1f}%** | "
        f"**{overall.recall * 100:.1f}%** | **{overall.fpr * 100:.1f}%** | **{overall_status}** |"
    )
    return "\n".join(lines)


def evaluate_all(
    openobserve_url: str,
    org: str,
    stream: str,
    rules_dir: Path | str,
    fixtures_dir: Path | str,
    search_user: str,
    search_password: str,
    ingest_token: str,
    wait_seconds: int = 30,
    keep_stream: bool = False,
) -> tuple[list[RuleEvalMetrics], bool]:
    rdir = Path(rules_dir)
    fdir = Path(fixtures_dir)
    rule_files = sorted(
        p for p in rdir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not rule_files:
        raise RuntimeError(f"No Sigma rule files found in {rdir}")

    now = datetime.now(timezone.utc)
    start_us = int((now - timedelta(minutes=30)).timestamp() * 1_000_000)
    end_us = int((now + timedelta(minutes=5)).timestamp() * 1_000_000)

    plan: list[tuple[Path, CompiledRule, dict[str, Any], set[str], set[str]]] = []
    batch: list[dict[str, Any]] = []

    for rule_path in rule_files:
        compiled_list = compile_rule_file(rule_path, table=stream)
        if len(compiled_list) != 1:
            raise RuntimeError(
                f"Expected 1 compiled rule from {rule_path.name}, got {len(compiled_list)}"
            )
        rule = compiled_list[0]
        fixture_path = fdir / f"{rule_path.stem}.json"
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))

        attack_tags: set[str] = set()
        benign_tags: set[str] = set()
        for idx, item in enumerate(fixture["attack"]):
            tag = f"eval-{rule_path.stem}-atk-{idx}"
            attack_tags.add(tag)
            batch.append(
                _stamp_event(
                    item["event"], now, int(item.get("offset_seconds", -60)), tag
                )
            )
        for idx, item in enumerate(fixture["benign"]):
            tag = f"eval-{rule_path.stem}-ben-{idx}"
            benign_tags.add(tag)
            batch.append(
                _stamp_event(
                    item["event"], now, int(item.get("offset_seconds", -50)), tag
                )
            )
        plan.append((rule_path, rule, fixture, attack_tags, benign_tags))

    results: list[RuleEvalMetrics] = []
    try:
        o2_ingest(
            base_url=openobserve_url,
            org=org,
            stream=stream,
            records=batch,
            user=search_user,
            token=ingest_token,
        )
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
        )

        for rule_path, rule, fixture, attack_tags, benign_tags in plan:
            hits = o2_search(
                base_url=openobserve_url,
                org=org,
                sql=rule.sql,
                start_us=start_us,
                end_us=end_us,
                user=search_user,
                password=search_password,
                size=500,
            )
            if rule.is_correlation:
                gb_col = rule.group_by[0] if rule.group_by else "source_ip"
                attack_keys = {
                    str(
                        item["event"].get("source", {}).get("ip")
                        or item["event"].get(gb_col, "")
                    )
                    for item in fixture["attack"]
                } - {""}
                benign_keys = {
                    str(
                        item["event"].get("source", {}).get("ip")
                        or item["event"].get(gb_col, "")
                    )
                    for item in fixture["benign"]
                } - {""}
                matched_keys = {str(h.get(gb_col, "")) for h in hits}
                tp = len(attack_keys & matched_keys)
                fn = len(attack_keys - matched_keys)
                fp = len(benign_keys & matched_keys)
                tn = len(benign_keys - matched_keys)
            else:
                matched_hosts = {str(h.get("host_name", "")) for h in hits}
                tp = len(attack_tags & matched_hosts)
                fn = len(attack_tags - matched_hosts)
                fp = len(benign_tags & matched_hosts)
                tn = len(benign_tags - matched_hosts)

            results.append(
                RuleEvalMetrics(
                    rule_name=rule_path.stem,
                    technique_id=rule.technique_id or "N/A",
                    tp=tp,
                    fp=fp,
                    fn=fn,
                    tn=tn,
                )
            )
    finally:
        if not keep_stream:
            try:
                o2_delete_stream(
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

    all_passed = all(m.passed for m in results)
    return results, all_passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate STRAXIOM Sigma rules against a live OpenObserve v1.1.2 instance."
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
        default=f"ecs_events_eval_{int(time.time())}",
        help="Isolated temporary stream name (auto-generated by default).",
    )
    parser.add_argument(
        "--rules-dir",
        default="detections/rules",
        help="Directory containing Sigma YAML rules (default: detections/rules).",
    )
    parser.add_argument(
        "--fixtures-dir",
        default="detections/fixtures",
        help="Directory containing fixture JSON files (default: detections/fixtures).",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=30,
        help="Max seconds to wait for OpenObserve to index ingested fixtures (default: 30).",
    )
    parser.add_argument(
        "--keep-stream",
        action="store_true",
        help="Keep the temporary evaluation stream after the run (for debugging).",
    )
    args = parser.parse_args(argv)

    user = os.environ.get("ZO_ROOT_USER_EMAIL", "")
    password = os.environ.get("ZO_ROOT_USER_PASSWORD", "")
    ingest_token = os.environ.get("O2_INGEST_TOKEN") or password
    if not user or not password:
        print(
            "Error: ZO_ROOT_USER_EMAIL and ZO_ROOT_USER_PASSWORD must be set.",
            file=sys.stderr,
        )
        return 2

    metrics, all_passed = evaluate_all(
        openobserve_url=args.openobserve_url,
        org=args.org,
        stream=args.stream,
        rules_dir=args.rules_dir,
        fixtures_dir=args.fixtures_dir,
        search_user=user,
        search_password=password,
        ingest_token=ingest_token,
        wait_seconds=args.wait_seconds,
        keep_stream=args.keep_stream,
    )

    print(_format_markdown_table(metrics))
    if not all_passed:
        print("\nEVALUATION FAILED: one or more rules had FN > 0 or FP > 0.", file=sys.stderr)
        return 1
    print(f"\nEVALUATION PASSED: {len(metrics)}/{len(metrics)} rules achieved 100% precision and 100% recall.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
