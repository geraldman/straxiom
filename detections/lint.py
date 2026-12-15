"""Static linter for STRAXIOM Sigma 2.0 detection rules and fixtures.

Validates:
1. Required Sigma metadata (id, title, level, attack.t#### tag, falsepositives, references).
2. Clean compilation via ``detections.converter`` (OpenObserve DataFusion SQL).
3. Every queried field belongs to the canonical ``ecs_events`` catalog in ``docs/schema.md``.
4. Every rule has a matching JSON fixture with >= 1 attack and >= 1 benign event.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterable

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from detections.converter import (
    SIGMAHQ_TO_ECS_FIELDS,
    compile_rule_file,
    straxiom_ecs_pipeline,
)

# Canonical OpenObserve SQL columns from docs/schema.md §3.
ALLOWED_ECS_COLUMNS: frozenset[str] = frozenset(
    {
        "_timestamp",
        "ecs_version",
        "event_dataset",
        "event_kind",
        "event_category",
        "event_action",
        "event_code",
        "event_outcome",
        "event_severity",
        "event_original",
        "host_name",
        "host_ip",
        "agent_id",
        "agent_name",
        "observer_product",
        "user_name",
        "user_id",
        "user_effective_id",
        "process_pid",
        "process_entity_id",
        "process_name",
        "process_executable",
        "process_command_line",
        "process_working_directory",
        "process_hash_sha256",
        "process_parent_pid",
        "process_parent_entity_id",
        "process_parent_name",
        "process_parent_executable",
        "process_parent_command_line",
        "file_path",
        "file_name",
        "source_ip",
        "source_port",
        "destination_ip",
        "destination_port",
        "network_transport",
        "rule_id",
        "rule_name",
        "threat_technique_id",
        "threat_technique_name",
    }
)

VALID_LEVELS: frozenset[str] = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)
_TECHNIQUE_RE = re.compile(r"^t\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _walk_detection_fields(det: SigmaDetection) -> set[str]:
    fields: set[str] = set()
    for item in det.detection_items:
        if isinstance(item, SigmaDetectionItem):
            if item.field:
                fields.add(item.field)
        elif isinstance(item, SigmaDetection):
            fields.update(_walk_detection_fields(item))
    return fields


def _collect_rule_fields(collection: SigmaCollection) -> set[str]:
    pipeline = straxiom_ecs_pipeline()
    fields: set[str] = set()
    for rule in collection.rules:
        if isinstance(rule, SigmaRule):
            pipeline.apply(rule)
            for det in rule.detection.detections.values():
                fields.update(_walk_detection_fields(det))
        elif isinstance(rule, SigmaCorrelationRule):
            for gb in rule.group_by or []:
                fields.add(SIGMAHQ_TO_ECS_FIELDS.get(gb, gb))
            if rule.condition and rule.condition.fieldref:
                refs: Iterable[str] = (
                    rule.condition.fieldref
                    if isinstance(rule.condition.fieldref, list)
                    else [rule.condition.fieldref]
                )
                for ref in refs:
                    fields.add(SIGMAHQ_TO_ECS_FIELDS.get(ref, ref))
    return fields


def lint_rule_file(rule_path: Path, fixtures_dir: Path) -> list[str]:
    """Return a list of lint errors for a single Sigma YAML file (empty = pass)."""
    errors: list[str] = []
    rel = rule_path.name

    try:
        yaml_text = rule_path.read_text(encoding="utf-8")
        collection = SigmaCollection.from_yaml(yaml_text)
        collection.resolve_rule_references()
    except Exception as exc:
        return [f"{rel}: failed to parse Sigma YAML: {exc}"]

    if not collection.rules:
        return [f"{rel}: contains no Sigma rules"]

    output_rules = [r for r in collection.rules if getattr(r, "_output", True)]
    if not output_rules:
        errors.append(f"{rel}: has no output rules after resolving references")

    for rule in output_rules:
        rid = str(rule.id) if getattr(rule, "id", None) else ""
        if not rid or not _UUID_RE.fullmatch(rid):
            errors.append(f"{rel}: missing or invalid UUID 'id' ({rid!r})")
        if not getattr(rule, "title", None):
            errors.append(f"{rel}: missing 'title'")
        level = rule.level.name.lower() if getattr(rule, "level", None) else ""
        if level not in VALID_LEVELS:
            errors.append(f"{rel}: missing or invalid 'level' ({level!r})")

        tags = getattr(rule, "tags", None) or []
        has_technique = any(
            t.namespace.lower() == "attack" and _TECHNIQUE_RE.fullmatch(t.name)
            for t in tags
        )
        has_tactic = any(
            t.namespace.lower() == "attack" and not _TECHNIQUE_RE.fullmatch(t.name)
            for t in tags
        )
        if not has_technique:
            errors.append(f"{rel}: missing MITRE technique tag (attack.t####)")
        if not has_tactic:
            errors.append(f"{rel}: missing MITRE tactic tag (attack.<tactic>)")

        fps = [fp for fp in (getattr(rule, "falsepositives", None) or []) if str(fp).strip()]
        if not fps:
            errors.append(f"{rel}: missing non-empty 'falsepositives'")
        refs = [rf for rf in (getattr(rule, "references", None) or []) if str(rf).strip()]
        if not refs:
            errors.append(f"{rel}: missing non-empty 'references'")

    # Validate queried fields against canonical ecs_events schema.
    queried_fields = _collect_rule_fields(collection)
    unknown_fields = sorted(queried_fields - ALLOWED_ECS_COLUMNS)
    if unknown_fields:
        errors.append(
            f"{rel}: references unknown ecs_events column(s): {', '.join(unknown_fields)}"
        )

    # Validate compilation through OpenObserveSQLBackend.
    compiled = []
    try:
        compiled = compile_rule_file(rule_path)
    except Exception as exc:
        errors.append(f"{rel}: compilation failed: {exc}")

    if not compiled:
        errors.append(f"{rel}: compiled to zero SQL queries")

    # Validate matching fixture file.
    fixture_path = fixtures_dir / f"{rule_path.stem}.json"
    if not fixture_path.is_file():
        errors.append(f"{rel}: missing fixture file {fixture_path}")
    else:
        try:
            fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{rel}: invalid JSON in {fixture_path.name}: {exc}")
        else:
            attacks = fixture.get("attack")
            benigns = fixture.get("benign")
            if not isinstance(attacks, list) or len(attacks) < 1:
                errors.append(f"{rel}: fixture {fixture_path.name} needs >= 1 attack event")
            if not isinstance(benigns, list) or len(benigns) < 1:
                errors.append(f"{rel}: fixture {fixture_path.name} needs >= 1 benign event")
            if compiled and fixture.get("rule_id") != compiled[0].rule_id:
                errors.append(
                    f"{rel}: fixture rule_id {fixture.get('rule_id')!r} != rule id {compiled[0].rule_id!r}"
                )

    return errors


def lint_all(
    rules_dir: Path | str = Path("detections/rules"),
    fixtures_dir: Path | str = Path("detections/fixtures"),
) -> tuple[int, list[str]]:
    """Lint all rules in ``rules_dir`` and return ``(rule_count, errors)``."""
    rdir = Path(rules_dir)
    fdir = Path(fixtures_dir)
    rule_files = sorted(
        p for p in rdir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not rule_files:
        return 0, [f"No rule files found in {rdir}"]

    errors: list[str] = []
    seen_ids: dict[str, str] = {}
    for path in rule_files:
        errors.extend(lint_rule_file(path, fdir))
        try:
            for cr in compile_rule_file(path):
                if cr.rule_id in seen_ids:
                    errors.append(
                        f"{path.name}: duplicate rule id {cr.rule_id} (already in {seen_ids[cr.rule_id]})"
                    )
                else:
                    seen_ids[cr.rule_id] = path.name
        except Exception:
            pass
    return len(rule_files), errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint STRAXIOM Sigma rules and fixtures.")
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
    args = parser.parse_args(argv)

    count, errors = lint_all(args.rules_dir, args.fixtures_dir)
    if errors:
        print(f"LINT FAILED ({len(errors)} error(s) across {count} rule(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"LINT PASSED: {count} rule(s) validated against ecs_events schema and fixtures.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
