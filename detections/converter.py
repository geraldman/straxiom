"""Sigma 2.0 to OpenObserve v1.1.2 DataFusion SQL compiler (D-044).

Compiles standard Sigma 2.0 detection rules and Sigma v2 correlation rules
(event_count, value_count) into OpenObserve DataFusion SQL targeting the
normalized ECS stream (default: ``ecs_events``).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.correlations import (
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
)
from sigma.exceptions import SigmaConversionError
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    FieldMappingTransformation,
)
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaCasedString,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TECHNIQUE_TAG_RE = re.compile(r"^t\d{4}(?:\.\d{3})?$", re.IGNORECASE)

SIGMAHQ_TO_ECS_FIELDS: dict[str, str] = {
    "Image": "process_executable",
    "CommandLine": "process_command_line",
    "ParentImage": "process_parent_executable",
    "ParentCommandLine": "process_parent_command_line",
    "CurrentDirectory": "process_working_directory",
    "User": "user_name",
    "TargetFilename": "file_path",
    "SourceIp": "source_ip",
    "SourcePort": "source_port",
    "DestinationIp": "destination_ip",
    "DestinationPort": "destination_port",
    "Protocol": "network_transport",
    "RuleName": "threat_technique_id",
    "ProcessId": "process_pid",
    "ParentProcessId": "process_parent_pid",
    "Hashes": "process_hash_sha256",
}


@dataclass(frozen=True)
class CompiledRule:
    """Structured compilation artifact for a single Sigma detection or correlation rule."""

    rule_id: str
    title: str
    level: str
    technique_id: str | None
    tactics: list[str]
    is_correlation: bool
    timespan_seconds: int | None
    sql: str
    stream: str
    group_by: list[str] = field(default_factory=list)
    source_path: str | None = None


def straxiom_ecs_pipeline() -> ProcessingPipeline:
    """Return the STRAXIOM Sigma processing pipeline for ``ecs_events``."""
    return ProcessingPipeline(
        name="straxiom-ecs-linux",
        priority=20,
        items=[
            ProcessingItem(
                identifier="straxiom_sysmon_process_creation",
                transformation=AddConditionTransformation(
                    {"event_dataset": "sysmon.linux", "event_code": "1"}
                ),
                rule_conditions=[
                    LogsourceCondition(category="process_creation", product="linux")
                ],
            ),
            ProcessingItem(
                identifier="straxiom_sysmon_file_event",
                transformation=AddConditionTransformation(
                    {"event_dataset": "sysmon.linux", "event_code": "11"}
                ),
                rule_conditions=[
                    LogsourceCondition(category="file_event", product="linux")
                ],
            ),
            ProcessingItem(
                identifier="straxiom_sysmon_network_connection",
                transformation=AddConditionTransformation(
                    {"event_dataset": "sysmon.linux", "event_code": "3"}
                ),
                rule_conditions=[
                    LogsourceCondition(category="network_connection", product="linux")
                ],
            ),
            ProcessingItem(
                identifier="straxiom_sigmahq_field_mapping",
                transformation=FieldMappingTransformation(SIGMAHQ_TO_ECS_FIELDS),
            ),
        ],
    )


def _sql_quote(value: str) -> str:
    """Quote a SQL string literal, escaping single quotes via SQL doubling."""
    return "'" + value.replace("'", "''") + "'"


def _like_pattern(value: SigmaString) -> str:
    """Convert a SigmaString into a quoted SQL LIKE/ILIKE pattern for ``ESCAPE '\\'``."""
    parts: list[str] = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append("%")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append("_")
        else:
            escaped = (
                str(part)
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            parts.append(escaped)
    return _sql_quote("".join(parts))


def _validate_identifier(name: str, label: str = "identifier") -> str:
    if not _SAFE_IDENT_RE.fullmatch(name):
        raise ValueError(f"Invalid SQL {label}: {name!r}")
    return name


class OpenObserveSQLBackend(TextQueryBackend):
    """Minimal pySigma 2.4.0 backend targeting OpenObserve v1.1.2 DataFusion SQL."""

    name: ClassVar[str] = "OpenObserve DataFusion SQL"
    formats: ClassVar[dict[str, str]] = {"default": "OpenObserve DataFusion SQL"}
    requires_pipeline: ClassVar[bool] = False

    precedence: ClassVar[tuple[type, type, type]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    parenthesize: ClassVar[bool] = True
    group_expression: ClassVar[str] = "({expr})"

    token_separator: ClassVar[str] = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = " = "

    field_quote: ClassVar[str] = '"'
    field_quote_pattern: ClassVar[re.Pattern[str]] = _SAFE_IDENT_RE
    field_quote_pattern_negation: ClassVar[bool] = True

    str_quote: ClassVar[str] = "'"
    escape_char: ClassVar[str] = "\\"
    wildcard_multi: ClassVar[str] = "%"
    wildcard_single: ClassVar[str] = "_"

    field_null_expression: ClassVar[str] = "{field} IS NULL"
    field_exists_expression: ClassVar[str] = "{field} IS NOT NULL"
    field_not_exists_expression: ClassVar[str] = "{field} IS NULL"

    bool_values: ClassVar[dict[bool, str]] = {True: "TRUE", False: "FALSE"}

    compare_op_expression: ClassVar[str] = "{field} {operator} {value}"
    compare_operators: ClassVar[dict[CompareOperators, str]] = {
        CompareOperators.LT: "<",
        CompareOperators.LTE: "<=",
        CompareOperators.GT: ">",
        CompareOperators.GTE: ">=",
    }

    field_in_list_expression: ClassVar[str] = "{field} IN ({list})"
    list_separator: ClassVar[str] = ", "
    in_expressions_allow_wildcards: ClassVar[bool] = False

    correlation_methods: ClassVar[dict[str, str]] = {
        "default": "OpenObserve DataFusion GROUP BY/HAVING"
    }
    default_correlation_method: ClassVar[str] = "default"
    _SQL_CORR_OPS: ClassVar[dict[SigmaCorrelationConditionOperator, str]] = {
        SigmaCorrelationConditionOperator.LT: "<",
        SigmaCorrelationConditionOperator.LTE: "<=",
        SigmaCorrelationConditionOperator.GT: ">",
        SigmaCorrelationConditionOperator.GTE: ">=",
        SigmaCorrelationConditionOperator.EQ: "=",
        SigmaCorrelationConditionOperator.NEQ: "!=",
    }

    def __init__(
        self,
        processing_pipeline: ProcessingPipeline | None = None,
        table: str = "ecs_events",
        **kwargs: Any,
    ) -> None:
        self.table = _validate_identifier(table, "table name")
        pipeline = (
            processing_pipeline
            if processing_pipeline is not None
            else straxiom_ecs_pipeline()
        )
        super().__init__(processing_pipeline=pipeline, **kwargs)

    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        return _sql_quote(str(s))

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        val = cond.value
        if not isinstance(val, SigmaString):
            raise TypeError(f"Expected SigmaString, got {type(val)}")
        field_sql = self.escape_and_quote_field(cond.field)
        if val.contains_special():
            return f"{field_sql} ILIKE {_like_pattern(val)} ESCAPE '\\'"
        return f"{field_sql} = {_sql_quote(str(val))}"

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        val = cond.value
        if not isinstance(val, SigmaString):
            raise TypeError(f"Expected SigmaString, got {type(val)}")
        field_sql = self.escape_and_quote_field(cond.field)
        if val.contains_special():
            return f"{field_sql} LIKE {_like_pattern(val)} ESCAPE '\\'"
        return f"{field_sql} = {_sql_quote(str(val))}"

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        val = cond.value
        if not isinstance(val, SigmaRegularExpression):
            raise TypeError(f"Expected SigmaRegularExpression, got {type(val)}")
        field_sql = self.escape_and_quote_field(cond.field)
        pattern_sql = _sql_quote(str(val.regexp))
        flag_chars = ""
        if SigmaRegularExpressionFlag.IGNORECASE in val.flags:
            flag_chars += "i"
        if SigmaRegularExpressionFlag.MULTILINE in val.flags:
            flag_chars += "m"
        if SigmaRegularExpressionFlag.DOTALL in val.flags:
            flag_chars += "s"
        if flag_chars:
            return f"regexp_like({field_sql}, {pattern_sql}, '{flag_chars}')"
        return f"regexp_like({field_sql}, {pattern_sql})"

    def finish_query(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: Any,
        state: ConversionState,
    ) -> Any:
        if isinstance(rule, SigmaRule):
            state.processing_state["where_clause"] = query
        return super().finish_query(rule, query, state)

    def finalize_query_default(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: Any,
        index: int,
        state: ConversionState,
    ) -> str:
        if isinstance(rule, SigmaCorrelationRule):
            return str(query)
        return f'SELECT * FROM "{self.table}" WHERE {query}'

    def _extract_base_where(self, rule: SigmaCorrelationRule) -> str:
        clauses: list[str] = []
        for ref in rule.rules:
            base_rule = ref.rule
            states = base_rule.get_conversion_states()
            if states:
                for st in states:
                    clause = st.processing_state.get("where_clause")
                    if clause:
                        clauses.append(clause)
            else:
                self.convert_rule(base_rule)
                for st in base_rule.get_conversion_states():
                    clause = st.processing_state.get("where_clause")
                    if clause:
                        clauses.append(clause)
        if not clauses:
            raise SigmaConversionError(
                rule,
                rule.source,
                "Correlation rule references no convertible base rules.",
            )
        if len(clauses) == 1:
            return clauses[0]
        return " OR ".join(f"({c})" for c in clauses)

    def _build_correlation_sql(
        self,
        rule: SigmaCorrelationRule,
        agg_expr: str,
        extra_not_null: list[str] | None = None,
    ) -> list[str]:
        if rule.condition is None:
            raise SigmaConversionError(
                rule, rule.source, "Correlation rule is missing a condition."
            )
        op = self._SQL_CORR_OPS.get(rule.condition.op)
        if op is None:
            raise SigmaConversionError(
                rule,
                rule.source,
                f"Unsupported correlation operator: {rule.condition.op}",
            )
        base_where = self._extract_base_where(rule)
        group_fields = [
            self.escape_and_quote_field(SIGMAHQ_TO_ECS_FIELDS.get(f, f))
            for f in (rule.group_by or [])
        ]
        not_null_fields = list(group_fields)
        for col in extra_not_null or []:
            if col not in not_null_fields:
                not_null_fields.append(col)

        where_parts = [f"({base_where})"] + [
            f"{col} IS NOT NULL" for col in not_null_fields
        ]
        where_sql = " AND ".join(where_parts)

        select_cols = list(group_fields) + [
            f"{agg_expr} AS hit_count",
            "MIN(_timestamp) AS first_seen",
            "MAX(_timestamp) AS last_seen",
        ]
        group_by_sql = (
            f" GROUP BY {', '.join(group_fields)}" if group_fields else ""
        )
        sql = (
            f'SELECT {", ".join(select_cols)} '
            f'FROM "{self.table}" '
            f"WHERE {where_sql}"
            f"{group_by_sql} "
            f"HAVING {agg_expr} {op} {rule.condition.count}"
        )
        return [sql]

    def convert_correlation_event_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self._build_correlation_sql(rule, "COUNT(*)")

    def convert_correlation_value_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        if rule.condition is None or not rule.condition.fieldref:
            raise SigmaConversionError(
                rule,
                rule.source,
                "value_count correlation rule requires condition.field.",
            )
        raw_field = (
            rule.condition.fieldref[0]
            if isinstance(rule.condition.fieldref, list)
            else rule.condition.fieldref
        )
        mapped = SIGMAHQ_TO_ECS_FIELDS.get(raw_field, raw_field)
        target_col = self.escape_and_quote_field(mapped)
        return self._build_correlation_sql(
            rule, f"COUNT(DISTINCT {target_col})", extra_not_null=[target_col]
        )


def _extract_attack_metadata(
    rule: SigmaRule | SigmaCorrelationRule,
) -> tuple[str | None, list[str]]:
    technique_id: str | None = None
    tactics: list[str] = []
    for tag in getattr(rule, "tags", None) or []:
        if tag.namespace.lower() != "attack":
            continue
        name = tag.name
        if _TECHNIQUE_TAG_RE.fullmatch(name):
            if technique_id is None:
                technique_id = name.upper()
        else:
            tactics.append(name.lower())
    return technique_id, tactics


def compile_collection(
    collection: SigmaCollection,
    table: str = "ecs_events",
    source_path: str | None = None,
) -> list[CompiledRule]:
    """Compile a ``SigmaCollection`` into structured ``CompiledRule`` objects."""
    backend = OpenObserveSQLBackend(table=table)
    backend.convert(collection)

    compiled: list[CompiledRule] = []
    for rule in collection.rules:
        if not getattr(rule, "_output", True):
            continue
        queries = rule.get_conversion_result() or []
        technique_id, tactics = _extract_attack_metadata(rule)
        is_corr = isinstance(rule, SigmaCorrelationRule)
        timespan_seconds = (
            rule.timespan.seconds
            if is_corr and getattr(rule, "timespan", None) is not None
            else None
        )
        group_by = (
            [SIGMAHQ_TO_ECS_FIELDS.get(f, f) for f in (rule.group_by or [])]
            if is_corr
            else []
        )
        level = rule.level.name.lower() if getattr(rule, "level", None) else "medium"
        rule_id = str(rule.id) if getattr(rule, "id", None) else rule.title
        for sql in queries:
            compiled.append(
                CompiledRule(
                    rule_id=rule_id,
                    title=rule.title,
                    level=level,
                    technique_id=technique_id,
                    tactics=tactics,
                    is_correlation=is_corr,
                    timespan_seconds=timespan_seconds,
                    sql=str(sql),
                    stream=table,
                    group_by=group_by,
                    source_path=source_path,
                )
            )
    return compiled


def compile_yaml(
    yaml_text: str,
    table: str = "ecs_events",
    source_path: str | None = None,
) -> list[CompiledRule]:
    """Compile a single- or multi-document Sigma YAML string."""
    collection = SigmaCollection.from_yaml(yaml_text)
    return compile_collection(collection, table=table, source_path=source_path)


def compile_rule_file(
    path: Path | str, table: str = "ecs_events"
) -> list[CompiledRule]:
    """Compile a Sigma YAML file into one or more ``CompiledRule`` objects."""
    p = Path(path)
    return compile_yaml(
        p.read_text(encoding="utf-8"), table=table, source_path=str(p)
    )


def compile_rules_dir(
    rules_dir: Path | str, table: str = "ecs_events"
) -> list[CompiledRule]:
    """Compile all ``*.yml`` / ``*.yaml`` files in a directory in sorted order."""
    directory = Path(rules_dir)
    files = sorted(
        p for p in directory.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    compiled: list[CompiledRule] = []
    for path in files:
        compiled.extend(compile_rule_file(path, table=table))
    return compiled


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile Sigma 2.0 rules to OpenObserve DataFusion SQL."
    )
    parser.add_argument(
        "target",
        help="Path to a Sigma YAML file or directory of rules.",
    )
    parser.add_argument(
        "--table",
        default="ecs_events",
        help="Target OpenObserve stream/table name (default: ecs_events).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit compiled rules as JSON.",
    )
    args = parser.parse_args(argv)
    target = Path(args.target)
    if target.is_dir():
        rules = compile_rules_dir(target, table=args.table)
    elif target.is_file():
        rules = compile_rule_file(target, table=args.table)
    else:
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps([asdict(r) for r in rules], indent=2))
    else:
        for r in rules:
            print(f"-- [{r.level.upper()}] {r.title} ({r.rule_id}) [{r.technique_id or 'N/A'}]")
            print(r.sql)
            print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
