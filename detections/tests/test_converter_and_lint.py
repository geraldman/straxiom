"""Offline unit tests for STRAXIOM Phase 5 Sigma converter, linter, and runner."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from detections.converter import (
    CompiledRule,
    OpenObserveSQLBackend,
    compile_rules_dir,
    compile_yaml,
)
from detections.lint import lint_all, lint_rule_file
from detections.runner import build_alert_record, compute_alert_id

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "detections" / "rules"
FIXTURES_DIR = REPO_ROOT / "detections" / "fixtures"


class TestOpenObserveSQLConverter(unittest.TestCase):
    def test_case_insensitive_wildcards_and_escaping(self) -> None:
        rule = r"""
title: Wildcard Escaping Test
id: 10000000-0000-4000-8000-000000000001
status: experimental
level: medium
logsource:
    category: file_event
    product: linux
detection:
    sel:
        TargetFilename|contains: "foo_bar%baz\\qux's"
        Image|startswith: /usr/bin/
        User|endswith: _admin
    condition: sel
"""
        compiled = compile_yaml(rule)
        self.assertEqual(len(compiled), 1)
        sql = compiled[0].sql
        self.assertIn("file_path ILIKE '%foo\\_bar\\%baz\\\\qux''s%' ESCAPE '\\'", sql)
        self.assertIn("process_executable ILIKE '/usr/bin/%' ESCAPE '\\'", sql)
        self.assertIn("user_name ILIKE '%\\_admin' ESCAPE '\\'", sql)

    def test_cased_modifier_uses_like_and_exact_equals(self) -> None:
        rule = """
title: Case Sensitive Test
id: 10000000-0000-4000-8000-000000000002
status: experimental
level: low
logsource:
    product: linux
detection:
    sel:
        process_command_line|contains|cased: Secret_Token
        user_name|cased: RootUser
    condition: sel
"""
        sql = compile_yaml(rule)[0].sql
        self.assertIn("process_command_line LIKE '%Secret\\_Token%' ESCAPE '\\'", sql)
        self.assertNotIn("process_command_line ILIKE", sql)
        self.assertIn("user_name = 'RootUser'", sql)

    def test_exact_types_and_null_handling(self) -> None:
        rule = """
title: Null And Exact Types Test
id: 10000000-0000-4000-8000-000000000003
status: experimental
level: low
logsource:
    product: linux
detection:
    sel:
        event_dataset: "o'malley"
        destination_port: 4444
        process_parent_executable: null
    condition: sel
"""
        sql = compile_yaml(rule)[0].sql
        self.assertIn("event_dataset = 'o''malley'", sql)
        self.assertIn("destination_port = 4444", sql)
        self.assertIn("process_parent_executable IS NULL", sql)
        self.assertNotIn("nvl2", sql.lower())

    def test_regex_with_single_quotes_and_flags(self) -> None:
        rule = """
title: Regex Quote Test
id: 10000000-0000-4000-8000-000000000004
status: experimental
level: high
logsource:
    product: linux
detection:
    sel_i:
        process_command_line|re|i: "python3 -c 'import socket'"
    sel_cs:
        process_name|re: "^BaSh$"
    condition: sel_i and sel_cs
"""
        sql = compile_yaml(rule)[0].sql
        self.assertIn(
            "regexp_like(process_command_line, 'python3 -c ''import socket''', 'i')",
            sql,
        )
        self.assertIn("regexp_like(process_name, '^BaSh$')", sql)

    def test_and_not_and_sigmahq_pipeline_translation(self) -> None:
        sigmahq_rule = """
title: Unmodified SigmaHQ Style Process Creation Rule
id: 10000000-0000-4000-8000-000000000005
status: experimental
level: high
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: /bash
        ParentImage|endswith: /sshd
        CommandLine|contains: /dev/tcp/
        User: vagrant
    filter:
        CommandLine|contains: localhost
    condition: selection and not filter
"""
        compiled = compile_yaml(sigmahq_rule, table="ecs_events_ci")
        self.assertEqual(len(compiled), 1)
        cr = compiled[0]
        self.assertEqual(cr.stream, "ecs_events_ci")
        self.assertEqual(cr.technique_id, "T1059.004")
        self.assertEqual(cr.tactics, ["execution"])
        self.assertFalse(cr.is_correlation)
        self.assertTrue(cr.sql.startswith('SELECT * FROM "ecs_events_ci" WHERE '))
        self.assertIn("event_dataset = 'sysmon.linux'", cr.sql)
        self.assertIn("event_code = '1'", cr.sql)
        self.assertIn("process_executable ILIKE '%/bash' ESCAPE '\\'", cr.sql)
        self.assertIn("process_parent_executable ILIKE '%/sshd' ESCAPE '\\'", cr.sql)
        self.assertIn("process_command_line ILIKE '%/dev/tcp/%' ESCAPE '\\'", cr.sql)
        self.assertIn("user_name = 'vagrant'", cr.sql)
        self.assertIn("AND (NOT process_command_line ILIKE '%localhost%' ESCAPE '\\')", cr.sql)

    def test_correlation_event_count_and_value_count(self) -> None:
        event_count_yaml = """
title: Base Auth Fail
id: 10000000-0000-4000-8000-000000000010
name: base_auth_fail
logsource:
    product: linux
detection:
    sel:
        event_dataset: wazuh.alerts
        event_outcome: failure
    condition: sel
---
title: Event Count Correlation
id: 10000000-0000-4000-8000-000000000011
level: high
tags:
    - attack.credential_access
    - attack.t1110.001
correlation:
    type: event_count
    rules:
        - base_auth_fail
    group-by:
        - SourceIp
    timespan: 5m
    condition:
        gte: 5
"""
        compiled = compile_yaml(event_count_yaml, table="ecs_events_ci")
        self.assertEqual(len(compiled), 1)
        cr = compiled[0]
        self.assertTrue(cr.is_correlation)
        self.assertEqual(cr.timespan_seconds, 300)
        self.assertEqual(cr.group_by, ["source_ip"])
        self.assertEqual(
            cr.sql,
            'SELECT source_ip, COUNT(*) AS hit_count, MIN(_timestamp) AS first_seen, '
            'MAX(_timestamp) AS last_seen FROM "ecs_events_ci" '
            "WHERE (event_dataset = 'wazuh.alerts' AND event_outcome = 'failure') "
            "AND source_ip IS NOT NULL GROUP BY source_ip HAVING COUNT(*) >= 5",
        )

        value_count_yaml = """
title: Base Auth Fail VC
id: 10000000-0000-4000-8000-000000000012
name: base_auth_fail_vc
logsource:
    product: linux
detection:
    sel:
        event_dataset: wazuh.alerts
        event_outcome: failure
    condition: sel
---
title: Password Spray Value Count
id: 10000000-0000-4000-8000-000000000013
level: high
tags:
    - attack.credential_access
    - attack.t1110.003
correlation:
    type: value_count
    rules:
        - base_auth_fail_vc
    group-by:
        - source_ip
    timespan: 10m
    condition:
        gte: 4
        field: User
"""
        vc = compile_yaml(value_count_yaml)[0]
        self.assertTrue(vc.is_correlation)
        self.assertEqual(vc.timespan_seconds, 600)
        self.assertIn("COUNT(DISTINCT user_name) AS hit_count", vc.sql)
        self.assertIn("source_ip IS NOT NULL AND user_name IS NOT NULL", vc.sql)
        self.assertIn("HAVING COUNT(DISTINCT user_name) >= 4", vc.sql)

    def test_invalid_table_name_rejected(self) -> None:
        with self.assertRaises(ValueError):
            OpenObserveSQLBackend(table="ecs_events; DROP TABLE x")


class TestProductionRulesAndLint(unittest.TestCase):
    def test_all_ten_rules_compile_and_lint_clean(self) -> None:
        compiled = compile_rules_dir(RULES_DIR)
        self.assertEqual(len(compiled), 10)
        tactics = {t for rule in compiled for t in rule.tactics}
        self.assertGreaterEqual(len(tactics), 5)

        count, errors = lint_all(RULES_DIR, FIXTURES_DIR)
        self.assertEqual(count, 10)
        self.assertEqual(errors, [], f"Unexpected lint errors: {errors}")

    def test_lint_rejects_unknown_column(self) -> None:
        bad_rule = """
title: Bad Column Rule
id: 10000000-0000-4000-8000-000000000099
status: experimental
level: low
references:
    - https://example.com
tags:
    - attack.execution
    - attack.t1059
falsepositives:
    - None
logsource:
    product: linux
detection:
    sel:
        not_a_real_ecs_column: evil
    condition: sel
"""
        with tempfile.TemporaryDirectory() as tmp:
            rule_path = Path(tmp) / "bad_rule.yml"
            rule_path.write_text(bad_rule, encoding="utf-8")
            errs = lint_rule_file(rule_path, Path(tmp))
            self.assertTrue(any("unknown ecs_events column" in e for e in errs))
            self.assertTrue(any("missing fixture file" in e for e in errs))


class TestRunnerAlertFormatting(unittest.TestCase):
    def test_regular_alert_deterministic_id_and_fields(self) -> None:
        rule = CompiledRule(
            rule_id="8a4e3d90-7c1b-4e6a-9d2f-000000000001",
            title="Linux Cron Job Persistence via File Creation",
            level="high",
            technique_id="T1053.003",
            tactics=["persistence"],
            is_correlation=False,
            timespan_seconds=None,
            sql='SELECT * FROM "ecs_events" WHERE event_code = \'11\'',
            stream="ecs_events",
        )
        hit = {
            "_timestamp": 1734190000000000,
            "host_name": "victim-linux",
            "user_name": "root",
            "event_code": "11",
            "process_pid": 1234,
            "file_path": "/etc/cron.d/persist",
            "event_original": "<Event>raw</Event>",
        }
        now = datetime(2026, 12, 14, 15, 0, 0, tzinfo=timezone.utc)
        alert1 = build_alert_record(rule, hit, detected_at=now)
        alert2 = build_alert_record(rule, hit, detected_at=now)
        self.assertEqual(alert1["alert_id"], alert2["alert_id"])
        self.assertEqual(alert1["@timestamp"], "2026-12-14T15:00:00Z")
        self.assertEqual(alert1["event_timestamp"], "2024-12-14T15:26:40Z")
        self.assertTrue(alert1["alert_id"].startswith("alrt_"))
        self.assertEqual(len(alert1["alert_id"]), 29)
        self.assertEqual(alert1["rule_id"], rule.rule_id)
        self.assertEqual(alert1["severity"], "high")
        self.assertEqual(alert1["technique_id"], "T1053.003")
        self.assertEqual(alert1["host_name"], "victim-linux")
        self.assertEqual(alert1["matched_count"], 1)
        self.assertEqual(alert1["event_original"], "<Event>raw</Event>")
        self.assertEqual(alert1["matched_event"], hit)

    def test_correlation_alert_id_and_count(self) -> None:
        rule = CompiledRule(
            rule_id="8a4e3d90-7c1b-4e6a-9d2f-000000000008",
            title="SSH Brute Force Login Failures",
            level="high",
            technique_id="T1110.001",
            tactics=["credential_access"],
            is_correlation=True,
            timespan_seconds=300,
            sql='SELECT source_ip, COUNT(*) AS hit_count FROM "ecs_events" GROUP BY source_ip HAVING COUNT(*) >= 5',
            stream="ecs_events",
            group_by=["source_ip"],
        )
        hit = {
            "source_ip": "192.168.100.99",
            "hit_count": 7,
            "first_seen": 1734190000000000,
            "last_seen": 1734190060000000,
        }
        alert = build_alert_record(rule, hit)
        self.assertEqual(alert["alert_id"], compute_alert_id(rule, hit))
        self.assertEqual(alert["source_ip"], "192.168.100.99")
        self.assertEqual(alert["matched_count"], 7)
        self.assertTrue(alert["@timestamp"].endswith("Z"))


if __name__ == "__main__":
    unittest.main()
