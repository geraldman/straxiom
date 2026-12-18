"""Offline unit tests for STRAXIOM Phase 6 baseline evaluator (eval_baselines.py)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SCRIPT_PATH = REPO_ROOT / "eval" / "scripts" / "eval_baselines.py"
TEST_PATH = Path(__file__).resolve()


def _load_eval_baselines():
    spec = importlib.util.spec_from_file_location("eval_baselines", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


eb = _load_eval_baselines()

from ueba.model import UEBABaseline, parse_event_timestamp


@dataclass(frozen=True)
class _FakeCompiledRule:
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


def _make_case(
    *,
    case_id: str,
    label_class: str,
    trigger_event: dict,
    context_events: list[dict] | None = None,
    split: str = "dev",
    technique_id: str | None = None,
    tactic: str | None = None,
    hard_negative_type: str | None = None,
    expected_sigma_rules: list[str] | None = None,
    is_ruled_technique: bool = False,
) -> dict:
    expected_verdict = "escalate" if label_class == "attack" else "close"
    return {
        "case_id": case_id,
        "split": split,
        "label_class": label_class,
        "expected_verdict": expected_verdict,
        "technique_id": technique_id,
        "tactic": tactic,
        "hard_negative_type": hard_negative_type,
        "expected_sigma_rules": list(expected_sigma_rules or []),
        "is_ruled_technique": is_ruled_technique,
        "provenance": "live_capture",
        "parent_capture_id": f"cap-{case_id}",
        "variant_spec": None,
        "environment": {
            "host": "linux-victim-01",
            "os_release": "Ubuntu 24.04.3 LTS",
            "kernel": "6.8.0-86-generic",
            "art_commit": "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6",
        },
        "description": f"Synthetic test case {case_id}",
        "trigger_event": trigger_event,
        "context_events": (
            list(context_events) if context_events is not None else [trigger_event]
        ),
    }


class TestTimestampShifting(unittest.TestCase):
    def test_preserves_exact_relative_offsets_and_untouched_originals(self) -> None:
        raw_orig_1 = "Dec 16 10:00:00 linux-victim-01 sshd[101]: Failed password\tRAW_BYTES=1"
        raw_orig_2 = "Dec 16 10:01:30 linux-victim-01 sshd[102]: Failed password\tRAW_BYTES=2"
        raw_orig_3 = "Dec 16 10:04:00 linux-victim-01 sshd[103]: Failed password\tRAW_BYTES=3"

        ev1 = {
            "_timestamp": 1700000000_000000,
            "@timestamp": "2023-11-14T22:13:20.000000Z",
            "host_name": "linux-victim-01",
            "event_original": raw_orig_1,
            "event": {"original": raw_orig_1},
        }
        ev2 = {
            "_timestamp": 1700000090_250000,
            "@timestamp": "2023-11-14T22:14:50.250000Z",
            "host_name": "linux-victim-01",
            "event_original": raw_orig_2,
            "event": {"original": raw_orig_2},
        }
        ev3 = {
            "_timestamp": 1700000240_500000,
            "@timestamp": "2023-11-14T22:17:20.500000Z",
            "host_name": "linux-victim-01",
            "event_original": raw_orig_3,
            "event": {"original": raw_orig_3},
        }
        case = _make_case(
            case_id="v1_atk_t1110_001_001",
            label_class="attack",
            trigger_event=ev3,
            context_events=[ev1, ev2],  # trigger intentionally omitted to test inclusion
            technique_id="T1110.001",
            expected_sigma_rules=["sig_008_ssh_bruteforce"],
            is_ruled_technique=True,
        )

        base_now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
        shifted, earliest = eb.shift_case_events(case, base_now)

        self.assertEqual(len(shifted), 3)
        dts = [parse_event_timestamp(e) for e in shifted]
        self.assertTrue(all(dt is not None for dt in dts))

        # Exact relative microsecond deltas preserved
        self.assertEqual(dts[1] - dts[0], timedelta(seconds=90, microseconds=250000))
        self.assertEqual(dts[2] - dts[1], timedelta(seconds=150, microseconds=250000))
        self.assertEqual(dts[2], base_now - timedelta(seconds=10))
        self.assertEqual(earliest, dts[0])

        # All timestamps safely within OpenObserve's 5-hour ingest cutoff
        cutoff = base_now - timedelta(hours=5)
        for dt in dts:
            self.assertGreater(dt, cutoff)
            self.assertLessEqual(dt, base_now)

        # Originals, host_name untouched; _timestamp stripped; straxiom_case_id tagged
        for orig_str, ev in zip((raw_orig_1, raw_orig_2, raw_orig_3), shifted):
            self.assertEqual(ev["event_original"], orig_str)
            self.assertEqual(ev["event"]["original"], orig_str)
            self.assertEqual(ev["host_name"], "linux-victim-01")
            self.assertEqual(ev["straxiom_case_id"], "v1_atk_t1110_001_001")
            self.assertNotIn("_timestamp", ev)

        # Original input dict not mutated
        self.assertIn("_timestamp", ev1)
        self.assertNotIn("straxiom_case_id", ev1)

    def test_trigger_not_duplicated_when_already_in_context(self) -> None:
        ev = {
            "@timestamp": "2026-12-16T08:00:00Z",
            "host_name": "linux-victim-01",
            "event_original": "cron write",
        }
        case = _make_case(
            case_id="v1_atk_t1053_003_001",
            label_class="attack",
            trigger_event=dict(ev),
            context_events=[dict(ev)],
        )
        shifted, _ = eb.shift_case_events(
            case, datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
        )
        self.assertEqual(len(shifted), 1)

    def test_rejects_case_span_exceeding_max_span(self) -> None:
        ev_old = {"@timestamp": "2026-12-16T00:00:00Z", "host_name": "linux-victim-01"}
        ev_new = {"@timestamp": "2026-12-16T06:00:00Z", "host_name": "linux-victim-01"}
        case = _make_case(
            case_id="v1_bad_span",
            label_class="routine_benign",
            trigger_event=ev_new,
            context_events=[ev_old, ev_new],
        )
        with self.assertRaises(ValueError):
            eb.shift_case_events(
                case, datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
            )


class TestMannWhitneyRocAuc(unittest.TestCase):
    def test_perfect_inverse_tied_and_known_intermediate(self) -> None:
        self.assertEqual(eb.compute_roc_auc([0.9, 0.8, 0.7], [0.1, 0.2, 0.3]), 1.0)
        self.assertEqual(eb.compute_roc_auc([0.1, 0.2], [0.8, 0.9]), 0.0)
        self.assertEqual(eb.compute_roc_auc([0.5, 0.5], [0.5, 0.5]), 0.5)
        # Pairs: (0.8>0.6, 0.8>0.2, 0.4<0.6, 0.4>0.2) -> 3/4 = 0.75
        self.assertAlmostEqual(eb.compute_roc_auc([0.8, 0.4], [0.6, 0.2]), 0.75, places=6)
        # Pairs with tie: (0.8>0.5, 0.8>0.2, 0.5==0.5 -> 0.5, 0.5>0.2) -> 3.5/4 = 0.875
        self.assertAlmostEqual(eb.compute_roc_auc([0.8, 0.5], [0.5, 0.2]), 0.875, places=6)
        self.assertIsNone(eb.compute_roc_auc([], [0.1, 0.2]))
        self.assertIsNone(eb.compute_roc_auc([0.9], []))


class TestZeroContaminationUebaAndB1(unittest.TestCase):
    def _build_mini_dataset(self) -> list[dict]:
        base = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
        cases: list[dict] = []

        # 10 chronological routine_benign cases (cron -> systemd-journald / ls)
        for i in range(10):
            ts = (base + timedelta(minutes=i)).isoformat().replace("+00:00", "Z")
            ev = {
                "@timestamp": ts,
                "event_category": "process",
                "host_name": "linux-victim-01",
                "user_name": "root",
                "process_name": "cron",
                "process_parent_name": "systemd",
                "event_original": f"routine-benign-{i}",
            }
            cases.append(
                _make_case(
                    case_id=f"v1_ben_{i:03d}",
                    label_class="routine_benign",
                    trigger_event=ev,
                )
            )

        # 2 hard_negative cases using unusual admin binary (triggers UEBA rarity = 1.0)
        for i, proc in enumerate(("ansible-playbook", "dpkg-reconfigure")):
            ts = (base + timedelta(minutes=20 + i)).isoformat().replace("+00:00", "Z")
            ev = {
                "@timestamp": ts,
                "event_category": "process",
                "host_name": "linux-victim-01",
                "user_name": "root",
                "process_name": proc,
                "process_parent_name": "sshd",
                "event_original": f"hard-neg-{proc}",
            }
            cases.append(
                _make_case(
                    case_id=f"v1_hn_{i:03d}",
                    label_class="hard_negative",
                    hard_negative_type="hn_ansible_tmp_script",
                    trigger_event=ev,
                )
            )

        # 1 ruled attack (caught by B0 and UEBA)
        atk_ruled_ev = {
            "@timestamp": (base + timedelta(minutes=30)).isoformat().replace("+00:00", "Z"),
            "event_category": "process",
            "host_name": "linux-victim-01",
            "user_name": "root",
            "process_name": "evil_cron_dropper",
            "process_parent_name": "bash",
            "event_original": "attack-ruled",
        }
        cases.append(
            _make_case(
                case_id="v1_atk_ruled_001",
                label_class="attack",
                technique_id="T1053.003",
                tactic="Persistence",
                expected_sigma_rules=["sig_001_cron_persistence"],
                is_ruled_technique=True,
                trigger_event=atk_ruled_ev,
            )
        )

        # 1 unruled / novel attack (missed by B0, recovered by UEBA in B1)
        atk_unruled_ev = {
            "@timestamp": (base + timedelta(minutes=31)).isoformat().replace("+00:00", "Z"),
            "event_category": "process",
            "host_name": "linux-victim-01",
            "user_name": "root",
            "process_name": "novel_discovery_bin",
            "process_parent_name": "python3",
            "event_original": "attack-unruled",
        }
        cases.append(
            _make_case(
                case_id="v1_atk_unruled_001",
                label_class="attack",
                technique_id="T1082",
                tactic="Discovery",
                expected_sigma_rules=[],
                is_ruled_technique=False,
                trigger_event=atk_unruled_ev,
            )
        )
        return cases

    def test_zero_contamination_fit_sha256_and_b1_recovery(self) -> None:
        cases = self._build_mini_dataset()
        with tempfile.TemporaryDirectory() as tmp:
            baseline_path = Path(tmp) / "baseline_v1.json"
            dataset_path = Path(tmp) / "v1_dev.jsonl"
            output_path = Path(tmp) / "baselines_dev.json"
            manifest_path = Path(tmp) / "manifest.json"

            dataset_path.write_text(
                "\n".join(json.dumps(c) for c in cases) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            manifest_path.write_text('{"version": "1.0"}\n', encoding="utf-8", newline="\n")

            # Simulate B0 detecting ruled attack only (novel attack missed)
            case_matched = {c["case_id"]: [] for c in cases}
            case_matched["v1_atk_ruled_001"] = ["sig_001_cron_persistence"]

            baseline, ueba_metrics, b1_overall, case_results = eb.evaluate_ueba_and_b1(
                cases,
                case_matched_rules=case_matched,
                baseline_out=baseline_path,
                train_ratio=0.7,
            )

            # Exactly 7 of the 10 routine_benign events entered training; zero attacks/HN
            self.assertEqual(baseline.train_event_count, 7)
            self.assertEqual(ueba_metrics["train_event_count"], 7)
            self.assertEqual(ueba_metrics["test_benign_event_count"], 3)
            self.assertEqual(ueba_metrics["routine_benign_train_case_count"], 7)
            self.assertEqual(ueba_metrics["routine_benign_test_case_count"], 3)
            self.assertNotIn("evil_cron_dropper", baseline.host_processes.get("linux-victim-01", {}))
            self.assertNotIn("novel_discovery_bin", baseline.host_processes.get("linux-victim-01", {}))
            self.assertNotIn("ansible-playbook", baseline.host_processes.get("linux-victim-01", {}))
            self.assertLessEqual(
                ueba_metrics["train_time_range_utc"][1],
                ueba_metrics["test_time_range_utc"][0],
            )

            # Persisted baseline reloads with matching SHA-256
            reloaded = UEBABaseline.load(baseline_path)
            self.assertEqual(reloaded.compute_sha256(), baseline.compute_sha256())
            raw_saved = json.loads(baseline_path.read_text(encoding="utf-8"))
            self.assertEqual(raw_saved["baseline_sha256"], reloaded.compute_sha256())

            # Clean benign test slice stays quiet (rarity = 0.0), attacks & HN spike (1.0)
            dist = ueba_metrics["distributions"]
            self.assertEqual(dist["routine_benign_test"]["anomaly_rate_at_0_70"], 0.0)
            self.assertEqual(dist["attack_unruled"]["anomaly_rate_at_0_70"], 1.0)
            self.assertEqual(dist["hard_negative"]["anomaly_rate_at_0_70"], 1.0)
            self.assertEqual(ueba_metrics["roc_auc"]["attack_all_vs_routine_benign_test"], 1.0)
            self.assertEqual(ueba_metrics["roc_auc"]["attack_unruled_vs_routine_benign_test"], 1.0)

            # B0 vs B1: novel attack recovered (0% -> 100%), HN floods L2 (0% -> 100%)
            self.assertEqual(b1_overall["attack_ruled"]["b0_rate"], 1.0)
            self.assertEqual(b1_overall["attack_ruled"]["b1_rate"], 1.0)
            self.assertEqual(b1_overall["attack_unruled"]["b0_rate"], 0.0)
            self.assertEqual(b1_overall["attack_unruled"]["b1_rate"], 1.0)
            self.assertEqual(b1_overall["hard_negative"]["b0_rate"], 0.0)
            self.assertEqual(b1_overall["hard_negative"]["b1_rate"], 1.0)
            self.assertEqual(b1_overall["routine_benign"]["b1_rate"], 0.0)
            self.assertEqual(len(case_results), len(cases))

            # Verify --offline-ueba-only CLI end-to-end and output JSON provenance + LF
            stdout_buf = io.StringIO()
            with mock.patch("sys.stdout", stdout_buf):
                rc = eb.main(
                    [
                        "--dataset",
                        str(dataset_path),
                        "--manifest",
                        str(manifest_path),
                        "--baseline-in",
                        str(baseline_path),
                        "--output-json",
                        str(output_path),
                        "--offline-ueba-only",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("B0 vs B1", stdout_buf.getvalue())
            raw_out = output_path.read_bytes()
            self.assertNotIn(b"\r", raw_out)
            parsed = json.loads(raw_out.decode("utf-8"))
            self.assertEqual(parsed["mode"], "offline_ueba_only")
            self.assertEqual(parsed["split"], "dev")
            self.assertEqual(parsed["baseline_sha256"], reloaded.compute_sha256())
            self.assertIsNotNone(parsed["dataset_sha256"])
            self.assertIsNotNone(parsed["dataset_manifest_sha256"])
            self.assertIsNone(parsed["b0_per_rule"])
            # Under --baseline-in, all 10 routine_benign cases are clean test cases
            self.assertEqual(parsed["ueba_metrics"]["routine_benign_test_case_count"], 10)


class TestMockedOpenObserveB0(unittest.TestCase):
    def test_single_event_and_correlation_rules_with_shared_ip_disambiguation(self) -> None:
        base = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
        t0 = base.isoformat().replace("+00:00", "Z")

        # Case 1: Attack matching sig_001 (TP for sig_001)
        c_atk_cron_tp = _make_case(
            case_id="v1_atk_cron_tp",
            label_class="attack",
            technique_id="T1053.003",
            expected_sigma_rules=["sig_001_cron_persistence"],
            is_ruled_technique=True,
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "sysmon.linux",
                "event_code": "11",
                "file_path": "/etc/cron.d/evil",
                "process_executable": "/usr/bin/bash",
            },
        )
        # Case 2: Attack expected to match sig_001 but missed (FN for sig_001)
        c_atk_cron_fn = _make_case(
            case_id="v1_atk_cron_fn",
            label_class="attack",
            technique_id="T1053.003",
            expected_sigma_rules=["sig_001_cron_persistence"],
            is_ruled_technique=True,
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "sysmon.linux",
                "event_code": "11",
                "file_path": "/tmp/missed_cron",
                "process_executable": "/usr/bin/bash",
            },
        )
        # Case 3: Attack matching correlation rule sig_008 (5 SSH failures from 192.168.100.10)
        ssh_fail_evs = [
            {
                "@timestamp": (base + timedelta(seconds=i * 5)).isoformat().replace("+00:00", "Z"),
                "host_name": "linux-victim-01",
                "event_dataset": "wazuh.alerts",
                "event_category": "authentication",
                "event_action": "ssh_login",
                "event_outcome": "failure",
                "source_ip": "192.168.100.10",
            }
            for i in range(5)
        ]
        c_atk_ssh = _make_case(
            case_id="v1_atk_ssh_001",
            label_class="attack",
            technique_id="T1110.001",
            expected_sigma_rules=["sig_008_ssh_bruteforce"],
            is_ruled_technique=True,
            trigger_event=ssh_fail_evs[-1],
            context_events=ssh_fail_evs,
        )
        # Case 4: Unruled attack (no expected Sigma rule)
        c_atk_unruled = _make_case(
            case_id="v1_atk_unruled_001",
            label_class="attack",
            technique_id="T1082",
            expected_sigma_rules=[],
            is_ruled_technique=False,
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "sysmon.linux",
                "event_code": "1",
                "process_executable": "/usr/bin/uname",
            },
        )
        # Case 5: Routine benign sharing source_ip 192.168.100.10 (1 SSH failure only -> must NOT FP on sig_008!)
        c_ben_shared_ip = _make_case(
            case_id="v1_ben_shared_ip",
            label_class="routine_benign",
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "wazuh.alerts",
                "event_category": "authentication",
                "event_action": "ssh_login",
                "event_outcome": "failure",
                "source_ip": "192.168.100.10",
            },
        )
        # Case 6: Routine benign clean (TN for both)
        c_ben_clean = _make_case(
            case_id="v1_ben_clean",
            label_class="routine_benign",
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "sysmon.linux",
                "event_code": "1",
                "process_executable": "/usr/bin/ls",
            },
        )
        # Case 7: Hard negative that triggers FP on sig_001
        c_hn_fp = _make_case(
            case_id="v1_hn_cron_fp",
            label_class="hard_negative",
            hard_negative_type="hn_pkg_maintenance",
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "sysmon.linux",
                "event_code": "11",
                "file_path": "/etc/cron.d/ansible-job",
                "process_executable": "/usr/bin/python3",
            },
        )
        # Case 8: Hard negative that stays clean (TN for both)
        c_hn_tn = _make_case(
            case_id="v1_hn_clean",
            label_class="hard_negative",
            hard_negative_type="hn_sudo_validation",
            trigger_event={
                "@timestamp": t0,
                "host_name": "linux-victim-01",
                "event_dataset": "sysmon.linux",
                "event_code": "1",
                "process_executable": "/usr/sbin/visudo",
            },
        )

        cases = [
            c_atk_cron_tp,
            c_atk_cron_fn,
            c_atk_ssh,
            c_atk_unruled,
            c_ben_shared_ip,
            c_ben_clean,
            c_hn_fp,
            c_hn_tn,
        ]

        ingested: list[dict] = []
        deleted_streams: list[str] = []
        executed_sqls: list[str] = []

        def fake_compile(rule_path: Path | str, table: str) -> list[_FakeCompiledRule]:
            stem = Path(rule_path).stem
            if stem == "sig_001_cron_persistence":
                return [
                    _FakeCompiledRule(
                        rule_id="001",
                        title="Cron",
                        level="high",
                        technique_id="T1053.003",
                        tactics=["persistence"],
                        is_correlation=False,
                        timespan_seconds=None,
                        sql=f'SELECT * FROM "{table}" WHERE file_path LIKE \'/etc/cron%\'',
                        stream=table,
                    )
                ]
            return [
                _FakeCompiledRule(
                    rule_id="008",
                    title="SSH Brute Force",
                    level="high",
                    technique_id="T1110.001",
                    tactics=["credential_access"],
                    is_correlation=True,
                    timespan_seconds=300,
                    sql=(
                        f'SELECT source_ip, COUNT(*) AS hit_count FROM "{table}" '
                        "WHERE event_action = 'ssh_login' AND event_outcome = 'failure' "
                        "GROUP BY source_ip HAVING COUNT(*) >= 5"
                    ),
                    stream=table,
                    group_by=["source_ip"],
                )
            ]

        def fake_ingest(*, records, **kwargs):
            ingested.extend(records)
            return {"code": 200, "status": [{"successful": len(records), "failed": 0}]}

        def fake_search(*, sql: str, **kwargs):
            executed_sqls.append(sql)
            if sql.startswith("SELECT COUNT(*) AS cnt"):
                return [{"cnt": len(ingested)}]
            if "file_path LIKE '/etc/cron%'" in sql:
                return [
                    r for r in ingested if str(r.get("file_path", "")).startswith("/etc/cron")
                ]
            if "GROUP BY straxiom_case_id, source_ip" in sql:
                counts: dict[tuple[str, str], int] = {}
                for r in ingested:
                    if r.get("event_action") == "ssh_login" and r.get("event_outcome") == "failure":
                        key = (str(r["straxiom_case_id"]), str(r.get("source_ip", "")))
                        counts[key] = counts.get(key, 0) + 1
                return [
                    {"straxiom_case_id": cid, "source_ip": ip, "hit_count": cnt}
                    for (cid, ip), cnt in counts.items()
                    if cnt >= 5
                ]
            if "GROUP BY source_ip" in sql:
                counts_ip: dict[str, int] = {}
                for r in ingested:
                    if r.get("event_action") == "ssh_login" and r.get("event_outcome") == "failure":
                        ip = str(r.get("source_ip", ""))
                        counts_ip[ip] = counts_ip.get(ip, 0) + 1
                return [
                    {"source_ip": ip, "hit_count": cnt}
                    for ip, cnt in counts_ip.items()
                    if cnt >= 5
                ]
            return []

        def fake_delete(*, stream: str, **kwargs):
            deleted_streams.append(stream)
            return {"code": 200}

        with tempfile.TemporaryDirectory() as tmp:
            rules_dir = Path(tmp) / "rules"
            rules_dir.mkdir()
            (rules_dir / "sig_001_cron_persistence.yml").write_text("title: cron\n", encoding="utf-8")
            (rules_dir / "sig_008_ssh_bruteforce.yml").write_text("title: ssh\n", encoding="utf-8")

            per_rule, b0_overall, matched = eb.evaluate_b0(
                cases,
                openobserve_url="http://127.0.0.1:5080",
                org="default",
                stream="ecs_events_eval_test",
                rules_dir=rules_dir,
                search_user="root@example.local",
                search_password="pw",
                ingest_token="tok",
                compile_rule_fn=fake_compile,
                ingest_fn=fake_ingest,
                search_fn=fake_search,
                delete_stream_fn=fake_delete,
                sleep_fn=lambda _: None,
            )

        # Temporary stream cleaned up in finally
        self.assertEqual(deleted_streams, ["ecs_events_eval_test"])
        # Shared-IP disambiguation query was invoked for sig_008
        self.assertTrue(any("GROUP BY straxiom_case_id, source_ip" in s for s in executed_sqls))

        by_rule = {m["rule_name"]: m for m in per_rule}

        # sig_001: TP=1 (c_atk_cron_tp), FN=1 (c_atk_cron_fn), FP=1 (c_hn_fp), TN=3
        r1 = by_rule["sig_001_cron_persistence"]
        self.assertEqual((r1["tp"], r1["fp"], r1["fn"], r1["tn"]), (1, 1, 1, 3))
        self.assertAlmostEqual(r1["precision"], 0.5, places=6)
        self.assertAlmostEqual(r1["recall"], 0.5, places=6)
        self.assertAlmostEqual(r1["f1"], 0.5, places=6)
        self.assertAlmostEqual(r1["fpr_all"], 0.25, places=6)
        self.assertAlmostEqual(r1["fpr_routine_benign"], 0.0, places=6)
        self.assertAlmostEqual(r1["fpr_hard_negative"], 0.5, places=6)

        # sig_008: TP=1 (c_atk_ssh), FN=0, FP=0 (shared-IP benign NOT falsely blamed!), TN=4
        r8 = by_rule["sig_008_ssh_bruteforce"]
        self.assertEqual((r8["tp"], r8["fp"], r8["fn"], r8["tn"]), (1, 0, 0, 4))
        self.assertAlmostEqual(r8["precision"], 1.0, places=6)
        self.assertAlmostEqual(r8["recall"], 1.0, places=6)
        self.assertAlmostEqual(r8["f1"], 1.0, places=6)
        self.assertAlmostEqual(r8["fpr_all"], 0.0, places=6)

        # Overall B0 case-level: 2/4 attacks detected (2/3 ruled, 0/1 unruled), 1/4 benign+HN alerted
        cl = b0_overall["case_level"]
        self.assertEqual((cl["tp"], cl["fp"], cl["fn"], cl["tn"]), (2, 1, 2, 3))
        self.assertAlmostEqual(cl["attack_ruled"]["detection_rate"], 2 / 3, places=5)
        self.assertAlmostEqual(cl["attack_unruled"]["detection_rate"], 0.0, places=6)
        self.assertAlmostEqual(cl["routine_benign"]["alert_rate"], 0.0, places=6)
        self.assertAlmostEqual(cl["hard_negative"]["alert_rate"], 0.5, places=6)
        self.assertEqual(matched["v1_ben_shared_ip"], [])

        # Markdown formatting smoke check
        md = eb.format_b0_per_rule_markdown(per_rule, b0_overall)
        self.assertIn("sig_001_cron_persistence", md)
        self.assertIn("sig_008_ssh_bruteforce", md)

    def test_cli_requires_credentials_unless_offline_mode(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch("sys.stderr", stderr_buf):
                rc = eb.main(["--dataset", "nonexistent.jsonl"])
        self.assertEqual(rc, 2)
        self.assertIn("ZO_ROOT_USER_EMAIL", stderr_buf.getvalue())


class TestFileHygiene(unittest.TestCase):
    def test_pure_lf_line_endings(self) -> None:
        for path in (SCRIPT_PATH, TEST_PATH):
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{path.name} must use pure LF line endings")
            self.assertNotIn(b"\r", raw, f"{path.name} must not contain CR bytes")


if __name__ == "__main__":
    unittest.main()
