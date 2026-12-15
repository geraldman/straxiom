"""Unit tests for STRAXIOM Phase 5 UEBA v1 (ueba.model & ueba.lookup)."""

from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

from ueba import (
    DEFAULT_ANOMALY_THRESHOLD,
    SCHEMA_VERSION,
    UEBABaseline,
    score_ecs_event,
    time_split_events,
    ueba_lookup,
)
from ueba.model import main as cli_main
from ueba.model import parse_event_timestamp

HOST = "victim-linux"
USER = "ubuntu"
BASTION_IP = "192.168.100.10"

NORMAL_PROCESSES = [
    "bash",
    "sh",
    "ls",
    "grep",
    "awk",
    "sed",
    "cat",
    "ps",
    "top",
    "curl",
    "systemd",
    "sshd",
    "cron",
    "python3",
    "apt",
    "dpkg",
    "journalctl",
    "tar",
    "gzip",
    "find",
]

NORMAL_PARENT_CHILD = [
    ("systemd", "sshd"),
    ("systemd", "cron"),
    ("sshd", "bash"),
    ("bash", "ls"),
    ("bash", "grep"),
    ("bash", "awk"),
    ("bash", "sed"),
    ("bash", "cat"),
    ("bash", "ps"),
    ("bash", "top"),
    ("bash", "curl"),
    ("bash", "python3"),
    ("bash", "find"),
    ("cron", "sh"),
    ("sh", "tar"),
    ("sh", "gzip"),
    ("systemd", "apt"),
    ("apt", "dpkg"),
    ("systemd", "journalctl"),
    ("systemd", "systemd"),
]


def _build_benign_events() -> list[dict]:
    """Generate a deterministic benign corpus for a diverse Linux host."""
    events: list[dict] = []
    base_time = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)
    offset_sec = 0

    # 20 normal processes + 20 normal parent-child pairs, each seen 10 times (200 events)
    for round_idx in range(10):
        for parent, child in NORMAL_PARENT_CHILD:
            ts = base_time + timedelta(seconds=offset_sec)
            offset_sec += 15
            events.append(
                {
                    "@timestamp": ts.isoformat().replace("+00:00", "Z"),
                    "event": {"category": "process", "action": "process_started"},
                    "host": {"name": HOST},
                    "user": {"name": USER},
                    "process": {
                        "name": child,
                        "executable": f"/usr/bin/{child}",
                        "parent": {
                            "name": parent,
                            "executable": f"/usr/bin/{parent}",
                        },
                    },
                }
            )

    # Normal business-hour SSH logins (09:00..17:00 UTC), 10 per hour (90 events)
    for hour in range(9, 18):
        for idx in range(10):
            ts = datetime(2026, 12, 10 + (idx % 3), hour, idx * 5, 0, tzinfo=timezone.utc)
            events.append(
                {
                    "_timestamp": int(ts.timestamp() * 1_000_000),
                    "event_category": "authentication",
                    "event_action": "ssh_login",
                    "host_name": HOST,
                    "user_name": USER,
                    "source_ip": BASTION_IP,
                }
            )

    return events


class TestUEBAV1(unittest.TestCase):
    def setUp(self) -> None:
        self.benign_events = _build_benign_events()
        self.baseline = UEBABaseline.fit(self.benign_events)

    def test_diverse_benign_host_scores_zero(self) -> None:
        """All 20 normal processes, normal pairs, normal hours, and normal IP score 0.0."""
        for proc in NORMAL_PROCESSES:
            res = ueba_lookup(self.baseline, host_name=HOST, user_name=USER, process_name=proc)
            self.assertFalse(res["cold_start"])
            self.assertEqual(res["rarity_score"], 0.0)
            self.assertFalse(res["is_anomalous"])
            self.assertEqual(res["feature_scores"], {"process_name": 0.0})
            self.assertEqual(res["reasons"], [])

        full_normal = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            process_name="ls",
            process_parent_name="bash",
            source_ip=BASTION_IP,
            login_hour_utc=10,
        )
        self.assertFalse(full_normal["cold_start"])
        self.assertEqual(full_normal["rarity_score"], 0.0)
        self.assertFalse(full_normal["is_anomalous"])
        self.assertEqual(
            full_normal["feature_scores"],
            {
                "login_hour": 0.0,
                "source_ip": 0.0,
                "process_name": 0.0,
                "parent_child": 0.0,
            },
        )
        self.assertEqual(full_normal["baseline_events"], len(self.benign_events))

    def test_relative_rarity_math_for_rare_but_seen_values(self) -> None:
        """Rare-but-seen processes score proportionally below typical frequency."""
        events = list(self.benign_events)
        # Add 1 occurrence of 'tcpdump' and 3 occurrences of 'strace'
        ts = "2026-12-13T11:00:00Z"
        events.append(
            {
                "@timestamp": ts,
                "event_category": "process",
                "host_name": HOST,
                "user_name": USER,
                "process_name": "tcpdump",
            }
        )
        for _ in range(3):
            events.append(
                {
                    "@timestamp": ts,
                    "event_category": "process",
                    "host_name": HOST,
                    "user_name": USER,
                    "process_name": "strace",
                }
            )
        model = UEBABaseline.fit(events)

        res_rare = ueba_lookup(model, host_name=HOST, user_name=USER, process_name="tcpdump")
        res_uncommon = ueba_lookup(model, host_name=HOST, user_name=USER, process_name="strace")
        res_normal = ueba_lookup(model, host_name=HOST, user_name=USER, process_name="ls")

        self.assertEqual(res_normal["rarity_score"], 0.0)
        self.assertGreater(res_rare["rarity_score"], res_uncommon["rarity_score"])
        self.assertGreaterEqual(res_rare["rarity_score"], 0.85)
        self.assertTrue(res_rare["is_anomalous"])
        self.assertTrue(any("1/204" in r for r in res_rare["reasons"]))

    def test_unseen_single_anomalies_each_flag_with_count_backed_reasons(self) -> None:
        """Unseen process, parent-child pair, login hour, and source IP each score >= 0.70."""
        # 1. Unseen process: ncat
        res_proc = ueba_lookup(self.baseline, host_name=HOST, user_name=USER, process_name="ncat")
        self.assertTrue(res_proc["is_anomalous"])
        self.assertGreaterEqual(res_proc["rarity_score"], DEFAULT_ANOMALY_THRESHOLD)
        self.assertEqual(res_proc["feature_scores"]["process_name"], 1.0)
        self.assertTrue(any("ncat" in r and "0/200" in r for r in res_proc["reasons"]))

        # 2. Unseen parent-child pair: sshd -> curl (even though curl itself is normal)
        res_pc = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            process_name="curl",
            process_parent_name="sshd",
        )
        self.assertTrue(res_pc["is_anomalous"])
        self.assertGreaterEqual(res_pc["rarity_score"], DEFAULT_ANOMALY_THRESHOLD)
        self.assertEqual(res_pc["feature_scores"]["process_name"], 0.0)
        self.assertEqual(res_pc["feature_scores"]["parent_child"], 1.0)
        self.assertTrue(any("sshd -> curl" in r and "0/200" in r for r in res_pc["reasons"]))

        # 3. Unusual UTC login hour: 03:00
        res_hour = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            login_hour_utc=3,
        )
        self.assertTrue(res_hour["is_anomalous"])
        self.assertGreaterEqual(res_hour["rarity_score"], DEFAULT_ANOMALY_THRESHOLD)
        self.assertEqual(res_hour["feature_scores"]["login_hour"], 1.0)
        self.assertTrue(any("03:00 UTC" in r and "0/90" in r for r in res_hour["reasons"]))

        # 4. Unseen source IP
        res_ip = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            source_ip="10.99.99.99",
        )
        self.assertTrue(res_ip["is_anomalous"])
        self.assertGreaterEqual(res_ip["rarity_score"], DEFAULT_ANOMALY_THRESHOLD)
        self.assertEqual(res_ip["feature_scores"]["source_ip"], 1.0)
        self.assertTrue(any("10.99.99.99" in r and "0/90" in r for r in res_ip["reasons"]))

    def test_multi_signal_anomaly_scores_higher_than_single_signal(self) -> None:
        """Multiple anomalous features push the combined rarity score above a single anomaly."""
        single_signal = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            process_name="curl",
            process_parent_name="sshd",  # anomalous
            source_ip=BASTION_IP,        # normal
            login_hour_utc=10,           # normal
        )
        double_signal = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            process_name="ncat",         # anomalous
            process_parent_name="sshd",  # anomalous
            source_ip=BASTION_IP,        # normal
            login_hour_utc=10,           # normal
        )
        all_anomalous = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name=USER,
            process_name="ncat",         # anomalous
            process_parent_name="sshd",  # anomalous
            source_ip="10.99.99.99",     # anomalous
            login_hour_utc=3,            # anomalous
        )

        self.assertTrue(single_signal["is_anomalous"])
        self.assertGreater(double_signal["rarity_score"], single_signal["rarity_score"])
        self.assertGreater(all_anomalous["rarity_score"], double_signal["rarity_score"])
        self.assertEqual(all_anomalous["rarity_score"], 1.0)

    def test_serialization_roundtrip_and_integrity(self) -> None:
        """save -> load preserves metadata, LF line endings, hash integrity, and identical scores."""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "baseline.json"
            self.baseline.save(out_path)

            raw_bytes = out_path.read_bytes()
            self.assertNotIn(b"\r\n", raw_bytes)

            raw_json = json.loads(raw_bytes.decode("utf-8"))
            self.assertEqual(raw_json["schema_version"], SCHEMA_VERSION)
            self.assertEqual(raw_json["train_event_count"], len(self.benign_events))
            self.assertIsNotNone(raw_json["trained_at_utc"])
            self.assertEqual(len(raw_json["time_range_utc"]), 2)
            self.assertIsNotNone(raw_json["time_range_utc"][0])
            self.assertIsNotNone(raw_json["time_range_utc"][1])
            self.assertEqual(len(raw_json["baseline_sha256"]), 64)

            loaded = UEBABaseline.load(out_path)
            self.assertEqual(loaded.compute_sha256(), self.baseline.compute_sha256())

            query = dict(
                host_name=HOST,
                user_name=USER,
                process_name="ncat",
                process_parent_name="sshd",
                source_ip="10.99.99.99",
                login_hour_utc=3,
            )
            self.assertEqual(
                ueba_lookup(self.baseline, **query),
                ueba_lookup(loaded, **query),
            )

            # Tampered baseline must fail SHA-256 verification
            raw_json["profiles"]["host_event_counts"][HOST] = 999999
            with self.assertRaises(ValueError):
                UEBABaseline.from_dict(raw_json)

    def test_time_split_events_chronological_order_zero_leakage(self) -> None:
        """time_split_events strictly orders train <= test even on shuffled mixed timestamps."""
        shuffled = list(reversed(self.benign_events))
        train, test = time_split_events(shuffled, train_ratio=0.7)

        self.assertEqual(len(train) + len(test), len(self.benign_events))
        self.assertEqual(len(train), int(len(self.benign_events) * 0.7))

        train_ts = [parse_event_timestamp(e) for e in train]
        test_ts = [parse_event_timestamp(e) for e in test]
        self.assertTrue(all(t is not None for t in train_ts))
        self.assertTrue(all(t is not None for t in test_ts))
        self.assertLessEqual(max(train_ts), min(test_ts))  # type: ignore[type-var]

        with self.assertRaises(ValueError):
            time_split_events(shuffled, train_ratio=1.0)
        with self.assertRaises(ValueError):
            time_split_events([{"host_name": HOST}], train_ratio=0.7)

    def test_cold_start_unknown_host_and_missing_fields_fail_safely(self) -> None:
        """Unknown host, missing host/features, and placeholders return cold_start cleanly."""
        unknown = ueba_lookup(
            self.baseline,
            host_name="unknown-host",
            process_name="ncat",
            source_ip="10.0.0.1",
            login_hour_utc=3,
        )
        self.assertTrue(unknown["cold_start"])
        self.assertIsNone(unknown["rarity_score"])
        self.assertFalse(unknown["is_anomalous"])
        self.assertEqual(unknown["baseline_events"], 0)
        self.assertEqual(
            unknown["feature_scores"],
            {
                "login_hour": "no_baseline",
                "source_ip": "no_baseline",
                "process_name": "no_baseline",
            },
        )

        # Missing host_name / placeholder "-"
        missing_host = ueba_lookup(self.baseline, host_name="-", process_name="ncat")
        self.assertTrue(missing_host["cold_start"])
        self.assertIsNone(missing_host["rarity_score"])
        self.assertFalse(missing_host["is_anomalous"])

        # Known host with no optional features supplied
        no_features = ueba_lookup(self.baseline, host_name=HOST)
        self.assertTrue(no_features["cold_start"])
        self.assertIsNone(no_features["rarity_score"])
        self.assertFalse(no_features["is_anomalous"])
        self.assertEqual(no_features["baseline_events"], len(self.benign_events))

        # Host with process baseline only -> auth feature marked 'no_baseline', process still scored
        proc_only_baseline = UEBABaseline.fit(
            [
                {
                    "@timestamp": "2026-12-10T10:00:00Z",
                    "event_category": "process",
                    "host_name": "proc-only-host",
                    "process_name": "bash",
                }
            ]
        )
        partial = ueba_lookup(
            proc_only_baseline,
            host_name="proc-only-host",
            process_name="ncat",
            login_hour_utc=3,
        )
        self.assertFalse(partial["cold_start"])
        self.assertEqual(partial["feature_scores"]["process_name"], 1.0)
        self.assertEqual(partial["feature_scores"]["login_hour"], "no_baseline")
        self.assertEqual(partial["rarity_score"], 1.0)
        self.assertTrue(partial["is_anomalous"])

        # Empty event dict via score_ecs_event
        empty_res = score_ecs_event(self.baseline, {})
        self.assertTrue(empty_res["cold_start"])
        self.assertIsNone(empty_res["rarity_score"])

    def test_nested_ecs_and_openobserve_flattened_events_score_identically(self) -> None:
        """Nested Vector ECS events and OpenObserve flat underscore events score identically."""
        ts = datetime(2026, 12, 14, 3, 15, 0, tzinfo=timezone.utc)
        ts_iso = ts.isoformat().replace("+00:00", "Z")
        ts_us = int(ts.timestamp() * 1_000_000)

        nested_auth = {
            "@timestamp": ts_iso,
            "event": {"category": "authentication", "action": "ssh_login"},
            "host": {"name": HOST},
            "user": {"name": USER},
            "source": {"ip": "10.99.99.99"},
        }
        flat_auth = {
            "_timestamp": ts_us,
            "event_category": "authentication",
            "event_action": "ssh_login",
            "host_name": HOST,
            "user_name": USER,
            "source_ip": "10.99.99.99",
        }
        res_nested_auth = score_ecs_event(self.baseline, nested_auth)
        res_flat_auth = score_ecs_event(self.baseline, flat_auth)
        self.assertEqual(res_nested_auth, res_flat_auth)
        self.assertTrue(res_nested_auth["is_anomalous"])
        self.assertEqual(res_nested_auth["rarity_score"], 1.0)

        # Process event using process_executable fallback when process_name is omitted
        nested_proc = {
            "@timestamp": ts_iso,
            "event": {"category": "process", "action": "process_started"},
            "host": {"name": HOST},
            "user": {"name": USER},
            "process": {
                "executable": "/usr/bin/curl",
                "parent": {"executable": "/usr/sbin/sshd"},
            },
        }
        flat_proc = {
            "_timestamp": ts_us,
            "event_category": "process",
            "event_action": "process_started",
            "host_name": HOST,
            "user_name": USER,
            "process_name": "curl",
            "process_parent_name": "sshd",
        }
        res_nested_proc = score_ecs_event(self.baseline, nested_proc)
        res_flat_proc = score_ecs_event(self.baseline, flat_proc)
        self.assertEqual(res_nested_proc, res_flat_proc)
        self.assertTrue(res_nested_proc["is_anomalous"])
        self.assertEqual(res_nested_proc["feature_scores"]["parent_child"], 1.0)

    def test_lookup_is_strictly_read_only_and_json_serializable(self) -> None:
        """ueba_lookup never mutates the baseline and returns JSON-serializable output."""
        before_sha = self.baseline.compute_sha256()
        result = ueba_lookup(
            self.baseline,
            host_name=HOST,
            user_name="never-seen-user",
            process_name="ncat",
            process_parent_name="sshd",
            source_ip="203.0.113.5",
            login_hour_utc=2,
        )
        after_sha = self.baseline.compute_sha256()
        self.assertEqual(before_sha, after_sha)
        # Must serialize cleanly without custom encoders
        encoded = json.dumps(result)
        self.assertIsInstance(json.loads(encoded), dict)

    def test_cli_fit_entrypoint(self) -> None:
        """python -m ueba.model fit writes a valid baseline JSON from JSONL input."""
        with tempfile.TemporaryDirectory() as tmpdir:
            in_path = Path(tmpdir) / "benign.jsonl"
            out_path = Path(tmpdir) / "baseline.json"
            with in_path.open("w", encoding="utf-8", newline="\n") as handle:
                for ev in self.benign_events:
                    handle.write(json.dumps(ev) + "\n")

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                exit_code = cli_main(
                    ["fit", "--input", str(in_path), "--output", str(out_path)]
                )
            self.assertEqual(exit_code, 0)
            summary = json.loads(stdout_buf.getvalue())
            self.assertEqual(summary["train_event_count"], len(self.benign_events))
            self.assertEqual(summary["hosts"], [HOST])
            self.assertEqual(summary["baseline_sha256"], self.baseline.compute_sha256())
            self.assertTrue(out_path.exists())
            loaded = UEBABaseline.load(out_path)
            self.assertEqual(loaded.train_event_count, len(self.benign_events))
            self.assertEqual(loaded.compute_sha256(), self.baseline.compute_sha256())


if __name__ == "__main__":
    unittest.main()
