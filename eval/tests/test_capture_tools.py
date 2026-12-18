"""Unit tests for STRAXIOM Phase 6 capture scripts and OpenObserve exporter."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPORTER_PATH = REPO_ROOT / "eval" / "scripts" / "export_captures.py"
BENIGN_SCRIPT_PATH = REPO_ROOT / "eval" / "scripts" / "benign_activity.sh"


def _load_exporter():
    spec = importlib.util.spec_from_file_location("export_captures", EXPORTER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {EXPORTER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


export_captures = _load_exporter()


class TestExportCaptures(unittest.TestCase):
    def test_parse_utc_to_us_valid_formats(self) -> None:
        # 2026-12-16T09:30:00Z = 1797413400 seconds since epoch
        base_us = 1797413400 * 1_000_000
        self.assertEqual(
            export_captures.parse_utc_to_us("2026-12-16T09:30:00Z"),
            base_us,
        )
        self.assertEqual(
            export_captures.parse_utc_to_us("2026-12-16T09:30:00.123Z"),
            base_us + 123_000,
        )
        self.assertEqual(
            export_captures.parse_utc_to_us("2026-12-16T09:30:00.123456+00:00"),
            base_us + 123_456,
        )

    def test_parse_utc_to_us_rejects_naive_or_invalid(self) -> None:
        with self.assertRaises(ValueError):
            export_captures.parse_utc_to_us("2026-12-16T09:30:00")
        with self.assertRaises(ValueError):
            export_captures.parse_utc_to_us("")
        with self.assertRaises(ValueError):
            export_captures.parse_utc_to_us("not-a-timestamp")

    def test_export_window_paginates_and_deduplicates(self) -> None:
        row_a = {
            "_timestamp": 1797413400100000,
            "event_original": "raw-a",
            "process_pid": 1001,
            "file_path": "/etc/cron.d/test",
            "rule_id": "100101",
        }
        row_b = {
            "_timestamp": 1797413400200000,
            "event_original": "raw-b",
            "process_pid": 1002,
            "file_path": "",
            "rule_id": "100102",
        }
        row_a_dup = dict(row_a)
        row_c_diff_pid = dict(row_a, process_pid=1099)

        calls: list[dict[str, object]] = []

        def fake_search(**kwargs):
            calls.append(kwargs)
            offset = kwargs["offset"]
            if offset == 0:
                return [row_a, row_b]
            if offset == 2:
                return [row_a_dup, row_c_diff_pid]
            return []

        rows = export_captures.export_window(
            openobserve_url="http://127.0.0.1:5080",
            org="default",
            stream="ecs_events",
            start_us=1797413400000000,
            end_us=1797413410000000,
            user="root@example.local",
            password="test-secret-password",
            page_size=2,
            search_fn=fake_search,
        )

        self.assertEqual(len(rows), 3)
        self.assertEqual([r["process_pid"] for r in rows], [1001, 1002, 1099])
        self.assertEqual([c["offset"] for c in calls], [0, 2, 4])
        self.assertEqual(
            calls[0]["sql"],
            'SELECT * FROM "ecs_events" ORDER BY _timestamp ASC',
        )

    def test_export_runs_handles_attack_benign_and_skips_dry_run(self) -> None:
        attack_label = {
            "run_id": "20261216T093000000Z-T1053003-t1",
            "label": "attack",
            "technique_id": "T1053.003",
            "host": "linux-victim-01",
            "start_utc": "2026-12-16T09:30:00.000Z",
            "end_utc": "2026-12-16T09:30:03.000Z",
            "flush_end_utc": "2026-12-16T09:30:18.000Z",
            "dry_run": False,
        }
        benign_label = {
            "run_id": "20261216T093500000Z-benign",
            "label": "benign",
            "host": "linux-victim-01",
            "start_utc": "2026-12-16T09:35:00.000Z",
            "end_utc": "2026-12-16T09:35:45.000Z",
            "flush_end_utc": "2026-12-16T09:36:05.000Z",
            "dry_run": False,
            "segments": [
                {
                    "segment_id": "routine_auth",
                    "label_class": "routine_benign",
                    "hard_negative_type": None,
                    "expected_verdict": "close",
                    "start_utc": "2026-12-16T09:35:00.000Z",
                    "end_utc": "2026-12-16T09:35:10.000Z",
                    "exit_code": 0,
                },
                {
                    "segment_id": "hn_pkg_maintenance",
                    "label_class": "hard_negative",
                    "hard_negative_type": "hn_pkg_maintenance",
                    "expected_verdict": "close",
                    "start_utc": "2026-12-16T09:35:30.000Z",
                    "end_utc": "2026-12-16T09:35:40.000Z",
                    "exit_code": 0,
                },
            ],
        }
        dry_run_label = {
            "run_id": "20261216T092000000Z-T1053003-t1-dry",
            "label": "attack",
            "technique_id": "T1053.003",
            "start_utc": "2026-12-16T09:20:00.000Z",
            "end_utc": "2026-12-16T09:20:01.000Z",
            "flush_end_utc": "2026-12-16T09:20:01.000Z",
            "dry_run": True,
        }

        secret_user = "zo-root@internal.test"
        secret_pass = "SUPER_SECRET_DO_NOT_LEAK"

        recorded_calls: list[dict[str, object]] = []

        def mocked_o2_search(**kwargs):
            recorded_calls.append(kwargs)
            start_us = kwargs["start_us"]
            # Attack window starts at 09:29:55Z, benign window starts at 09:34:55Z
            if start_us == export_captures.parse_utc_to_us("2026-12-16T09:29:55.000Z"):
                evt = {
                    "_timestamp": export_captures.parse_utc_to_us("2026-12-16T09:30:01.000Z"),
                    "event_original": "cron persistence event",
                    "process_pid": 4100,
                    "file_path": "/etc/cron.d/art_test",
                    "rule_id": "100201",
                }
                return [evt, dict(evt)]
            if start_us == export_captures.parse_utc_to_us("2026-12-16T09:34:55.000Z"):
                return [
                    {
                        "_timestamp": export_captures.parse_utc_to_us("2026-12-16T09:35:02.000Z"),
                        "event_original": "Accepted publickey for vagrant",
                        "process_pid": 5100,
                        "file_path": "",
                        "rule_id": "5715",
                    },
                    {
                        "_timestamp": export_captures.parse_utc_to_us("2026-12-16T09:35:32.000Z"),
                        "event_original": "dpkg -L cron",
                        "process_pid": 5201,
                        "file_path": "/usr/bin/dpkg",
                        "rule_id": "100101",
                    },
                ]
            return []

        with tempfile.TemporaryDirectory() as tmp:
            labels_dir = Path(tmp) / "labels"
            out_dir = Path(tmp) / "captures"
            labels_dir.mkdir()

            for payload in (dry_run_label, attack_label, benign_label):
                (labels_dir / f"{payload['run_id']}.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )

            with mock.patch.object(export_captures, "o2_search", side_effect=mocked_o2_search):
                summary = export_captures.export_runs(
                    labels_dir=labels_dir,
                    output_dir=out_dir,
                    openobserve_url="http://127.0.0.1:5080",
                    org="default",
                    stream="ecs_events",
                    user=secret_user,
                    password=secret_pass,
                    pad_before_s=5.0,
                    pad_after_s=5.0,
                )

            self.assertEqual(summary["total_label_files"], 3)
            self.assertEqual(summary["exported_runs_count"], 2)
            self.assertEqual(summary["skipped_dry_runs_count"], 1)
            self.assertEqual(summary["total_exported_events"], 3)
            self.assertEqual(len(recorded_calls), 2)

            # Verify padded windows for attack and benign runs
            self.assertEqual(
                recorded_calls[0]["start_us"],
                export_captures.parse_utc_to_us("2026-12-16T09:29:55.000Z"),
            )
            self.assertEqual(
                recorded_calls[0]["end_us"],
                export_captures.parse_utc_to_us("2026-12-16T09:30:23.000Z"),
            )
            self.assertEqual(
                recorded_calls[1]["start_us"],
                export_captures.parse_utc_to_us("2026-12-16T09:34:55.000Z"),
            )
            self.assertEqual(
                recorded_calls[1]["end_us"],
                export_captures.parse_utc_to_us("2026-12-16T09:36:10.000Z"),
            )

            # Dry run must not have a JSONL output file
            self.assertFalse((out_dir / f"{dry_run_label['run_id']}.jsonl").exists())

            attack_lines = (out_dir / f"{attack_label['run_id']}.jsonl").read_text(
                encoding="utf-8"
            ).splitlines()
            benign_lines = (out_dir / f"{benign_label['run_id']}.jsonl").read_text(
                encoding="utf-8"
            ).splitlines()
            self.assertEqual(len(attack_lines), 1)
            self.assertEqual(len(benign_lines), 2)

            summary_raw = (out_dir / "export_summary.json").read_text(encoding="utf-8")
            self.assertNotIn(secret_user, summary_raw)
            self.assertNotIn(secret_pass, summary_raw)
            summary_parsed = json.loads(summary_raw)
            self.assertEqual(summary_parsed["exported_runs_count"], 2)
            self.assertEqual(
                summary_parsed["skipped_dry_runs"][0]["run_id"],
                dry_run_label["run_id"],
            )

    def test_cli_requires_credentials(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch("sys.stderr", stderr_buf):
                rc = export_captures.main(["--labels-dir", "eval/labels/runs"])
        self.assertEqual(rc, 2)
        self.assertIn("ZO_ROOT_USER_EMAIL", stderr_buf.getvalue())


class TestBenignActivityScript(unittest.TestCase):
    def test_lf_line_endings(self) -> None:
        raw = BENIGN_SCRIPT_PATH.read_bytes()
        self.assertNotIn(b"\r\n", raw, "benign_activity.sh must use pure LF line endings")
        self.assertNotIn(b"\r", raw, "benign_activity.sh must not contain CR bytes")

    def test_no_forbidden_external_urls(self) -> None:
        text = BENIGN_SCRIPT_PATH.read_text(encoding="utf-8")
        urls = re.findall(r"https?://[^\s\"'`]+", text)
        self.assertGreater(len(urls), 0, "Expected at least one local Stack healthz URL")
        allowed_prefixes = (
            "http://${STACK_IP}",
            "http://$STACK_IP",
            "http://127.0.0.1",
            "http://localhost",
        )
        for url in urls:
            self.assertTrue(
                url.startswith(allowed_prefixes),
                f"Forbidden external URL found in benign_activity.sh: {url}",
            )

    def test_covers_all_preregistered_hard_negatives(self) -> None:
        text = BENIGN_SCRIPT_PATH.read_text(encoding="utf-8")
        required_segments = [
            "hn_pkg_maintenance",
            "hn_sudo_validation",
            "hn_localhost_curl_pipe",
            "hn_ansible_tmp_script",
            "hn_benign_base64_decode",
            "hn_prompt_injection_dev_test",
            "hn_unusual_admin_tools",
        ]
        for seg in required_segments:
            self.assertIn(seg, text, f"Missing required hard-negative segment: {seg}")

        self.assertIn("python3", text)
        self.assertIn("/tmp/straxiom-", text)
        self.assertIn("/tmp/ansible-tmp-straxiom-hn", text)


if __name__ == "__main__":
    unittest.main()
