"""Unit tests for the offline straxiom-art Atomic Red Team runner."""

from __future__ import annotations

import contextlib
from importlib.machinery import SourceFileLoader
import io
import json
from pathlib import Path
import tempfile
import unittest

RUNNER_PATH = Path(__file__).resolve().parent.parent / "files" / "straxiom-art"
straxiom_art = SourceFileLoader("straxiom_art", str(RUNNER_PATH)).load_module()


def _create_sample_art_tree(root: Path, commit: str = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6") -> Path:
    (root / ".pinned-commit").write_text(f"{commit}\n", encoding="utf-8")

    t1053_dir = root / "atomics" / "T1053.003"
    t1053_dir.mkdir(parents=True)
    (t1053_dir / "T1053.003.yaml").write_text(
        """attack_technique: T1053.003
display_name: "Scheduled Task/Job: Cron"
atomic_tests:
- name: WinOnlyPlaceholder
  auto_generated_guid: 11111111-1111-1111-1111-111111111111
  supported_platforms:
  - windows
  executor:
    name: powershell
    command: Write-Host hi
- name: ManualLinuxTest
  auto_generated_guid: 22222222-2222-2222-2222-222222222222
  supported_platforms:
  - linux
  executor:
    name: manual
    steps: do something manually
- name: Cron - Add script to /etc/cron.d folder
  auto_generated_guid: 078e69eb-d9fb-450e-b9d0-2e118217c846
  supported_platforms:
  - linux
  input_arguments:
    command:
      description: Command to execute
      type: string
      default: echo hello
    cron_script_name:
      description: Script name
      type: string
      default: persistevil
    helper_script:
      description: Path inside atomics folder
      type: path
      default: $PathToAtomicsFolder/T1053.003/src/helper.sh
    bare_helper:
      description: Bare PathToAtomicsFolder path used in real ART YAMLs
      type: path
      default: PathToAtomicsFolder/T1053.003/src/bare.sh
  executor:
    elevation_required: true
    name: bash
    command: |
      echo "#{command}" > /etc/cron.d/#{cron_script_name}
      cat "#{helper_script}" "#{bare_helper}"
    cleanup_command: |
      rm -f /etc/cron.d/#{cron_script_name}
- name: Local unprivileged test
  auto_generated_guid: 33333333-3333-3333-3333-333333333333
  supported_platforms:
  - linux
  executor:
    elevation_required: false
    name: sh
    command: id > #{PathToAtomicsFolder}/out.txt
""",
        encoding="utf-8",
    )

    bad_dir = root / "atomics" / "T9999"
    bad_dir.mkdir(parents=True)
    (bad_dir / "T9999.yaml").write_text(
        """attack_technique: T9999
display_name: "Broken Placeholder Test"
atomic_tests:
- name: MissingInputArg
  auto_generated_guid: 44444444-4444-4444-4444-444444444444
  supported_platforms:
  - linux
  executor:
    name: sh
    command: "echo #{missing_var}"
""",
        encoding="utf-8",
    )
    return root


class StraxiomArtTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.art_dir = _create_sample_art_tree(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = straxiom_art.main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_self_check_passes_and_fails_when_missing(self) -> None:
        rc, out, _err = self._run_cli(["--art-dir", str(self.art_dir), "--self-check"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["technique_yaml_count"], 2)

        rc_bad, out_bad, _ = self._run_cli(
            ["--art-dir", str(self.art_dir / "missing"), "--self-check"]
        )
        self.assertEqual(rc_bad, 1)
        self.assertFalse(json.loads(out_bad)["ok"])

    def test_list_returns_only_linux_tests_with_1_based_indices(self) -> None:
        rc, out, _err = self._run_cli(
            ["--art-dir", str(self.art_dir), "list", "T1053.003"]
        )
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        tests = payload["linux_tests"]
        self.assertEqual([t["test_number"] for t in tests], [2, 3, 4])
        self.assertFalse(tests[0]["supported"])  # manual executor
        self.assertTrue(tests[1]["supported"])
        self.assertTrue(tests[1]["elevation_required"])
        self.assertFalse(tests[2]["elevation_required"])

    def test_dry_run_by_test_number_and_guid_with_arg_override(self) -> None:
        rc, out, _err = self._run_cli(
            [
                "--art-dir",
                str(self.art_dir),
                "run",
                "T1053.003",
                "--test",
                "3",
                "--arg",
                "cron_script_name=smoke=1",
                "--dry-run",
            ]
        )
        self.assertEqual(rc, 0)
        data = json.loads(out)
        for key in (
            "art_commit",
            "technique_id",
            "display_name",
            "test_number",
            "test_guid",
            "test_name",
            "executor",
            "elevation_required",
            "effective_user",
            "hostname",
            "os_release",
            "kernel",
            "dry_run",
            "exit_code",
            "timed_out",
            "start_utc",
            "end_utc",
            "resolved_args",
        ):
            self.assertIn(key, data)
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["test_number"], 3)
        self.assertEqual(data["test_guid"], "078e69eb-d9fb-450e-b9d0-2e118217c846")
        self.assertEqual(data["effective_user"], "root")
        self.assertEqual(data["resolved_args"]["cron_script_name"], "smoke=1")
        self.assertIn("/etc/cron.d/smoke=1", data["rendered_command"])
        atomics_posix = (self.art_dir / "atomics").as_posix()
        self.assertIn(
            f"{atomics_posix}/T1053.003/src/helper.sh",
            data["rendered_command"],
        )
        self.assertIn(
            f"{atomics_posix}/T1053.003/src/bare.sh",
            data["rendered_command"],
        )
        self.assertIn(
            f"{atomics_posix}/T1053.003/src/bare.sh",
            data["resolved_args"]["bare_helper"],
        )
        self.assertNotIn("#{", data["rendered_command"])

        rc_guid, out_guid, _ = self._run_cli(
            [
                "--art-dir",
                str(self.art_dir),
                "run",
                "T1053.003",
                "--guid",
                "33333333-3333-3333-3333-333333333333",
                "--dry-run",
            ]
        )
        self.assertEqual(rc_guid, 0)
        guid_data = json.loads(out_guid)
        self.assertEqual(guid_data["test_number"], 4)
        self.assertFalse(guid_data["elevation_required"])
        self.assertNotEqual(guid_data["effective_user"], "root")

    def test_rejects_windows_manual_unknown_arg_unresolved_and_traversal(self) -> None:
        # Windows-only test
        rc, _out, err = self._run_cli(
            ["--art-dir", str(self.art_dir), "run", "T1053.003", "--test", "1", "--dry-run"]
        )
        self.assertEqual(rc, 2)
        self.assertIn("linux", err)

        # Manual executor
        rc, _out, err = self._run_cli(
            ["--art-dir", str(self.art_dir), "run", "T1053.003", "--test", "2", "--dry-run"]
        )
        self.assertEqual(rc, 2)
        self.assertIn("manual", err)

        # Unknown --arg key
        rc, _out, err = self._run_cli(
            [
                "--art-dir",
                str(self.art_dir),
                "run",
                "T1053.003",
                "--test",
                "3",
                "--arg",
                "bogus=1",
                "--dry-run",
            ]
        )
        self.assertEqual(rc, 2)
        self.assertIn("Unknown --arg", err)

        # Unresolved #{missing_var}
        rc, _out, err = self._run_cli(
            ["--art-dir", str(self.art_dir), "run", "T9999", "--test", "1", "--dry-run"]
        )
        self.assertEqual(rc, 2)
        self.assertIn("missing_var", err)

        # Path traversal technique ID
        rc, _out, err = self._run_cli(
            ["--art-dir", str(self.art_dir), "list", "../../etc/passwd"]
        )
        self.assertEqual(rc, 2)
        self.assertIn("Invalid technique ID", err)

    def test_build_shell_argv_elevation(self) -> None:
        self.assertEqual(
            straxiom_art.build_shell_argv("bash", "id", True, euid=1000),
            ["sudo", "-n", "/bin/bash", "-c", "id"],
        )
        self.assertEqual(
            straxiom_art.build_shell_argv("bash", "id", True, euid=0),
            ["/bin/bash", "-c", "id"],
        )
        self.assertEqual(
            straxiom_art.build_shell_argv("sh", "id", False, euid=1000),
            ["/bin/sh", "-c", "id"],
        )


if __name__ == "__main__":
    unittest.main()
