"""Exercise lifecycle/provenance failures using synthetic, payload-free artifacts."""

import contextlib
import io
import json
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from online.inspect_run import RunInspectionError, acceptance_errors, inspect_run, main


START = "=== harness start pid=123\n"
VERSION = "getVersion NSString len=5 value=4.3.0\n"
DONE = "=== harness done phase=3 ===\n"
HASH = "a" * 64


class RunArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "artifact.zip"

    def artifact(self, harness=START + VERSION + DONE, crash="", extra=None):
        with zipfile.ZipFile(self.path, "w") as archive:
            if harness is not None:
                archive.writestr("docs_case/harness.log", harness)
            if crash is not None:
                archive.writestr("docs_case/crash.log", crash)
            for name, value in (extra or {}).items():
                archive.writestr(name, value)
        return inspect_run(self.path)

    def test_completed_session_has_bounded_metadata(self):
        report = self.artifact(START + VERSION + f"framework_sha256={HASH}\n" + DONE)
        self.assertEqual(acceptance_errors(report, "4.3.0", HASH.upper()), [])
        self.assertEqual(report["cases"]["docs_case"]["status"], "completion-observed")

    def test_previous_completion_cannot_validate_new_session(self):
        report = self.artifact(START + VERSION + DONE + START + VERSION)
        case = report["cases"]["docs_case"]
        self.assertEqual(case["status"], "incomplete-session")
        self.assertTrue(case["appended_sessions"])
        self.assertFalse(case["latest_session_completion_observed"])

    def test_requested_and_completed_phase_must_agree(self):
        report = self.artifact(START + "baseURL=https://example.invalid phase=3\n" + VERSION + "=== harness done phase=1 ===\n")
        self.assertEqual(report["cases"]["docs_case"]["status"], "phase-mismatch")
        self.assertTrue(acceptance_errors(report))

    def test_duplicate_completion_is_ambiguous_even_if_phase_is_same(self):
        for second in [DONE, "=== harness done phase=1 ===\n"]:
            with self.subTest(second=second):
                report = self.artifact(START + VERSION + DONE + second)
                self.assertEqual(report["cases"]["docs_case"]["status"], "ambiguous-completion")
                self.assertTrue(acceptance_errors(report))

    def test_multiple_phase_requests_are_ambiguous(self):
        report = self.artifact(START + "baseURL=https://example.invalid phase=1\nbaseURL=https://example.invalid phase=3\n" + VERSION + DONE)
        self.assertEqual(report["cases"]["docs_case"]["status"], "ambiguous-requested-phase")

    def test_expected_phase_prevents_accepting_partial_harness_phase(self):
        report = self.artifact(START + VERSION + "=== harness done phase=1 ===\n")
        self.assertTrue(acceptance_errors(report, expected_phase=3))
        self.assertEqual(acceptance_errors(report, expected_phase=1), [])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.path), "--expected-phase", "3"]), 2)
            self.assertEqual(main([str(self.path), "--expected-phase", "1"]), 0)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main([str(self.path), "--expected-phase", "-1"])

    def test_latest_session_pid_and_phase_support_crlf_and_do_not_emit_url(self):
        secret_url = "https://NEVER_EMIT_URL.invalid/?secret=PRIVATE"
        harness = START + DONE + "=== harness start pid=456\r\n" + f"baseURL={secret_url} phase=3\r\n" + VERSION + DONE
        report = self.artifact(harness)
        case = report["cases"]["docs_case"]
        self.assertEqual(case["latest_session_pid"], 456)
        self.assertEqual(case["latest_session_requested_phases"], [3])
        self.assertEqual(case["latest_session_completion_phases"], [3])
        self.assertNotIn(secret_url, json.dumps(report))

    def test_expected_case_set_catches_missing_and_unexpected_cases(self):
        report = self.artifact()
        self.assertEqual(acceptance_errors(report, expected_cases=["docs_case"]), [])
        self.assertTrue(acceptance_errors(report, expected_cases=["docs_case", "docs_missing"]))
        self.assertTrue(acceptance_errors(report, expected_cases=["docs_different"]))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.path), "--expected-case", "docs_case"]), 0)
            self.assertEqual(main([str(self.path), "--expected-case", "docs_missing"]), 2)

    def test_expected_case_arguments_are_bounded_and_sanitized(self):
        self.artifact()
        for values in [["../private"], ["docs_case", "docs_case"], [f"docs_{i}" for i in range(65)]]:
            arguments = [argument for value in values for argument in ["--expected-case", value]]
            with self.subTest(values=values), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main([str(self.path)] + arguments)

    def test_signals_distinguish_fatal_from_termination(self):
        for signal, status in [(10, "fatal-signal-recorded"), (11, "fatal-signal-recorded"), (15, "signal-recorded")]:
            with self.subTest(signal=signal):
                case = self.artifact(crash=f"\n=== SIGNAL {signal} (synthetic) ===\n")["cases"]["docs_case"]
                self.assertEqual(case["status"], status)
                self.assertEqual(case["termination_signal_recorded"], signal == 15)
                self.assertEqual(case["signal_session_attribution"], "unavailable")

    def test_empty_crash_log_does_not_imply_crash(self):
        self.assertEqual(self.artifact()["cases"]["docs_case"]["fatal_signals"], [])

    def test_missing_and_unknown_logs_are_inconclusive(self):
        for harness, crash, status in [(None, "", "missing-session"), (START + DONE, None, "missing-crash-log"), (START + DONE, "unparsed content", "unrecognized-crash-record")]:
            with self.subTest(status=status):
                self.assertEqual(self.artifact(harness, crash)["cases"]["docs_case"]["status"], status)

    def test_version_and_hash_require_latest_session_evidence(self):
        report = self.artifact(START + "getVersion NSString len=5 value=4.2.0\n" + DONE)
        self.assertEqual(len(acceptance_errors(report, "4.3.0", HASH)), 2)
        report = self.artifact(START + VERSION + f"framework_sha256={HASH}\n" + DONE + START + DONE)
        self.assertEqual(report["cases"]["docs_case"]["latest_session_versions"], [])
        self.assertEqual(report["cases"]["docs_case"]["latest_session_framework_sha256"], [])

    def test_no_payloads_or_untrusted_stage_text_are_returned(self):
        secret = "NEVER_EMIT_THIS_PAYLOAD"
        report = self.artifact(START + VERSION + "HEARTBEAT 1 D:pump\nHEARTBEAT 2 " + secret + "\n" + secret + "\n" + DONE, extra={"docs_case/sensor_1.txt": secret, "../docs_other/harness.log": secret})
        self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(list(report["cases"]), ["docs_case"])
        self.assertEqual(report["cases"]["docs_case"]["latest_known_stage"], "D:pump")

    def test_duplicate_log_cannot_hide_earlier_failure(self):
        self.artifact()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.path, "a") as archive:
                archive.writestr("docs_case/harness.log", START + DONE)
        with self.assertRaises(RunInspectionError):
            inspect_run(self.path)

    def test_empty_archive_rejected_for_acceptance_and_cli_exit_codes(self):
        with zipfile.ZipFile(self.path, "w"):
            pass
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.path)]), 2)
        self.path.write_bytes(b"not zip")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.path)]), 1)
        self.artifact()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.path), "--expected-version", "4.3.0"]), 0)

    def test_individual_and_combined_expansion_bounds(self):
        self.artifact()
        with patch("online.inspect_run.MAX_LOG_BYTES", 8):
            with self.assertRaisesRegex(RunInspectionError, "bound exceeded"):
                inspect_run(self.path)
        with patch("online.inspect_run.MAX_TOTAL_LOG_BYTES", 8):
            with self.assertRaisesRegex(RunInspectionError, "Combined log size"):
                inspect_run(self.path)

    def test_version_declaration_is_not_derived_from_sample_contents(self):
        report = self.artifact(START + "sdkVersion=4.3.0\nsample sensor version 4.3.0\n" + DONE)
        self.assertEqual(report["cases"]["docs_case"]["latest_session_versions"], [])

    def test_invalid_cli_identity_arguments(self):
        self.artifact()
        for argument, value in [("--expected-version", "4.3"), ("--expected-framework-sha256", "")]:
            with self.subTest(argument=argument), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    main([str(self.path), argument, value])
                self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
