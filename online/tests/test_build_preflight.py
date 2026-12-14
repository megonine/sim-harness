"""Build preflight cannot confuse version, declared platform or host tooling."""

import contextlib
import copy
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from online.build_preflight import apple_toolchain, evaluate, main


def reference():
    return {
        "binary_sha256": "a" * 64,
        "bundle_identifier": "com.example.Library",
        "bundle_version": "4.3.0",
        "executable": "Library",
        "slices": [{
            "file_type": 6, "architecture": "arm64", "install_name": "@rpath/Library",
            "build_versions": [{"platform_id": 2}],
        }],
    }


READY = {"host": "Darwin", "sdk": "iphoneos", "available": True, "reason": None}


class PreflightTests(unittest.TestCase):
    def test_declared_dependency_inventory_is_not_a_runtime_resolution_claim(self):
        expected = reference()
        actual = copy.deepcopy(expected)
        declared = {"kind": "weak", "name": "@rpath/Optional.framework/Optional"}
        actual["slices"][0].update(dependencies=[declared], rpaths=["@loader_path"])
        report = evaluate(actual, expected, "device", READY)
        self.assertEqual(report["declared_load_commands"][0]["dependencies"], [declared])
        self.assertEqual(report["declared_load_commands"][0]["rpaths"], ["@loader_path"])
        self.assertFalse(report["runtime_dependency_resolution_verified"])
        self.assertTrue(report["preflight_passed"])

    def test_matching_device_input_cannot_pass_simulator_target(self):
        expected = reference()
        report = evaluate(expected, expected, "simulator", READY)
        self.assertTrue(all(report["identity_checks"].values()))
        self.assertEqual(report["blockers"], ["no_declared_simulator_slice"])
        self.assertFalse(report["preflight_passed"])

    def test_retagged_platform_cannot_hide_changed_binary_identity(self):
        expected = reference()
        actual = copy.deepcopy(expected)
        actual["slices"][0]["build_versions"][0]["platform_id"] = 7
        actual["binary_sha256"] = "b" * 64
        report = evaluate(actual, expected, "simulator", READY)
        self.assertTrue(report["declared_platform_matches_target"])
        self.assertIn("identity_mismatch:binary_sha256", report["blockers"])
        self.assertFalse(report["preflight_passed"])

    def test_device_target_reports_missing_tools_independently(self):
        expected = reference()
        tools = {"host": "Windows", "sdk": "iphoneos", "available": False,
                 "reason": "apple_developer_tools_unavailable"}
        report = evaluate(expected, expected, "device", tools)
        self.assertEqual(report["blockers"], ["apple_developer_tools_unavailable"])
        self.assertFalse(report["runtime_verified"])

    def test_passing_metadata_check_does_not_claim_runtime_success(self):
        expected = reference()
        report = evaluate(expected, expected, "device", READY)
        self.assertTrue(report["preflight_passed"])
        for key in ("binary_modified", "sdk_loaded", "runtime_verified"):
            self.assertFalse(report[key])

    def test_windows_host_never_executes_an_apple_tool(self):
        with patch("online.build_preflight.platform.system", return_value="Windows"), \
             patch("online.build_preflight.shutil.which", return_value="xcrun"), \
             patch("online.build_preflight.subprocess.run") as run:
            self.assertFalse(apple_toolchain("simulator")["available"])
            run.assert_not_called()

    def test_cli_uses_pinned_reference_and_nonzero_exit_for_wrong_version(self):
        expected = reference()
        actual = {**expected, "bundle_version": "4.2.0"}
        with tempfile.TemporaryDirectory() as directory:
            pin = Path(directory) / "reference.json"
            pin.write_text(json.dumps(expected), encoding="utf-8")
            output = io.StringIO()
            with patch("online.build_preflight.REFERENCE", pin), \
                 patch("online.build_preflight.inspect_framework", return_value=actual), \
                 patch("online.build_preflight.apple_toolchain", return_value=READY), \
                 contextlib.redirect_stdout(output):
                self.assertEqual(main([directory, "--target", "device"]), 2)
            self.assertIn("identity_mismatch:bundle_version", json.loads(output.getvalue())["blockers"])

    def test_apple_tool_timeout_returns_a_blocker(self):
        with patch("online.build_preflight.platform.system", return_value="Darwin"), \
             patch("online.build_preflight.shutil.which", return_value="/usr/bin/xcrun"), \
             patch("online.build_preflight.subprocess.run", side_effect=subprocess.TimeoutExpired("xcrun", 15)) as run:
            result = apple_toolchain("device")
        self.assertFalse(result["available"])
        self.assertEqual(result["reason"], "apple_tool_probe_failed")
        self.assertEqual(run.call_args.args[0], ["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"])
        self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_existing_evidence_file_is_never_overwritten(self):
        expected = reference()
        with tempfile.TemporaryDirectory() as directory:
            pin = Path(directory) / "reference.json"
            output = Path(directory) / "existing.json"
            pin.write_text(json.dumps(expected), encoding="utf-8")
            output.write_text("previous evidence", encoding="utf-8")
            with patch("online.build_preflight.REFERENCE", pin), \
                 patch("online.build_preflight.inspect_framework", return_value=expected), \
                 patch("online.build_preflight.apple_toolchain", return_value=READY), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([directory, "--target", "device", "--output", str(output)]), 1)
            self.assertEqual(output.read_text(encoding="utf-8"), "previous evidence")
