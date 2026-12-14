"""Verify missing explicit proxy configuration fails before any HTTP session."""

import importlib.util
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


class ProxyConfigurationTests(unittest.TestCase):
    def test_missing_empty_and_whitespace_proxy_never_create_a_session(self):
        requests = types.SimpleNamespace(Session=Mock(side_effect=AssertionError("Network session forbidden in online test")))
        stub = types.ModuleType("curl_cffi")
        stub.requests = requests
        script = Path(__file__).resolve().parents[2] / "test_sensor.py"
        spec = importlib.util.spec_from_file_location("bmb_proxy_configuration_test_subject", script)
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"curl_cffi": stub}):
            spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            placeholder = Path(temporary) / "placeholder.txt"
            placeholder.write_text("online placeholder; no sensor data")
            for value in (None, "", "   \t"):
                with self.subTest(value=value), patch.dict(os.environ), patch.object(sys, "argv", [str(script), str(placeholder), "--proxy"]):
                    if value is None:
                        os.environ.pop("HARNESS_PROXY", None)
                    else:
                        os.environ["HARNESS_PROXY"] = value
                    with self.assertRaisesRegex(SystemExit, "non-empty HARNESS_PROXY"):
                        module.main()
        requests.Session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
