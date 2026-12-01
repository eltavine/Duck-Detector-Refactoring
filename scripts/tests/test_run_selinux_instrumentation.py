"""Host-only tests for instrumentation exit classification."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_selinux_instrumentation import apk_from_metadata, instrument_succeeded, validate_runner_dependencies, select_test_class


class InstrumentationExitTest(unittest.TestCase):
    def test_success(self):
        self.assertTrue(instrument_succeeded("Time: 2.1\nOK (1 test)\nINSTRUMENTATION_CODE: -1\n", 0))

    def test_process_crash_even_when_adb_exits_zero(self):
        self.assertFalse(instrument_succeeded("INSTRUMENTATION_RESULT: shortMsg=Process crashed.\nINSTRUMENTATION_CODE: 0", 0))

    def test_incomplete_test(self):
        self.assertFalse(instrument_succeeded("INSTRUMENTATION_STATUS_CODE: 1\n", 0))

    def test_failure_and_adb_error(self):
        self.assertFalse(instrument_succeeded("FAILURES!!!\nINSTRUMENTATION_CODE: -1", 0))
        self.assertFalse(instrument_succeeded("OK (1 test)\nINSTRUMENTATION_CODE: -1", 124))

    def test_zero_tests_is_not_success(self):
        self.assertFalse(instrument_succeeded("OK (0 tests)\nINSTRUMENTATION_CODE: -1", 0))

    def test_ignored_or_assumed_test_is_not_success(self):
        for code in (-3, -4):
            self.assertFalse(instrument_succeeded(
                f"INSTRUMENTATION_STATUS_CODE: {code}\nOK (1 test)\nINSTRUMENTATION_CODE: -1", 0))

    def test_debug_pair_can_share_runner_dependencies(self):
        app, test = Path("app.apk"), Path("test.apk")
        with patch("run_selinux_instrumentation.apk_defines_class",
                   side_effect=lambda apk, descriptor: apk == app):
            validate_runner_dependencies(app, test, debuggable=True)
            with self.assertRaisesRegex(RuntimeError, "self-contained test APK"):
                validate_runner_dependencies(app, test, debuggable=False)

    def test_minified_bootstrap_accepts_self_contained_test(self):
        with patch("run_selinux_instrumentation.apk_defines_class", return_value=True):
            validate_runner_dependencies(Path("app.apk"), Path("test.apk"), debuggable=False)

    def test_debug_pair_missing_dependency_fails(self):
        with patch("run_selinux_instrumentation.apk_defines_class", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "test or target APK"):
                validate_runner_dependencies(Path("app.apk"), Path("test.apk"), debuggable=True)

    def test_expected_timing_selects_asserting_test(self):
        for expectation in ("positive", "negative"):
            self.assertTrue(select_test_class(True, expectation).endswith(
                ".AppZygoteTimingRuntimeTest#collectParentTimingTwice"))
        self.assertTrue(select_test_class(True, None).endswith(
            ".DetectorRuntimeSmokeTest#scanSelectedDetectorTwice"))
        self.assertTrue(select_test_class(False, None).endswith(
            ".InstrumentationBootstrapTest#testRuntimeIsIndependentOfTargetApk"))
        with self.assertRaises(RuntimeError):
            select_test_class(False, "positive")

    def test_built_debug_pair_resolves_runner_dependencies(self):
        root = Path(__file__).resolve().parents[2] / "app/build/outputs/apk"
        if not (root / "debug/output-metadata.json").is_file() or not (root / "androidTest/debug/output-metadata.json").is_file():
            self.skipTest("Debug APK pair not built")
        validate_runner_dependencies(apk_from_metadata(root / "debug"),
                                     apk_from_metadata(root / "androidTest/debug"), debuggable=True)


if __name__ == "__main__":
    unittest.main()
