#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify suspicious thread-name matching including DuckAllPass markers."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[6]


class ThreadProbeHostNativeTest(unittest.TestCase):
    def test_suspicious_thread_names(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix="thread-probe-test-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(ROOT / "feature/zygisk/data/src/main/cpp"),
                "-I", str(ROOT / "core/native/src/main/cpp"),
                str(ROOT / "feature/zygisk/data/src/main/cpp/zygisk/probes/thread_probe.cpp"),
                str(ROOT / "feature/zygisk/data/src/test/native/thread_probe_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
