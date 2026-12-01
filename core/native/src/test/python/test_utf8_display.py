#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test UTF-8 display conversion without requiring an Android JNI runtime."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[5]


class Utf8DisplayTest(unittest.TestCase):
    def test_utf8_display(self):
        compiler = os.environ.get("CXX") or shutil.which("clang++") or shutil.which("g++")
        self.assertIsNotNone(compiler, "A C++ compiler is required")
        with tempfile.TemporaryDirectory(prefix="utf8-display-test-") as directory:
            binary = Path(directory) / "utf8-display-test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(ROOT / "core/native/src/main/cpp"),
                str(ROOT / "core/native/src/test/cpp/utf8_display_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
