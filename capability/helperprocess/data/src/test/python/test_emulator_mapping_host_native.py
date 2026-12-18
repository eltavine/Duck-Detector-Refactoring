#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the virtualization maps filter with synthetic procfs records."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[2]


class EmulatorMappingTest(unittest.TestCase):
    def test_emulator_mappings(self):
        compiler = os.environ.get("CXX") or shutil.which("clang++") or shutil.which("g++")
        self.assertIsNotNone(compiler, "A C++ compiler is required")
        with tempfile.TemporaryDirectory(prefix="emulator-mapping-test-") as directory:
            binary = Path(directory) / "emulator-mapping-observation-test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(SRC / "main/cpp"),
                str(SRC / "test/cpp/emulator_mapping_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
