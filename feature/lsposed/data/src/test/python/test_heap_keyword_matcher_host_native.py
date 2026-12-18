#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify LSPosed heap keyword matching including DuckBypassModule and BaselineRaw."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[6]


class HeapKeywordMatcherHostNativeTest(unittest.TestCase):
    def test_heap_keywords(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix="heap-keyword-matcher-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(ROOT / "feature/lsposed/data/src/main/cpp"),
                str(ROOT / "feature/lsposed/data/src/test/native/heap_keyword_matcher_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
