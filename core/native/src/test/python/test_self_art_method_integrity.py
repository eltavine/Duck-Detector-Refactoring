#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify dynamic ArtMethod stride/layout inference and Track A/B integrity checks."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[5]


class SelfArtMethodIntegrityTest(unittest.TestCase):
    def test_self_art_method_integrity(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix="self-art-method-integrity-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(ROOT / "core/native/src/main/cpp"),
                str(ROOT / "core/native/src/main/cpp/common/self_art_method_integrity.cpp"),
                str(ROOT / "core/native/src/test/cpp/self_art_method_integrity_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
