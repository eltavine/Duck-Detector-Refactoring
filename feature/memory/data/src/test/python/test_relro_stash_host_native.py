#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify PT_GNU_RELRO anonymous remap + stashed backup VMA detection."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

OWNER = Path(__file__).resolve().parents[3]
ROOT = Path(__file__).resolve().parents[6]


class RelroStashDetectorTest(unittest.TestCase):
    def test_relro_vma_stashes_and_benign_remaps(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        cpp = OWNER / "src/main/cpp"
        with tempfile.TemporaryDirectory(prefix="memory-relro-stash-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(OWNER / "src/test/native/include"), "-I", str(cpp),
                "-I", str(ROOT / "core/native/src/main/cpp"),
                str(cpp / "memory/common/maps_reader.cpp"),
                str(cpp / "memory/detectors/relro_stash_detector.cpp"),
                str(OWNER / "src/test/native/relro_stash_detector_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
