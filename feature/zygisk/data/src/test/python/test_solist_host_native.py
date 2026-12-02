#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify SoList dl_iterate_phdr linker counter and block-allocator accounting."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

OWNER = Path(__file__).resolve().parents[3]
ROOT = Path(__file__).resolve().parents[6]


class SoListCounterTest(unittest.TestCase):
    def test_solist_linker_counters(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        cpp = OWNER / "src/main/cpp"
        with tempfile.TemporaryDirectory(prefix="zygisk-solist-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(cpp), "-I", str(ROOT / "core/native/src/main/cpp"),
                str(cpp / "zygisk/probes/solist_analysis.cpp"),
                str(cpp / "zygisk/probes/solist_probe.cpp"),
                str(OWNER / "src/test/native/solist_probe_test.cpp"), "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
