#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify native witness crypto vectors, ledger reconciliation, and RGBA seal rendering."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[5]


class WitnessLedgerTest(unittest.TestCase):
    def test_witness_ledger(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        common = ROOT / "core/native/src/main/cpp/common"
        with tempfile.TemporaryDirectory(prefix="witness-ledger-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(ROOT / "core/native/src/main/cpp"),
                str(common / "witness_crypto.cpp"),
                str(common / "witness_ledger.cpp"),
                str(common / "witness_seal_render.cpp"),
                str(ROOT / "core/native/src/test/cpp/witness_ledger_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
