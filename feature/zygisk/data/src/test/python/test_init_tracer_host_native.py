#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-native UBSan tests for the PID 1 crash_dump syscr solver."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

OWNER = Path(__file__).resolve().parents[3]


class InitTracerSolverHostNativeTest(unittest.TestCase):
    def test_solver_and_proc_io_parser(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        cpp = OWNER / "src/main/cpp"
        with tempfile.TemporaryDirectory(prefix="zygisk-init-tracer-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(cpp),
                str(cpp / "zygisk/probes/init_tracer/solver.cpp"),
                str(OWNER / "src/test/native/init_tracer_solver_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
