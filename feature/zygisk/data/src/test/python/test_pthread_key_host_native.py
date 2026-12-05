#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise Bionic pthread_key table parsing and evidence without host libc assumptions."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

OWNER = Path(__file__).resolve().parents[3]
ROOT = Path(__file__).resolve().parents[6]


class PthreadKeyEvidenceTest(unittest.TestCase):
    def test_key_table_evidence_and_fail_closed_validation(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        cpp = OWNER / "src/main/cpp"
        with tempfile.TemporaryDirectory(prefix="zygisk-pthread-key-ev-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(cpp), "-I", str(ROOT / "core/native/src/main/cpp"),
                str(cpp / "zygisk/probes/pthread_key/key_evidence.cpp"),
                str(OWNER / "src/test/native/pthread_key_evidence_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)

    @unittest.skipUnless(
        Path("/usr/include/elf.h").exists(),
        "Host has no ELF headers; run this fixture with the Android NDK on an AVD",
    )
    def test_private_key_map_elf_symbol_locator(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        cpp = OWNER / "src/main/cpp"
        with tempfile.TemporaryDirectory(prefix="zygisk-pthread-key-elf-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(cpp),
                str(cpp / "zygisk/probes/pthread_key/key_objects.cpp"),
                str(OWNER / "src/test/native/pthread_key_objects_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
