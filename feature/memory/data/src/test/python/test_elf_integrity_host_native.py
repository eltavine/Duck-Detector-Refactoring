#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify ELF .text CRC split-VMA & FD-exhaustion handling and jump-scan ABI flags."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

OWNER = Path(__file__).resolve().parents[3]
ROOT = Path(__file__).resolve().parents[6]


class ElfIntegrityAndJumpHostNativeTest(unittest.TestCase):
    @unittest.skipUnless(Path("/usr/include/link.h").exists(), "Requires POSIX/ELF headers on host")
    def test_split_vma_fd_exhaustion_and_abi_support(self):
        compiler = shutil.which("c++")
        self.assertIsNotNone(compiler)
        cpp = OWNER / "src/main/cpp"
        with tempfile.TemporaryDirectory(prefix="memory-elf-integrity-") as directory:
            binary = Path(directory) / "test"
            subprocess.run([
                compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(cpp), "-I", str(ROOT / "core/native/src/main/cpp"),
                str(cpp / "memory/common/maps_reader.cpp"),
                str(cpp / "memory/detectors/external_process_crc.cpp"),
                str(cpp / "memory/detectors/external_elf_integrity_detector.cpp"),
                str(cpp / "memory/detectors/inline_jump_detector.cpp"),
                str(OWNER / "src/test/native/elf_integrity_and_jump_test.cpp"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
