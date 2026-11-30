#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

OWNER = Path(__file__).resolve().parents[3]
ROOT = Path(__file__).resolve().parents[6]

class MapIdentityTests(unittest.TestCase):
    def test_complete_scan(self):
        cpp = OWNER / "src/main/cpp"
        cxx = shutil.which("c++")
        self.assertIsNotNone(cxx)
        with tempfile.TemporaryDirectory(prefix="duck-native-map-parity-") as tmp:
            target = Path(tmp) / "map-parity"
            subprocess.run([cxx, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-I", str(cpp), "-I", str(ROOT / "core/native/src/main/cpp"),
                str(cpp / "memory/common/maps_reader.cpp"),
                str(cpp / "memory/detectors/legacy_map_identity_detector.cpp"),
                str(OWNER / "src/test/native/legacy_map_identity_detector_test.cpp"),
                "-o", str(target)], check=True)
            subprocess.run([str(target)], check=True)

if __name__ == "__main__":
    unittest.main()
