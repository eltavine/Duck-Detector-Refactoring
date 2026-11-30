#!/usr/bin/env python3
"""Regression fixtures for the parser shared by SystemProperties and CustomROM."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[6]
SOURCE = ROOT / "capability/systemproperties/data/src/main/cpp"

class PropAreaHostTest(unittest.TestCase):
    def test_serialized_layouts(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            (temp / "sys").mkdir()
            (temp / "sys/system_properties.h").write_text("#pragma once\n#define PROP_VALUE_MAX 92\n")
            binary = temp / "prop_area_test"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-I" + str(temp), "-I" + str(SOURCE),
                str(Path(__file__).with_name("prop_area_fixture.cpp")),
                str(SOURCE / "systemproperties/prop_area_parser.cpp"),
                str(SOURCE / "systemproperties/prop_area_file.cpp"), "-o", str(binary)], check=True)
            subprocess.run([str(binary), str(temp / "property_info")], check=True)

if __name__ == "__main__":
    unittest.main()
