#!/usr/bin/env python3
"""NativeTest-style exact 10k sorted syscall comparison boundary regression."""
import shutil
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
compiler = shutil.which("c++")
assert compiler, "Host C++ compiler required"
with tempfile.TemporaryDirectory(prefix="ksu-syscall-timing-") as directory:
    output = Path(directory) / "compare"
    subprocess.run([compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                    str(root / "ksu_syscall_timing_compare_test.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
print("KSU syscall timing rank comparison and strict 7000 threshold passed")
