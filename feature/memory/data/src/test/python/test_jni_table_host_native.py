# SPDX-License-Identifier: Apache-2.0
"""Exercise the production reader using the JNI 1.6 layout common to OpenJDK and Android."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class JniTableTest(unittest.TestCase):
    def test_table_origins_and_coverage(self):
        owner = Path(__file__).resolve().parents[3]
        root = owner.parents[2]
        javac = shutil.which("javac")
        self.assertTrue(javac or os.getenv("JAVA_HOME"))
        jdk = Path(os.environ["JAVA_HOME"]) if os.getenv("JAVA_HOME") else Path(javac).resolve().parents[1]
        cpp = owner / "src/main/cpp"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "jni-tables"
            extra = []
            if sys.platform == "darwin":
                # Darwin lacks pipe2. No signals or forks are used by the fixture.
                compat = Path(tmp) / "darwin.h"
                compat.write_text("""
#include <fcntl.h>
#include <unistd.h>
#define TEMP_FAILURE_RETRY(x) (x)
inline int pipe2(int *fds, int) {
    if (pipe(fds) != 0) return -1;
    for (int j = 0; j < 2; ++j) fcntl(fds[j], F_SETFL, O_NONBLOCK);
    return 0;
}
""")
                extra = ["-include", str(compat)]
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++20", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=undefined", "-fno-sanitize-recover=undefined",
                "-DJNINativeInterface=JNINativeInterface_", "-DJNIInvokeInterface=JNIInvokeInterface_",
                "-I", str(jdk / "include"), "-I", str(jdk / "include" / sys.platform),
                "-I", str(cpp), "-I", str(root / "core/native/src/main/cpp"), *extra,
                str(cpp / "memory/detectors/jni_table_observation.cpp"),
                str(owner / "src/test/native/jni_table_observation_test.cpp"),
                "-o", str(target)], check=True)
            subprocess.run([str(target)], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
