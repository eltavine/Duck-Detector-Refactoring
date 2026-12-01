"""The link-time seal must survive stripping and reject changed executable bytes."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import importlib.util

ROOT = Path(__file__).resolve().parents[6]
SPEC = importlib.util.spec_from_file_location("patcher", ROOT / "sdk/runtime/src/main/cpp/patch_text_checksum.py")
PATCHER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PATCHER)

class BuildTextChecksumTest(unittest.TestCase):
    def test_seal_strip_and_detect_text_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            elf = Path(tmp) / "libtest.so"
            subprocess.run([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-x", "c", "-", "-o", str(elf)],
                           input='__attribute__((used,section(".duck_text_crc"))) const unsigned record[36]={0x44435243}; int f(void){return 42;}',
                           text=True, check=True)
            PATCHER.seal(elf)
            subprocess.run(["strip", "--strip-unneeded", str(elf)], check=True)
            PATCHER.seal(elf, True)
            # Mutate the .text bytes in a temporary copy, never a device or built APK.
            import struct
            data = bytearray(elf.read_bytes())
            eh = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
            for i in range(eh[11]):
                sec = struct.unpack_from("<IIQQQQIIQQ", data, eh[5] + i * eh[10])
                if sec[2] & 6 == 6 and sec[5]:
                    data[sec[4]] ^= 1
                    break
            elf.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                PATCHER.seal(elf, True)

    def test_actual_runtime_verifier(self):
        memory = ROOT / "feature/memory/data/src/main/cpp"
        common = ROOT / "core/native/src/main/cpp"
        source = r"""
#include "memory/detectors/build_text_checksum.h"
#include <cerrno>
#include <unistd.h>
static bool fail_read = false;
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __wrap_write(int fd, const void* data, size_t size) {
    if (fail_read) { errno = EFAULT; return -1; }
    return __real_write(fd, data, size);
}
// Bytes in an allocated executable section that is never executed.
asm(".pushsection .duck_fixture,\"ax\",@progbits\n"
    ".byte 0x71,0xe9,0xd3,0xa7,0x93,0x6d,0x51,0x2b\n"
    ".popsection\n");
extern "C" int fixture_verify(int fail) {
    fail_read = fail != 0;
    return static_cast<int>(duckdetector::memory::verify_build_text_checksum());
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            elf = directory / "libverify.so"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-shared", "-fPIC",
                            "-I", str(memory), "-I", str(common),
                            str(memory / "memory/detectors/build_text_checksum.cpp"),
                            "-x", "c++", "-", "-Wl,--wrap=write", "-ldl", "-o", str(elf)],
                           input=source, text=True, check=True)
            def verify(path, fail, expected):
                # A fresh loader per case avoids dlopen reusing a mapped image.
                import sys
                subprocess.run([sys.executable, "-c",
                    "import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); "
                    "assert lib.fixture_verify(int(sys.argv[2])) == int(sys.argv[3])",
                    str(path), str(fail), str(expected)], check=True)
            # SelfTextVerification: unavailable=0, matched=1, modified=2.
            verify(elf, 0, 0)
            PATCHER.seal(elf)
            subprocess.run(["strip", "--strip-unneeded", str(elf)], check=True)
            verify(elf, 0, 1)
            verify(elf, 1, 0)
            raw = bytearray(elf.read_bytes())
            marker = bytes.fromhex("71e9d3a7936d512b")
            self.assertEqual(raw.count(marker), 1)
            raw[raw.index(marker)] ^= 1
            modified = directory / "libmodified.so"
            modified.write_bytes(raw)
            verify(modified, 0, 2)

if __name__ == "__main__":
    unittest.main()
