"""Real pipe copies across a protected page preserve a readable prefix."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class PipeMemoryReaderTest(unittest.TestCase):
    def test_partial_copy_and_reuse(self):
        include = Path(__file__).resolve().parents[2] / "main/cpp"
        source = r"""
#include "common/pipe_memory_reader.h"
#include <cassert>
#include <cstring>
#include <sys/mman.h>
#include <vector>
using duckdetector::common::PipeMemoryReader;
int main() {
    const size_t page = sysconf(_SC_PAGESIZE);
    auto* ptr = static_cast<unsigned char*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    assert(ptr != MAP_FAILED);
    memset(ptr, 0x53, page * 2);
    assert(mprotect(ptr + page, page, PROT_NONE) == 0);
    PipeMemoryReader reader;
    assert(reader.available());
    std::vector<uint8_t> out(page * 2, 0);
    auto address = reinterpret_cast<uintptr_t>(ptr);
    assert(reader.read_prefix(address, page * 2, out.data()) == page);
    for (size_t i = 0; i < page; ++i) assert(out[i] == 0x53);
    for (size_t i = page; i < page * 2; ++i) assert(out[i] == 0);
    assert(!reader.read(address, page * 2, out.data()));
    assert(reader.read_prefix(address + page, page, out.data()) == 0);
    assert(reader.read(address, page, out.data()));
    assert(munmap(ptr, page * 2) == 0);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "pipe-test"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-I", str(include),
                            "-x", "c++", "-", "-o", str(binary)],
                           input=source, text=True, check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
