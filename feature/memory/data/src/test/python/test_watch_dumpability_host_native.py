"""Exercise actual watch-registration RAII using controlled syscall results."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class WatchDumpabilityTest(unittest.TestCase):
    def test_registration_and_restoration(self):
        include = Path(__file__).resolve().parents[2] / "main/cpp"
        source = r"""
#include "memory/detectors/watch_dumpability.h"
#include <cassert>
#include <cstdarg>
#include <initializer_list>
#include <vector>
using duckdetector::memory::ScopedWatchDumpability;
struct Call { int operation, result, error; };
static std::vector<Call> calls;
static size_t cursor;
static int invoke(int operation) {
    assert(cursor < calls.size());
    auto call = calls[cursor++];
    assert(call.operation == operation);
    errno = call.error;
    return call.result;
}
extern "C" int __wrap_inotify_add_watch(int, const char*, uint32_t mask) {
    assert(mask == IN_ACCESS);
    return invoke(0);
}
extern "C" int __wrap_prctl(int operation, ...) {
    if (operation == PR_GET_DUMPABLE) return invoke(1);
    assert(operation == PR_SET_DUMPABLE);
    va_list args; va_start(args, operation);
    const auto value = va_arg(args, long); va_end(args);
    assert(value == 0 || value == 1);
    return invoke(value == 1 ? 2 : 3);
}
static void check(std::initializer_list<Call> script, int result, int error,
                  int restore_error = 0, bool unwind = false, bool second = false) {
    calls = script; cursor = 0;
    std::atomic<int> restored{0};
    try {
        ScopedWatchDumpability guard(restored);
        assert(guard.add(10, "/fixture") == result);
        if (result < 0) assert(errno == error);
        if (second) assert(guard.add(10, "/another") == 8);
        if (unwind) throw 1;
    } catch (int) { assert(unwind); }
    assert(cursor == calls.size());
    assert(restored.load() == restore_error);
}
int main() {
    check({{0,7,0}}, 7, 0);
    check({{0,-1,ENOENT}}, -1, ENOENT);
    check({{0,-1,EACCES},{1,1,0}}, -1,EACCES);
    check({{0,-1,EACCES},{1,2,0}}, -1,EACCES);
    check({{0,-1,EACCES},{1,-1,EIO}}, -1,EACCES);
    check({{0,-1,EACCES},{1,0,0},{2,-1,EPERM}}, -1,EPERM);
    check({{0,-1,EACCES},{1,0,0},{2,0,0},{0,7,0},{3,0,0}},7,0);
    check({{0,-1,EACCES},{1,0,0},{2,0,0},{0,-1,ENOENT},{3,0,0}},-1,ENOENT);
    check({{0,-1,EACCES},{1,0,0},{2,0,0},{0,7,0},{3,-1,EPERM}},7,0,EPERM);
    check({{0,-1,EACCES},{1,0,0},{2,0,0},{0,7,0},{3,0,0}},7,0,0,true);
    check({{0,-1,EACCES},{1,0,0},{2,0,0},{0,7,0},{0,8,0},{3,0,0}},7,0,0,false,true);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "watch-test"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-I", str(include),
                            "-x", "c++", "-", "-Wl,--wrap=prctl", "-Wl,--wrap=inotify_add_watch",
                            "-o", str(binary)], input=source, text=True, check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
