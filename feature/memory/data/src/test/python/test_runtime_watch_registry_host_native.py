"""Test the monitor's inode identity and shared watch removal policy."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class RuntimeWatchRegistryTest(unittest.TestCase):
    def test_reuse_alias_and_invalidation(self):
        include = Path(__file__).resolve().parents[2] / "main/cpp"
        source = r"""
#include "memory/detectors/runtime_watch_registry.h"
#include <cassert>
#include <vector>
using namespace duckdetector::memory;
int main() {
    RuntimeWatchMap known{{"tid1", {10, 2, 100}}, {"tid2", {10, 2, 100}},
                          {"tid3", {20, 2, 101}}, {"tid4", {30, 2, 102}}};
    std::vector<int> removed;
    auto remove = [&](int wd) { removed.push_back(wd); };
    assert(same_watch_inode(known.at("tid1"), 2, 100));
    assert(!same_watch_inode(known.at("tid1"), 2, 105));
    assert(!same_watch_inode(known.at("tid1"), 3, 100));
    erase_thread_watch(known, 20, known.find("tid1"), remove);
    assert(removed.empty()); // another thread still owns the descriptor
    assert(watch_referenced(known, 20, 10));
    erase_thread_watch(known, 20, known.find("tid2"), remove);
    assert(removed == std::vector<int>{10});
    erase_thread_watch(known, 20, known.find("tid3"), remove);
    assert(removed == std::vector<int>{10}); // self watch still owns it
    assert(watch_referenced(known, 20, 20));
    known.emplace("tid5", RuntimeWatch{30, 2, 102});
    forget_ignored_watch(known, 30);
    assert(known.empty()); // IN_IGNORED invalidates every alias
    known.emplace("tid1", RuntimeWatch{40, 2, 105});
    known.emplace("tid2", RuntimeWatch{40, 2, 105});
    known.emplace("tid3", RuntimeWatch{50, 2, 106});
    while (!known.empty()) erase_thread_watch(known, 20, known.begin(), remove);
    assert((removed == std::vector<int>{10, 40, 50})); // overflow cleanup
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "registry-test"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-I", str(include),
                            "-x", "c++", "-", "-o", str(binary)],
                           input=source, text=True, check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
