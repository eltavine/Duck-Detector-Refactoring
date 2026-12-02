"""Host regression for the native Binder deadline loop."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

class TimingBatchTest(unittest.TestCase):
    def test_deadline_and_incomplete_batches(self):
        include = Path(__file__).resolve().parents[2] / "main/cpp"
        source = r"""
#include "bindertiming/timing_batch.h"
#include <cassert>
using duckdetector::bindertiming::run_timing_batch;
int main() {
    int calls = 0, now = 0;
    assert(!run_timing_batch(100, [&]{ return now < 5; }, [&] {
        ++calls; now += 10; return true;
    }));
    assert(calls == 1);
    calls = 0;
    assert(!run_timing_batch(100, [&]{ return now < 5; }, [&] {
        ++calls; return true;
    }));
    assert(calls == 0);
    now = 0;
    assert(!run_timing_batch(100, [&]{ return now < 100; }, [&] {
        ++now; ++calls; return true;
    }));
    assert(calls == 100); // expiry on the last call still invalidates the batch.
    calls = 0;
    assert(run_timing_batch(100, []{ return true; }, [&] { ++calls; return true; }));
    assert(calls == 100);
    calls = 0;
    assert(!run_timing_batch(100, []{ return true; }, [&] { ++calls; return false; }));
    assert(calls == 1);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "deadline-test"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-I", str(include),
                            "-x", "c++", "-", "-o", str(binary)],
                           input=source, text=True, check=True)
            subprocess.run([str(binary)], check=True)

if __name__ == "__main__":
    unittest.main()
