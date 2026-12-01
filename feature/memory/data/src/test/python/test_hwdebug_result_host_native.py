"""Native regression for ARM64 encoding and sticky positive evidence."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

class HwdebugResultTest(unittest.TestCase):
    def test_original_encoding_and_positive_precedence(self):
        cpp = Path(__file__).resolve().parents[2] / "main/cpp"
        source = r"""
#include "memory/detectors/hwdebug_result.h"
#include <cassert>
using namespace duckdetector::memory::hwdebug;
int main() {
    static_assert(disabled_control(false) == 0x24);
    static_assert(disabled_control(true) == 0x2c);
    Sample s{};
    s.configured = 1;
    s.get_watch_error = EIO;
    assert(has_positive(s));
    s = {};
    s.set_break_error = ENOSPC;
    s.post_break_error = EIO;
    assert(has_positive(s));
    s = {};
    s.post_configured = 6;
    assert(!has_positive(s));
    s.get_break_error = EIO;
    assert(!has_positive(s));
    assert(classify(s, true, true) == Outcome::kInitialUnavailable);
    s = {};
    s.break_count = 6; s.watch_count = 4; s.active_set_attempted = 2;
    s.post_configured = 10;
    assert(classify(s, true, true) == Outcome::kMatched);
    assert(classify(s, false, true) == Outcome::kUnavailable);
    assert(classify(s, true, false) == Outcome::kInitialUnavailable);
    s.post_watch_error = EIO;
    assert(classify(s, true, true) == Outcome::kSetUnavailable);
    s.configured = 1;
    assert(classify(s, true, false) == Outcome::kAnomaly);
    s.configured = 0; s.set_break_error = ENOSPC;
    assert(classify(s, true, false) == Outcome::kAnomaly);
    assert(classify(s, false, false) == Outcome::kUnavailable);
    s = {}; s.get_break_error = EINVAL; s.get_watch_error = EINVAL;
    assert(classify(s, true, true) == Outcome::kNotApplicable);
    s.get_watch_error = 0; s.watch_count = 4; s.active_set_attempted = 1;
    assert(classify(s, true, true) == Outcome::kMatched);
    s.active_set_attempted = 0;
    assert(classify(s, true, true) == Outcome::kSetUnavailable);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "hwdebug"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-I", str(cpp),
                            "-x", "c++", "-", "-o", str(exe)], input=source, text=True, check=True)
            subprocess.run([str(exe)], check=True)

if __name__ == "__main__":
    unittest.main()
