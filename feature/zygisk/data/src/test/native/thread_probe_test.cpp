// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/thread_probe.h"

#include <cassert>

using duckdetector::zygisk::is_suspicious_thread_name;

int main() {
    // Truncated 15-char Linux task comm ("DuckAllPass-wor") and full names (case-insensitive).
    assert(is_suspicious_thread_name("DuckAllPass-wor"));
    assert(is_suspicious_thread_name("DuckAllPass"));
    assert(is_suspicious_thread_name("duckallpass-worker-1"));
    assert(is_suspicious_thread_name("DUCKALLPASS"));

    // Existing signatures remain active.
    assert(is_suspicious_thread_name("zygisk-daemon"));
    assert(is_suspicious_thread_name("MagiskWorker"));
    assert(is_suspicious_thread_name("riru_thread"));
    assert(is_suspicious_thread_name("XposedHelper"));

    // Boundary and negative controls.
    assert(!is_suspicious_thread_name(""));
    assert(!is_suspicious_thread_name("Binder:1234_2"));
    assert(!is_suspicious_thread_name("RenderThread"));
    assert(!is_suspicious_thread_name("DuckDetector-IO"));
    assert(!is_suspicious_thread_name("allpass-work"));
    return 0;
}
