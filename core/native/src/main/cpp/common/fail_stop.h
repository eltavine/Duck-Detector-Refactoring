/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <atomic>

namespace duckdetector::common {

// Process-local policy; a persisted app preference initializes it before detector scans start.
inline std::atomic<bool> g_fail_stop_enabled{true};

inline bool fail_stop_enabled() {
    return g_fail_stop_enabled.load(std::memory_order_relaxed);
}

inline void set_fail_stop_enabled(bool enabled) {
    g_fail_stop_enabled.store(enabled, std::memory_order_relaxed);
}

/**
 * Voluntary fail-stop for continuous self-integrity checks.
 *
 * Only the AArch64 sequence comes from NativeTest's Crash(). Both Arm paths overwrite
 * the stack pointer and link register; other targets use the compiler's trap instruction.
 */
#if defined(__aarch64__)
[[noreturn]] [[gnu::always_inline]] inline void fail_stop() {
    __asm__ volatile(
            "adr x0, 0x0 \n"
            "mov x1, 0xffff0000ffff \n"
            "mul x0, x0, x1 \n"
            "mov x1, 0x0 \n"
            "mov sp, x0 \n"
            "mov x30, x0 \n"
            "br x0 \n"
            );
    __builtin_unreachable();
}
#else
[[noreturn]] [[gnu::always_inline]] inline void fail_stop() {
#if defined(__arm__)
    /* ARM32 (armeabi-v7a): derive a 0xffxxxxxx target from PC, overwrite sp and lr,
     * then branch without returning. */
    __asm__ volatile(
            "mov r0, pc \n"
            "mov r1, #0xff \n"
            "orr r0, r0, r1, lsl #24 \n"
            "mov sp, r0 \n"
            "mov lr, r0 \n"
            "bx r0 \n"
            ::: "r0", "r1", "lr", "memory");
    __builtin_unreachable();
#else
    __builtin_trap();
#endif
}
#endif

}  // namespace duckdetector::common
