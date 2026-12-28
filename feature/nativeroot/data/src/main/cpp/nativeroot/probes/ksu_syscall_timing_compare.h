/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email
 * Eltavine <me@eltavine.com>.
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

#include <algorithm>
#include <array>
#include <cstdint>

namespace nativeroot {
// The decompiled ARM64 check sorts each 10,000-element distribution
// independently before doing an unsigned, element-wise comparison.
constexpr size_t kSyscallTimingSamples = 10000;
constexpr uint32_t kSyscallTimingThreshold = 7000;
// A steady-frequency same-syscall control (fchownat vs fchownat) produces
// near-zero rank anomalies; a CPU frequency step pushes it well past 1000.
constexpr uint32_t kSyscallTimingMaxControlAnomalies = 1000;
constexpr uint32_t kSyscallTimingMaxAttempts = 3;

struct SyscallTimingRunQuality {
  uint64_t freq_before_khz = 0;
  uint64_t freq_after_khz = 0;
  uint32_t control_anomalies = 0;
};

inline uint32_t count_sorted_syscall_timing_anomalies(
    const std::array<uint64_t, kSyscallTimingSamples> &sorted_a,
    const std::array<uint64_t, kSyscallTimingSamples> &sorted_b) {
  uint32_t anomalies = 0;
  for (size_t i = 0; i < kSyscallTimingSamples; ++i) {
    // Match the original uint64 NEON comparison exactly, including
    // the defined unsigned wraparound of the +1 operand.
    if (sorted_a[i] > sorted_b[i] + uint64_t{1})
      ++anomalies;
  }
  return anomalies;
}

inline uint32_t count_syscall_timing_anomalies(
    std::array<uint64_t, kSyscallTimingSamples> &access,
    std::array<uint64_t, kSyscallTimingSamples> &chown) {
  std::sort(access.begin(), access.end());
  std::sort(chown.begin(), chown.end());
  return count_sorted_syscall_timing_anomalies(access, chown);
}

inline uint32_t count_bidirectional_control_anomalies(
    const std::array<uint64_t, kSyscallTimingSamples> &sorted_before,
    const std::array<uint64_t, kSyscallTimingSamples> &sorted_after) {
  return std::max(
      count_sorted_syscall_timing_anomalies(sorted_before, sorted_after),
      count_sorted_syscall_timing_anomalies(sorted_after, sorted_before));
}

constexpr bool syscall_timing_frequency_stepped(uint64_t before_khz,
                                                uint64_t after_khz) {
  return before_khz > 0 && after_khz > 0 && before_khz != after_khz;
}

constexpr bool syscall_timing_run_valid(const SyscallTimingRunQuality &quality) {
  return !syscall_timing_frequency_stepped(quality.freq_before_khz,
                                           quality.freq_after_khz) &&
         quality.control_anomalies <= kSyscallTimingMaxControlAnomalies;
}

constexpr bool syscall_timing_positive(uint32_t count) {
  return count > kSyscallTimingThreshold;
}
} // namespace nativeroot
