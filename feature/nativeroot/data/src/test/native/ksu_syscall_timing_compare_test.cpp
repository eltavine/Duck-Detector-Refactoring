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

#include "../../main/cpp/nativeroot/probes/ksu_syscall_timing_compare.h"
#include <cassert>
#include <limits>

int main() {
  using namespace nativeroot;
  std::array<uint64_t, kSyscallTimingSamples> a{}, b{};
  a.fill(100);
  b.fill(100);
  assert(count_syscall_timing_anomalies(a, b) == 0);
  assert(!syscall_timing_positive(0));
  assert(!syscall_timing_positive(7000));
  assert(syscall_timing_positive(7001));
  assert(syscall_timing_positive(10000));
  for (int i = 0; i < 7000; ++i)
    a[i] = 102;
  assert(count_syscall_timing_anomalies(a, b) == 7000);
  a[0] = 102;
  assert(count_syscall_timing_anomalies(a, b) == 7001);
  // Two separately sorted distributions, not acquisition-order pairs.
  a.fill(10);
  b.fill(10);
  a[0] = 0;
  b[9999] = 0;
  assert(count_syscall_timing_anomalies(a, b) == 0);
  // A difference of exactly one counter tick must not count.
  a.fill(101);
  b.fill(100);
  assert(count_syscall_timing_anomalies(a, b) == 0);
  // Original unsigned NEON add wraps at UINT64_MAX.
  a.fill(9);
  b.fill(std::numeric_limits<uint64_t>::max());
  assert(count_syscall_timing_anomalies(a, b) == 10000);

  // Bidirectional same-syscall control detects both frequency ramp-up and ramp-down.
  a.fill(9);
  b.fill(4);
  assert(count_bidirectional_control_anomalies(a, b) == 10000);
  assert(count_bidirectional_control_anomalies(b, a) == 10000);
  assert(syscall_timing_frequency_stepped(883200, 1132800));
  assert(!syscall_timing_frequency_stepped(883200, 883200));
  assert(!syscall_timing_frequency_stepped(0, 1132800));
  assert(!syscall_timing_run_valid(SyscallTimingRunQuality{883200, 1132800, 0}));
  assert(!syscall_timing_run_valid(
      SyscallTimingRunQuality{883200, 883200, kSyscallTimingMaxControlAnomalies + 1}));
  assert(syscall_timing_run_valid(
      SyscallTimingRunQuality{883200, 883200, kSyscallTimingMaxControlAnomalies}));
  assert(syscall_timing_run_valid(SyscallTimingRunQuality{0, 0, 20}));
}
