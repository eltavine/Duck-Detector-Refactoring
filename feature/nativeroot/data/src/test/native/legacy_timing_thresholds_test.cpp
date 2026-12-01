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

#include "nativeroot/probes/legacy_timing_thresholds.h"
#include <cassert>
#include <limits>

using namespace duckdetector::nativeroot::legacy_timing;

int main() {
  for (double cutoff : {kDelayedSyscallRatio, kAPatchRatio}) {
    assert(inclusive_ratio(std::nextafter(cutoff, 0.0), cutoff) ==
           Threshold::kBelow);
    assert(inclusive_ratio(cutoff, cutoff) == Threshold::kMet);
    assert(inclusive_ratio(std::nextafter(cutoff, 3.0), cutoff) ==
           Threshold::kMet);
    assert(inclusive_ratio(0, cutoff) == Threshold::kUnavailable);
    assert(inclusive_ratio(std::numeric_limits<double>::quiet_NaN(), cutoff) ==
           Threshold::kUnavailable);
  }
  assert(sulist(9, 0) == Threshold::kBelow);
  assert(sulist(10, 0) == Threshold::kMet);
  assert(sulist(25, 15) == Threshold::kMet);
  assert(sulist(0, 25) == Threshold::kBelow);
  assert(sulist(26, 0) == Threshold::kUnavailable);
  std::array<uint64_t, kSyscallGroups> a{}, b{};
  a.fill(100);
  b.fill(110);
  b[0] = 9999; // Outlier must not change median.
  double ratio{};
  assert(delayed_syscall(a, b, ratio) == Threshold::kMet);
  assert(ratio == 1.1);
  b.fill(109);
  assert(delayed_syscall(a, b, ratio) == Threshold::kBelow);
  a[0] = 0;
  assert(delayed_syscall(a, b, ratio) == Threshold::kUnavailable);
  std::array<uint64_t, kSyscallGroups> auth{}, control{};
  auth.fill(200);
  control.fill(100);
  assert(apatch_timing(auth, control, ratio) == Threshold::kMet);
  assert(ratio == 2.0);
  auth.fill(199);
  assert(apatch_timing(auth, control, ratio) == Threshold::kBelow);
  auth.fill(200);
  auth[0] = 50000;
  assert(apatch_timing(auth, control, ratio) == Threshold::kMet);
  auth[0] = 0;
  assert(apatch_timing(auth, control, ratio) == Threshold::kUnavailable);
}
