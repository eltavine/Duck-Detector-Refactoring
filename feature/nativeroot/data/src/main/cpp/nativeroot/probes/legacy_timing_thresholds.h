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
#include <cmath>
#include <cstdint>

namespace duckdetector::nativeroot::legacy_timing {
inline constexpr double kDelayedSyscallRatio = 1.1;
inline constexpr double kAPatchRatio = 2.0;
inline constexpr int kSulistGroups = 5;
inline constexpr int kSulistChildren = 5;
inline constexpr int kSulistDifference = 2 * kSulistChildren;
inline constexpr int kSyscallGroups = 20;
inline constexpr int kCallsPerGroup = 10;

enum class Threshold { kUnavailable, kBelow, kMet };

inline Threshold inclusive_ratio(double ratio, double cutoff) {
  if (!std::isfinite(ratio) || ratio <= 0.0)
    return Threshold::kUnavailable;
  return ratio >= cutoff ? Threshold::kMet : Threshold::kBelow;
}

// NativeTest compares the sum of the central two samples in each sorted group.
inline Threshold delayed_syscall(std::array<uint64_t, kSyscallGroups> statx,
                                 std::array<uint64_t, kSyscallGroups> fstatat,
                                 double &ratio) {
  ratio = 0;
  if (std::ranges::find(statx, uint64_t{0}) != statx.end() ||
      std::ranges::find(fstatat, uint64_t{0}) != fstatat.end())
    return Threshold::kUnavailable;
  std::ranges::sort(statx);
  std::ranges::sort(fstatat);
  constexpr auto mid = kSyscallGroups / 2;
  ratio = (static_cast<double>(fstatat[mid - 1]) + fstatat[mid]) /
          (static_cast<double>(statx[mid - 1]) + statx[mid]);
  return inclusive_ratio(ratio, kDelayedSyscallRatio);
}

// NativeTest FindAPatch: independently sort the 20 ten-syscall durations
// and compare the sums of both central samples, not means or percentiles.
inline Threshold apatch_timing(std::array<uint64_t, kSyscallGroups> auth,
                               std::array<uint64_t, kSyscallGroups> control,
                               double &ratio) {
  ratio = 0;
  if (std::ranges::find(auth, uint64_t{0}) != auth.end() ||
      std::ranges::find(control, uint64_t{0}) != control.end())
    return Threshold::kUnavailable;
  std::ranges::sort(auth);
  std::ranges::sort(control);
  constexpr size_t mid = kSyscallGroups / 2;
  const double denom = static_cast<double>(control[mid - 1]) + control[mid];
  if (denom <= 0)
    return Threshold::kUnavailable;
  ratio = (static_cast<double>(auth[mid - 1]) + auth[mid]) / denom;
  return inclusive_ratio(ratio, kAPatchRatio);
}

inline Threshold sulist(int trigger, int control) {
  constexpr int total = kSulistGroups * kSulistChildren;
  if (trigger < 0 || trigger > total || control < 0 || control > total)
    return Threshold::kUnavailable;
  return trigger - control >= kSulistDifference ? Threshold::kMet
                                                : Threshold::kBelow;
}
} // namespace duckdetector::nativeroot::legacy_timing
