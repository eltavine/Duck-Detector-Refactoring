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

#include "memory/detectors/legacy_stack_argv_observation.h"
#include "memory/common/native_copy.h"
#include "memory/common/page_access.h"
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace {
std::atomic<uintptr_t> initial_argv_address{0};
}

// Bionic's linker passes (argc, argv, envp) to init-array constructors.
// AOSP bionic/linker/linker_soinfo.cpp:call_function(). Never dereference
// the constructor arguments: they may be unavailable on other loaders.
__attribute__((constructor(101), used)) static void
capture_initial_argv(int argc, char **argv, char **) {
  if (argc > 0 && argc < 4096 && argv != nullptr) {
    initial_argv_address.store(reinterpret_cast<uintptr_t>(argv),
                               std::memory_order_relaxed);
  }
}

namespace duckdetector::memory {
namespace {
std::vector<Finding> result(const char *label, std::string detail,
                            copy::CopyText labelCopy, copy::CopyText detailCopy,
                            FindingSeverity severity = FindingSeverity::kLow,
                            FindingCoverage coverage = FindingCoverage::kUnspecified) {
  return {{.section = "MAPS",
           .category = "LEGACY_ZYGISK_ARGV",
           .label = label,
           .detail = std::move(detail),
           .severity = severity,
           .coverage = coverage,
           .label_copy = std::move(labelCopy),
           .detail_copy = std::move(detailCopy)}};
}
} // namespace

std::vector<Finding>
inspect_legacy_argv_stack(const std::vector<MapEntry> &maps) {
  const uintptr_t argv = initial_argv_address.load(std::memory_order_relaxed);
  const uintptr_t byte_count = sizeof(uintptr_t) * 7;
  if (!argv || argv < byte_count) {
    return result(
        "Legacy Zygisk stack unavailable",
        "Initial argv constructor address was not supplied by this loader.",
        copy::ZygiskStackUnavailable(), copy::ZygiskDetailArgvMissing(),
        FindingSeverity::kLow, FindingCoverage::kIncomplete);
  }
  const uintptr_t address = argv - byte_count;
  bool verified_stack = false;
  for (const auto &map : maps) {
    if (map.path == "[stack]" && map.readable && map.start <= address &&
        address < map.end && map.end - address >= sizeof(uintptr_t) &&
        map.start <= argv && argv < map.end) {
      verified_stack = true;
      break;
    }
  }
  if (!verified_stack) {
    return result(
        "Legacy Zygisk stack unavailable",
        "argv[-7] and argv do not both belong to a readable main-stack VMA.",
        copy::ZygiskStackUnavailable(), copy::ZygiskDetailStackNotValidated(),
        FindingSeverity::kLow, FindingCoverage::kIncomplete);
  }
  PipeMemoryReader reader;
  uintptr_t value = 0;
  if (!reader.available() ||
      !reader.read(address, sizeof(value),
                   reinterpret_cast<uint8_t *>(&value))) {
    return result(
        "Legacy Zygisk stack unavailable",
        "Checked read of argv[-7] failed; not an evaluated negative.",
        copy::ZygiskStackUnavailable(), copy::ZygiskDetailReadFailed(),
        FindingSeverity::kLow, FindingCoverage::kIncomplete);
  }
  const bool matches_try = value == kZygiskOldTryStackMarker;
  const bool matches_debug = value == kZygiskOldDebugRamdiskStackMarker;
  if (matches_try || matches_debug) {
    const auto markerCopy = matches_try ? copy::ZygiskMarkerOldTry()
                                        : copy::ZygiskMarkerOldDebugRamdisk();
    return result(
        "Legacy Zygisk argv marker",
        std::string("NativeTest FindMemory argv[-7] matches the ") +
            (matches_try ? "old try marker." : "old /debug_ramdisk marker."),
        copy::ZygiskArgvMarker(), copy::ZygiskDetailMarkerMatch(markerCopy),
        FindingSeverity::kHigh);
  }
  return result("Legacy Zygisk argv marker absent",
                "Read argv[-7] from the validated initial main stack. "
                "Neither NativeTest legacy marker matched.",
                copy::ZygiskArgvMarkerAbsent(), copy::ZygiskDetailMarkerAbsent());
}
} // namespace duckdetector::memory
