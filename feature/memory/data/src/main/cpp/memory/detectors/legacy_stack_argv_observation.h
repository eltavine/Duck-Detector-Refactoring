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

#ifndef DUCKDETECTOR_MEMORY_LEGACY_STACK_ARGV_OBSERVATION_H
#define DUCKDETECTOR_MEMORY_LEGACY_STACK_ARGV_OBSERVATION_H
#include "memory/common/types.h"
#include <cstdint>
#include <vector>

namespace duckdetector::memory {
inline constexpr uint64_t kZygiskOldTryStackMarker = UINT64_C(0x797274);
inline constexpr uint64_t kZygiskOldDebugRamdiskStackMarker = UINT64_C(0x725f67756265642f);
// This reproduces NativeTest's argv[-7] marker only if the actual linker
// constructor supplied a validated initial argv pointer in the main stack.
std::vector<Finding> inspect_legacy_argv_stack(const std::vector<MapEntry>& maps);
}
#endif
