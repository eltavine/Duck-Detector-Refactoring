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

#include <cstdint>
#include <string>

namespace duckdetector::nativeroot::superkey_measurement {

constexpr int kAttempts = 4;

// Result of the page-residency measurement across all attempts.
struct SuperkeyResult {
    std::uint8_t checked = 0;
    std::uint8_t hit = 0;
    std::uint8_t pre_resident = 0;
    std::uint8_t control_resident = 0;
    std::uint8_t control_failed = 0;
    std::uint8_t map_failed = 0;
    std::uint8_t mincore_failed = 0;
};

// Kernel version scope in which the residency signal is interpretable.
struct KernelScope {
    bool version_known = false;
    bool faulting_uaccess_scope = false;
    std::string release;
};

KernelScope inspect_kernel_scope();
void measure_residency(SuperkeyResult &out_result);
bool run_attempts_in_child(SuperkeyResult &out_result, bool &blocked_by_seccomp);

} // namespace duckdetector::nativeroot::superkey_measurement
