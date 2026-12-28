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

#include <string>

namespace duckdetector::zygisk {

    constexpr int kFdTrapClean = 0;
    constexpr int kFdTrapEbadf = 1;
    constexpr int kFdTrapCorruption = 2;
    constexpr int kFdTrapProcfsAnomaly = 3;
    constexpr int kFdTrapBindFailed = -2;
    constexpr int kFdTrapTimeout = -3;
    constexpr int kFdTrapNativeUnavailable = -4;

    // Classification of the fixed explanations emitted by the trap helper. The detail string
    // remains the canonical evidence; this code only lets the UI localize DuckDetector's own
    // wording without parsing English.
    constexpr int kFdTrapDetailRaw = 0;
    constexpr int kFdTrapDetailNotRun = 1;
    constexpr int kFdTrapDetailSetupFailed = 2;
    constexpr int kFdTrapDetailSetupWriteFailed = 3;
    constexpr int kFdTrapDetailSetupPrepared = 4;
    constexpr int kFdTrapDetailVerifyEbadf = 5;
    constexpr int kFdTrapDetailVerifyFstatFailed = 6;
    constexpr int kFdTrapDetailVerifyDrift = 7;
    constexpr int kFdTrapDetailVerifyUnstableTarget = 8;
    constexpr int kFdTrapDetailVerifySurvived = 9;

    int setup_trap_fd(const std::string &cache_dir);

    int verify_trap_fd(int fd);

    std::string get_trap_details();

    int get_trap_detail_kind();

    std::string get_trap_detail_parameter();

    void cleanup_trap_fd(int fd);

}  // namespace duckdetector::zygisk
