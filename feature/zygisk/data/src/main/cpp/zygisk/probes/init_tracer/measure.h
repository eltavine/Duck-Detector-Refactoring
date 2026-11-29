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
#include <sys/types.h>

namespace duckdetector::zygisk::init_tracer {

    enum class MeasureCode : int32_t {
        kOk = 0,
        kSubreaperFailed = 1,
        kProcIoDenied = 2,
        kProcIoUnavailable = 3,
        kForkFailed = 4,
        kExecDenied = 5,
        kExecFailed = 6,
        kCrashDumpTimeout = 7,
        kUnexpectedCrashExit = 8,
        kInnerMissing = 9,
        kInnerTimeout = 10,
        kUnexpectedInnerExit = 11,
        kInvalidDelta = 12,
    };

    struct MeasureResult {
        MeasureCode code = MeasureCode::kProcIoUnavailable;
        int32_t err_no = 0;
        int32_t crash_status = 0;
        int32_t inner_status = 0;
        uint64_t self_read_overhead = 0;
        uint64_t inner_syscr = 0;
    };

    // Forks a clean single-threaded subreaper child, invokes crash_dump targeting `target_pid`,
    // reaps the outer wrapper, and measures the adopted inner worker's syscr delta.
    MeasureResult measure_target_syscr(
            const char *crash_dump_path,
            const char *crash_dump_name,
            pid_t target_pid
    );

}  // namespace duckdetector::zygisk::init_tracer
