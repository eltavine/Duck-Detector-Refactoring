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
#include <string_view>

namespace duckdetector::zygisk {

    enum class InitTracerState {
        kNotCollected,
        kEvaluated,
        kUnsupported,
        kUnavailable,
        kPermissionDenied,
        kInconclusive,
    };

    struct InitTracerObservation {
        InitTracerState state = InitTracerState::kNotCollected;
        int init_traced_threads = 0;
        int init_derived_threads = 0;
        int untraced_baseline_syscr = 0;
        int traced_control_delta = 0;
        int per_thread_syscr = 0;
        int init_excess_syscr = 0;
        int rounds_confirmed = 0;
        std::string detail;
    };

    namespace init_tracer {

        struct CalibrationInputs {
            uint64_t self_read_overhead = 0;
            uint64_t untraced_baseline_syscr = 0;
            uint64_t traced_round1_syscr = 0;
            uint64_t traced_round2_syscr = 0;
            int calibration_threads = 0;
            uint64_t calibration_syscr = 0;
            uint64_t init_round1_syscr = 0;
            uint64_t init_round2_syscr = 0;
        };

        const char *state_name(InitTracerState state);

        // Strictly parses the `syscr:` counter line from Linux /proc/<pid>/io.
        bool parse_proc_io_syscr(std::string_view content, uint64_t *syscr);

        // Solves the calibrated AOSP crash_dump read-syscall model for PID 1:
        //   excess = extra_threads * per_thread_syscr + traced_threads * traced_control_delta
        //   subject to extra_threads >= 0 and 0 <= traced_threads <= extra_threads + 1.
        // Ambiguous or inconsistent inputs always yield kInconclusive rather than guessing.
        InitTracerObservation solve_init_tracer(const CalibrationInputs &inputs);

    }  // namespace init_tracer

}  // namespace duckdetector::zygisk
