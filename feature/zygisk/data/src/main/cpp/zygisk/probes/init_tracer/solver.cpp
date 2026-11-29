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

#include "zygisk/probes/init_tracer/solver.h"

#include <limits>
#include <sstream>

namespace duckdetector::zygisk::init_tracer {

    namespace {

        constexpr uint64_t kMaxSaneSyscr = 100000ULL;
        constexpr int kMinCalibrationThreads = 4;
        constexpr int kMaxCalibrationThreads = 64;

        bool parse_uint64_strict(std::string_view text, uint64_t *out) {
            if (out == nullptr || text.empty()) {
                return false;
            }
            uint64_t value = 0;
            for (const char ch : text) {
                if (ch < '0' || ch > '9') {
                    return false;
                }
                const uint64_t digit = static_cast<uint64_t>(ch - '0');
                if (value > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
                    return false;
                }
                value = value * 10ULL + digit;
            }
            *out = value;
            return true;
        }

        std::string_view trim_ascii(std::string_view text) {
            while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
                text.remove_prefix(1);
            }
            while (!text.empty() &&
                   (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) {
                text.remove_suffix(1);
            }
            return text;
        }

        InitTracerObservation make_inconclusive(
                const InitTracerObservation &base,
                const std::string &detail
        ) {
            InitTracerObservation result = base;
            result.state = InitTracerState::kInconclusive;
            result.init_traced_threads = 0;
            result.init_derived_threads = 0;
            result.detail = detail;
            return result;
        }

    }  // namespace

    const char *state_name(const InitTracerState state) {
        switch (state) {
            case InitTracerState::kNotCollected:
                return "NOT_COLLECTED";
            case InitTracerState::kEvaluated:
                return "EVALUATED";
            case InitTracerState::kUnsupported:
                return "UNSUPPORTED";
            case InitTracerState::kUnavailable:
                return "UNAVAILABLE";
            case InitTracerState::kPermissionDenied:
                return "PERMISSION_DENIED";
            case InitTracerState::kInconclusive:
                return "INCONCLUSIVE";
        }
        return "NOT_COLLECTED";
    }

    bool parse_proc_io_syscr(std::string_view content, uint64_t *syscr) {
        if (syscr == nullptr) {
            return false;
        }
        size_t pos = 0;
        while (pos < content.size()) {
            const size_t newline = content.find('\n', pos);
            const size_t len =
                    (newline == std::string_view::npos) ? (content.size() - pos) : (newline - pos);
            const std::string_view line = content.substr(pos, len);
            constexpr std::string_view kPrefix = "syscr:";
            if (line.size() > kPrefix.size() && line.substr(0, kPrefix.size()) == kPrefix) {
                const std::string_view value_part = trim_ascii(line.substr(kPrefix.size()));
                return parse_uint64_strict(value_part, syscr);
            }
            if (newline == std::string_view::npos) {
                break;
            }
            pos = newline + 1;
        }
        return false;
    }

    InitTracerObservation solve_init_tracer(const CalibrationInputs &inputs) {
        InitTracerObservation obs;
        if (inputs.self_read_overhead == 0 || inputs.self_read_overhead > 16) {
            return make_inconclusive(
                    obs,
                    "Single-threaded /proc/self/io read overhead was not stable."
            );
        }
        if (inputs.untraced_baseline_syscr == 0 ||
            inputs.untraced_baseline_syscr > kMaxSaneSyscr ||
            inputs.traced_round1_syscr > kMaxSaneSyscr ||
            inputs.traced_round2_syscr > kMaxSaneSyscr ||
            inputs.calibration_syscr > kMaxSaneSyscr ||
            inputs.init_round1_syscr > kMaxSaneSyscr ||
            inputs.init_round2_syscr > kMaxSaneSyscr) {
            return make_inconclusive(
                    obs,
                    "Measured crash_dump syscr counts were outside the bounded calibration range."
            );
        }
        obs.untraced_baseline_syscr = static_cast<int>(inputs.untraced_baseline_syscr);

        if (inputs.traced_round1_syscr != inputs.traced_round2_syscr) {
            return make_inconclusive(
                    obs,
                    "Traced 1-thread control did not repeat identically across two rounds."
            );
        }
        if (inputs.traced_round1_syscr <= inputs.untraced_baseline_syscr) {
            return make_inconclusive(
                    obs,
                    "Traced 1-thread control did not increase crash_dump read syscalls above the untraced baseline."
            );
        }
        const uint64_t traced_delta = inputs.traced_round1_syscr - inputs.untraced_baseline_syscr;
        obs.traced_control_delta = static_cast<int>(traced_delta);

        if (inputs.calibration_threads < kMinCalibrationThreads ||
            inputs.calibration_threads > kMaxCalibrationThreads) {
            return make_inconclusive(
                    obs,
                    "Multi-thread calibration thread count was out of range."
            );
        }
        if (inputs.calibration_syscr <= inputs.untraced_baseline_syscr) {
            return make_inconclusive(
                    obs,
                    "Multi-thread calibration did not exceed the 1-thread baseline."
            );
        }
        const uint64_t cal_extra_threads = static_cast<uint64_t>(inputs.calibration_threads - 1);
        const uint64_t cal_diff = inputs.calibration_syscr - inputs.untraced_baseline_syscr;
        if (cal_diff % cal_extra_threads != 0) {
            return make_inconclusive(
                    obs,
                    "Multi-thread calibration syscr delta was not an exact integer multiple of extra threads."
            );
        }
        const uint64_t per_thread = cal_diff / cal_extra_threads;
        if (per_thread <= traced_delta) {
            return make_inconclusive(
                    obs,
                    "Measured per-thread read cost did not exceed the traced-thread delta, so states cannot be separated."
            );
        }
        obs.per_thread_syscr = static_cast<int>(per_thread);

        if (inputs.init_round1_syscr != inputs.init_round2_syscr) {
            return make_inconclusive(
                    obs,
                    "PID 1 crash_dump read counts changed between consecutive rounds."
            );
        }
        obs.rounds_confirmed = 2;

        if (inputs.init_round1_syscr < inputs.untraced_baseline_syscr) {
            return make_inconclusive(
                    obs,
                    "PID 1 crash_dump read count was below the 1-thread untraced baseline."
            );
        }
        const uint64_t excess = inputs.init_round1_syscr - inputs.untraced_baseline_syscr;
        obs.init_excess_syscr = static_cast<int>(excess);

        size_t solution_count = 0;
        bool any_zero = false;
        bool any_positive = false;
        uint64_t min_traced = std::numeric_limits<uint64_t>::max();
        uint64_t extra_for_min_traced = 0;

        const uint64_t max_extra = excess / per_thread;
        for (uint64_t extra = 0; extra <= max_extra; ++extra) {
            const uint64_t rem = excess - extra * per_thread;
            if (rem % traced_delta != 0) {
                continue;
            }
            const uint64_t traced = rem / traced_delta;
            if (traced <= extra + 1ULL) {
                ++solution_count;
                if (traced == 0) {
                    any_zero = true;
                } else {
                    any_positive = true;
                }
                if (traced < min_traced) {
                    min_traced = traced;
                    extra_for_min_traced = extra;
                }
            }
        }

        if (solution_count == 0) {
            std::ostringstream detail;
            detail << "PID 1 excess read count (" << excess
                   << ") did not match any valid (threads, traced_threads) combination for per_thread="
                   << per_thread << " and traced_delta=" << traced_delta << '.';
            return make_inconclusive(obs, detail.str());
        }

        if (any_zero && any_positive) {
            std::ostringstream detail;
            detail << "PID 1 excess read count (" << excess
                   << ") admits both traced and untraced thread decompositions for per_thread="
                   << per_thread << " and traced_delta=" << traced_delta << '.';
            return make_inconclusive(obs, detail.str());
        }

        obs.state = InitTracerState::kEvaluated;
        obs.init_derived_threads = static_cast<int>(extra_for_min_traced + 1ULL);
        obs.init_traced_threads = static_cast<int>(min_traced);

        std::ostringstream detail;
        if (obs.init_traced_threads > 0) {
            detail << "Calibrated crash_dump I/O accounting observed "
                   << obs.init_traced_threads << " traced thread(s) on PID 1 (derived "
                   << obs.init_derived_threads << " threads; baseline="
                   << obs.untraced_baseline_syscr << ", traced_delta="
                   << obs.traced_control_delta << ", per_thread="
                   << obs.per_thread_syscr << ", init_excess="
                   << obs.init_excess_syscr << ", rounds=2). "
                   << "Consistent with a persistent ptrace monitor on init, without identifying a specific framework.";
        } else {
            detail << "Calibrated crash_dump I/O accounting observed 0 traced threads on PID 1 (derived "
                   << obs.init_derived_threads << " threads; baseline="
                   << obs.untraced_baseline_syscr << ", traced_delta="
                   << obs.traced_control_delta << ", per_thread="
                   << obs.per_thread_syscr << ", init_excess="
                   << obs.init_excess_syscr << ", rounds=2).";
        }
        obs.detail = detail.str();
        return obs;
    }

}  // namespace duckdetector::zygisk::init_tracer
