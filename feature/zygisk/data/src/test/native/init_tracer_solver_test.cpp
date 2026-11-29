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

#include <cassert>
#include <cstdint>
#include <string>

using namespace duckdetector::zygisk;
using namespace duckdetector::zygisk::init_tracer;

namespace {

    void test_parse_proc_io_syscr() {
        uint64_t val = 0;
        const std::string sample =
                "rchar: 1024\n"
                "wchar: 64\n"
                "syscr: 42\n"
                "syscw: 7\n"
                "read_bytes: 0\n";
        assert(parse_proc_io_syscr(sample, &val));
        assert(val == 42);

        assert(parse_proc_io_syscr("syscr:\t  0\r\n", &val));
        assert(val == 0);

        assert(!parse_proc_io_syscr("rchar: 10\nsyscw: 2\n", &val));
        assert(!parse_proc_io_syscr("syscr: -1\n", &val));
        assert(!parse_proc_io_syscr("syscr: 12abc\n", &val));
        assert(!parse_proc_io_syscr("syscr: \n", &val));
        assert(!parse_proc_io_syscr("syscr: 999999999999999999999999999\n", &val));
    }

    CalibrationInputs android12_plus_base() {
        CalibrationInputs inputs{};
        inputs.self_read_overhead = 1;
        inputs.untraced_baseline_syscr = 3;
        inputs.traced_round1_syscr = 5;
        inputs.traced_round2_syscr = 5;
        inputs.calibration_threads = 16;
        inputs.calibration_syscr = 108;  // 3 + 15 * 7
        return inputs;
    }

    void test_clean_single_and_multi_thread_init() {
        auto inputs = android12_plus_base();
        inputs.init_round1_syscr = 3;
        inputs.init_round2_syscr = 3;
        auto obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kEvaluated);
        assert(obs.init_traced_threads == 0);
        assert(obs.init_derived_threads == 1);
        assert(obs.per_thread_syscr == 7);
        assert(obs.traced_control_delta == 2);
        assert(obs.init_excess_syscr == 0);
        assert(obs.rounds_confirmed == 2);

        // 3 untraced threads: 3 + 2 * 7 = 17
        inputs.init_round1_syscr = 17;
        inputs.init_round2_syscr = 17;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kEvaluated);
        assert(obs.init_traced_threads == 0);
        assert(obs.init_derived_threads == 3);
    }

    void test_traced_init_android12_plus_and_android10_11() {
        // 3 threads, 1 traced (3 + 2 * 7 + 2 = 19)
        auto inputs = android12_plus_base();
        inputs.init_round1_syscr = 19;
        inputs.init_round2_syscr = 19;
        auto obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kEvaluated);
        assert(obs.init_traced_threads == 1);
        assert(obs.init_derived_threads == 3);
        assert(obs.init_excess_syscr == 16);

        // 1 thread, 1 traced (3 + 2 = 5)
        inputs.init_round1_syscr = 5;
        inputs.init_round2_syscr = 5;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kEvaluated);
        assert(obs.init_traced_threads == 1);
        assert(obs.init_derived_threads == 1);

        // Android 10/11 layout: baseline=5, traced_delta=2, per_thread=5
        CalibrationInputs a11{};
        a11.self_read_overhead = 1;
        a11.untraced_baseline_syscr = 5;
        a11.traced_round1_syscr = 7;
        a11.traced_round2_syscr = 7;
        a11.calibration_threads = 16;
        a11.calibration_syscr = 80;  // 5 + 15 * 5
        a11.init_round1_syscr = 12;  // 5 + 1 * 5 + 1 * 2 -> 2 threads, 1 traced
        a11.init_round2_syscr = 12;
        obs = solve_init_tracer(a11);
        assert(obs.state == InitTracerState::kEvaluated);
        assert(obs.init_traced_threads == 1);
        assert(obs.init_derived_threads == 2);
        assert(obs.per_thread_syscr == 5);
    }

    void test_ambiguous_and_inconsistent_cases_stay_inconclusive() {
        // Ambiguous excess=56 for per_thread=7, traced_delta=2:
        // (extra=8, traced=0) AND (extra=6, traced=7) are both valid.
        auto inputs = android12_plus_base();
        inputs.init_round1_syscr = 3 + 56;
        inputs.init_round2_syscr = 3 + 56;
        auto obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kInconclusive);
        assert(obs.init_traced_threads == 0);

        // Round mismatch
        inputs.init_round1_syscr = 19;
        inputs.init_round2_syscr = 17;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kInconclusive);

        // Traced control mismatch
        inputs = android12_plus_base();
        inputs.traced_round2_syscr = 6;
        inputs.init_round1_syscr = 19;
        inputs.init_round2_syscr = 19;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kInconclusive);

        // Unexplained odd excess=1 (e.g., empty cmdline or modified crash_dump)
        inputs = android12_plus_base();
        inputs.init_round1_syscr = 4;
        inputs.init_round2_syscr = 4;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kInconclusive);

        // Non-integer calibration slope
        inputs = android12_plus_base();
        inputs.calibration_syscr = 109;
        inputs.init_round1_syscr = 19;
        inputs.init_round2_syscr = 19;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kInconclusive);

        // Below baseline
        inputs = android12_plus_base();
        inputs.init_round1_syscr = 2;
        inputs.init_round2_syscr = 2;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kInconclusive);

        // Multiple solutions, all strictly positive (excess=72 for per_thread=7, traced_delta=2):
        // (extra=10, traced=1) AND (extra=8, traced=8) are both valid and both have traced > 0.
        // Solver reports the conservative lower bound (traced=1, derived=11).
        inputs = android12_plus_base();
        inputs.init_round1_syscr = 3 + 72;
        inputs.init_round2_syscr = 3 + 72;
        obs = solve_init_tracer(inputs);
        assert(obs.state == InitTracerState::kEvaluated);
        assert(obs.init_traced_threads == 1);
        assert(obs.init_derived_threads == 11);
    }

}  // namespace

int main() {
    test_parse_proc_io_syscr();
    test_clean_single_and_multi_thread_init();
    test_traced_init_android12_plus_and_android10_11();
    test_ambiguous_and_inconsistent_cases_stay_inconclusive();
    return 0;
}
