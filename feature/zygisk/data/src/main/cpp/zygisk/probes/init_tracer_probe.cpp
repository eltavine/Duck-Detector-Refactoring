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

#include "zygisk/probes/init_tracer_probe.h"
#include "zygisk/probes/init_tracer/runner.h"

namespace duckdetector::zygisk {

    InitTracerProbeResult collect_init_tracer_probe() {
        InitTracerProbeResult output;
        output.observation = init_tracer::collect_init_tracer_observation();

        if (output.observation.state == InitTracerState::kEvaluated &&
            output.observation.init_traced_threads > 0) {
            output.signals.strong_hits = 1;
            output.signals.hit_count = output.observation.init_traced_threads;
            output.signals.traces.push_back({
                    SignalGroup::kCrossProcess,
                    SignalSeverity::kDanger,
                    "PID 1 ptrace monitor",
                    output.observation.detail,
            });
        } else if (output.observation.state != InitTracerState::kEvaluated) {
            output.signals.available = false;
            output.signals.supported =
                    output.observation.state != InitTracerState::kUnsupported;
        }
        return output;
    }

}  // namespace duckdetector::zygisk
