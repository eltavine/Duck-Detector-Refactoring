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

namespace duckdetector::memory {

// Immutable view of the persistent monitor, sampled before findings are rendered.
struct RuntimeAntidebugState {
    bool initialized;
    bool armed;
    bool inotify_armed;
    int error;
    int unavailable_thread_watches;
    int overflow_events;
    int dumpability_restore_error;
    int watch_count;
    int invalidated_watches;
    int historical_watch_errors;
    int tracer_sample_status;
    int executable_status;
    int libart_status;
    int checksum_status;
    int hardware_status;
    int access_count;
    int tracer;
    int setup_dumpable;
};

RuntimeAntidebugState collect_runtime_antidebug_state();

}  // namespace duckdetector::memory
