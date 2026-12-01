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
#include <cerrno>
#include <cstdint>

namespace duckdetector::memory::hwdebug {
struct Sample {
    int error = 0;
    int get_break_error = 0;
    int get_watch_error = 0;
    int post_break_error = 0;
    int post_watch_error = 0;
    int post_configured = 0;
    int break_count = 0;
    int watch_count = 0;
    int active = 0;
    int configured = 0;
    int set_break_error = 0;
    int set_watch_error = 0;
    int active_set_attempted = 0;
};

constexpr uint32_t disabled_control(bool watch) {
    return (1u << 5) | (static_cast<uint32_t>(watch) << 3) | (2u << 1);
}
constexpr bool has_positive(const Sample& sample) {
    return sample.configured != 0 || sample.set_break_error == ENOSPC ||
        sample.set_watch_error == ENOSPC;
}

// Classify the complete child report independently of the collection mechanism.
// A later GET/SET or child cleanup failure cannot erase earlier positive evidence.
enum class Outcome { kUnavailable, kInitialUnavailable, kSetUnavailable, kNotApplicable, kMatched, kAnomaly };
constexpr Outcome classify(const Sample& sample, bool report_complete, bool child_exited) {
    if (!report_complete) return Outcome::kUnavailable;
    if (has_positive(sample)) return Outcome::kAnomaly;
    if (!child_exited || sample.error ||
        (sample.get_break_error && sample.get_break_error != EINVAL) ||
        (sample.get_watch_error && sample.get_watch_error != EINVAL)) return Outcome::kInitialUnavailable;
    const int applicable = (sample.get_break_error == 0) + (sample.get_watch_error == 0);
    if (!applicable) return Outcome::kNotApplicable;
    if (sample.set_break_error || sample.set_watch_error || sample.post_break_error ||
        sample.post_watch_error || sample.active_set_attempted != applicable ||
        sample.break_count + sample.watch_count == 0) return Outcome::kSetUnavailable;
    return Outcome::kMatched;
}
}
