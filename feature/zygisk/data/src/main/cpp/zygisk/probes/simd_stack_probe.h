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

#include <cstddef>
#include <cstdint>

namespace duckdetector::zygisk {

// Counts only: never retain descriptors, addresses or environment contents.
struct SimdStackObservation {
    enum class State { kNotCollected, kUnsupported, kUnavailable, kAnchorUnavailable,
                       kLocatorNotObserved, kCollected };
    State state = State::kNotCollected;
    unsigned int locators = 0;
    unsigned int descriptors = 0;
};

SimdStackObservation inspect_simd_stack(const uint8_t *bytes, size_t size);
SimdStackObservation early_simd_stack_observation();
const char *simd_stack_state_name(SimdStackObservation::State state);

}  // namespace duckdetector::zygisk
