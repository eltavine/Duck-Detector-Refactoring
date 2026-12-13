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

#include "zygisk/probes/simd_stack_probe.h"

namespace duckdetector::zygisk {
namespace {
    constexpr uint8_t kMaskWord[] = {1, 4, 16, 64};
    constexpr char kAnchor[] = "\0PATH=/";
    constexpr size_t kSearchBytes = 12 * 1024;

    bool has_descriptor(const uint8_t *lane) {
        // Plain paths and binary words are insufficient. This is still only a
        // JNI-like fragment: legitimate JNI failures can produce the same text.
        for (size_t i = 0; i < 16; ++i) {
            if (lane[i] < 32 || lane[i] > 126) return false;
        }
        constexpr const char *tokens[] = {"Ljava/", "/lang/"};
        for (const char *token : tokens) {
            for (size_t i = 0; i + 6 <= 16; ++i) {
                size_t j = 0;
                while (j < 6 && lane[i + j] == static_cast<uint8_t>(token[j])) ++j;
                if (j == 6) return true;
            }
        }
        return false;
    }
}

SimdStackObservation inspect_simd_stack(const uint8_t *bytes, const size_t size) {
    SimdStackObservation result;
    result.state = SimdStackObservation::State::kAnchorUnavailable;
    if (bytes == nullptr || size < sizeof(kAnchor) - 1) return result;
    size_t anchor = 0;
    unsigned int anchors = 0;
    for (size_t i = 0; i + sizeof(kAnchor) - 1 <= size; ++i) {
        size_t j = 0;
        while (j < sizeof(kAnchor) - 1 && bytes[i + j] == kAnchor[j]) ++j;
        if (j == sizeof(kAnchor) - 1) { anchor = i; ++anchors; }
    }
    if (anchors != 1 || anchor < kSearchBytes) return result;
    result.state = SimdStackObservation::State::kLocatorNotObserved;
    for (size_t i = anchor - kSearchBytes; i + 48 <= anchor; ++i) {
        size_t j = 0;
        while (j < 16 && bytes[i + j] == kMaskWord[j % 4]) ++j;
        if (j != 16) continue;
        ++result.locators;
        if (has_descriptor(bytes + i + 32)) ++result.descriptors;
    }
    if (result.locators > 0) result.state = SimdStackObservation::State::kCollected;
    return result;
}

const char *simd_stack_state_name(const SimdStackObservation::State state) {
    switch (state) {
        case SimdStackObservation::State::kNotCollected: return "NOT_COLLECTED";
        case SimdStackObservation::State::kUnsupported: return "UNSUPPORTED";
        case SimdStackObservation::State::kUnavailable: return "UNAVAILABLE";
        case SimdStackObservation::State::kAnchorUnavailable: return "ANCHOR_UNAVAILABLE";
        case SimdStackObservation::State::kLocatorNotObserved: return "LOCATOR_NOT_OBSERVED";
        case SimdStackObservation::State::kCollected: return "COLLECTED";
    }
    return "NOT_COLLECTED";
}
}  // namespace duckdetector::zygisk
