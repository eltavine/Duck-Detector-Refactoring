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

#include "common/utf8_display.h"

#include <jni.h>
#include <limits>
#include <type_traits>

namespace duckdetector::common {

// Kernel paths are ordinary UTF-8 or arbitrary bytes, not JNI Modified UTF-8.
inline jstring new_display_string(JNIEnv* env, std::string_view bytes) {
    static_assert(std::is_same_v<jchar, uint16_t>);
    // Each invalid byte may expand to four UTF-16 code units.
    if (bytes.size() > static_cast<size_t>(std::numeric_limits<jsize>::max()) / 4) {
        return nullptr;
    }
    const auto out = decode_display_utf8(bytes);
    const jchar empty = 0;
    return env->NewString(out.empty() ? &empty : out.data(), static_cast<jsize>(out.size()));
}

}  // namespace duckdetector::common
