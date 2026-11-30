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
#include <string_view>
#include <vector>

namespace duckdetector::common {

// Decode ordinary UTF-8 to UTF-16. Render malformed bytes as visible hex
// escapes; this is for presentation only, never raw path comparison.
inline std::vector<uint16_t> decode_display_utf8(std::string_view bytes) {
    std::vector<uint16_t> out;
    out.reserve(bytes.size());
    constexpr char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < bytes.size();) {
        const auto first = static_cast<uint8_t>(bytes[i]);
        uint32_t cp = first;
        size_t count = 1;
        uint32_t minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            cp = first & 0x1f; count = 2; minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            cp = first & 0x0f; count = 3; minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            cp = first & 0x07; count = 4; minimum = 0x10000;
        }
        bool valid = first < 0x80 || (count > 1 && count <= bytes.size() - i);
        if (valid && count > 1) {
            for (size_t j = 1; j < count; ++j) {
                const auto next = static_cast<uint8_t>(bytes[i + j]);
                if ((next & 0xc0) != 0x80) { valid = false; break; }
                cp = (cp << 6) | (next & 0x3f);
            }
            valid = valid && cp >= minimum && cp <= 0x10ffff &&
                    !(cp >= 0xd800 && cp <= 0xdfff);
        }
        if (!valid) {
            out.push_back('\\');
            out.push_back('x');
            out.push_back(hex[first >> 4]);
            out.push_back(hex[first & 15]);
            ++i;
            continue;
        }
        i += count;
        if (cp <= 0xffff) {
            out.push_back(static_cast<uint16_t>(cp));
        } else {
            cp -= 0x10000;
            out.push_back(static_cast<uint16_t>(0xd800 + (cp >> 10)));
            out.push_back(static_cast<uint16_t>(0xdc00 + (cp & 0x3ff)));
        }
    }
    return out;
}

}  // namespace duckdetector::common
