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

#ifndef DUCKDETECTOR_COMMON_WITNESS_SEAL_RENDER_H
#define DUCKDETECTOR_COMMON_WITNESS_SEAL_RENDER_H

#include <cstdint>
#include <vector>

namespace duckdetector::common {

    inline constexpr std::int32_t kSealMinWidth = 64;
    inline constexpr std::int32_t kSealMaxWidth = 1024;
    inline constexpr std::int32_t kSealMinHeight = 16;
    inline constexpr std::int32_t kSealMaxHeight = 128;

    // Integer seal status codes in low byte; theme bit in bit 8 (zero display-string branching).
    inline constexpr std::int32_t kSealStateMask = 0xFF;
    inline constexpr std::int32_t kSealThemeDarkBit = 0x100;
    inline constexpr std::int32_t kSealStateOk = 0;
    inline constexpr std::int32_t kSealStateWarning = 1;
    inline constexpr std::int32_t kSealStateMismatch = 2;
    inline constexpr std::int32_t kSealStateUnavailable = 3;

    // Pure-C++ RGBA8888 software rasterizer for the compact theme-matched pill seal badge.
    // Returns an empty vector when width/height fall outside [64..1024] x [16..128].
    std::vector<std::uint8_t> render_witness_seal_rgba(
            std::uint32_t short_tag,
            std::int32_t state_code,
            std::int32_t mismatch_count,
            std::int32_t width,
            std::int32_t height
    );

}  // namespace duckdetector::common

#endif  // DUCKDETECTOR_COMMON_WITNESS_SEAL_RENDER_H
