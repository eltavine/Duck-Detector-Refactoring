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

#include <array>
#include <cstddef>
#include <cstdint>

namespace duckdetector::memory::crc32 {
// The sealed build checksum and mapped-ELF checks use the same reflected CRC32
// primitive, but intentionally keep different trusted baselines and schedules.
inline constexpr std::uint32_t kInitial = 0xffffffffu;
inline constexpr auto kTable = [] {
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t i = 0; i < table.size(); ++i) {
        std::uint32_t value = i;
        for (int bit = 0; bit < 8; ++bit)
            value = (value >> 1) ^ ((value & 1u) ? 0xedb88320u : 0u);
        table[i] = value;
    }
    return table;
}();
inline std::uint32_t update_raw(std::uint32_t state, const std::uint8_t* bytes, std::size_t length) {
    for (std::size_t i = 0; i < length; ++i)
        state = kTable[(state ^ bytes[i]) & 0xffu] ^ (state >> 8);
    return state;
}
inline constexpr std::uint32_t finalize(std::uint32_t state) {
    return state ^ kInitial;
}
inline std::uint32_t append(std::uint32_t crc, const std::uint8_t* bytes, std::size_t length) {
    return finalize(update_raw(finalize(crc), bytes, length));
}
} // namespace duckdetector::memory::crc32
