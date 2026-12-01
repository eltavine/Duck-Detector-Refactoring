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

#include "memory/detectors/build_text_checksum.h"
#include "common/pipe_memory_reader.h"

#include <array>
#include <cstdint>
#include <limits>
#include <link.h>

namespace duckdetector::memory {
namespace {
// Patched after the final shared-library link, before AGP strips debug symbols.
// Keep the record outside executable sections (the patcher verifies it).
constexpr size_t kMaxRanges = 16;
struct TextRange { uint32_t offset; uint32_t size; };
struct BuildTextRecord {
    uint32_t magic;
    uint32_t crc;
    uint32_t bytes;
    uint32_t segments;
    TextRange ranges[kMaxRanges];
};
static_assert(sizeof(BuildTextRecord) == 16 + kMaxRanges * 8);
__attribute__((used, section(".duck_text_crc")))
const volatile BuildTextRecord expected{0x44435243u, 0, 0, 0, {}};

constexpr auto crc_table() {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < table.size(); ++i) {
        uint32_t value = i;
        for (int bit = 0; bit < 8; ++bit)
            value = (value >> 1) ^ ((value & 1) ? 0xedb88320u : 0u);
        table[i] = value;
    }
    return table;
}
constexpr auto kTable = crc_table();

struct Observation {
    uintptr_t anchor;
    common::PipeMemoryReader reader;
    uint32_t crc = 0xffffffffu;
    uint64_t bytes = 0;
    uint32_t segments = 0;
    bool complete = false;
};

int collect(dl_phdr_info* info, size_t, void* opaque) {
    auto& result = *static_cast<Observation*>(opaque);
    if (!info || !info->dlpi_phdr || info->dlpi_phnum > 256) return 0;
    bool owns = false;
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) ||
            ph.p_vaddr > UINTPTR_MAX - info->dlpi_addr) continue;
        const uintptr_t start = info->dlpi_addr + ph.p_vaddr;
        owns |= result.anchor >= start && result.anchor - start < ph.p_filesz;
    }
    if (!owns) return 0;
    std::array<uint8_t, 4096> buffer{};
    for (size_t i = 0; i < expected.segments; ++i) {
        const uint32_t offset = expected.ranges[i].offset;
        const uint32_t bytes = expected.ranges[i].size;
        if (!bytes || offset > UINTPTR_MAX - info->dlpi_addr) return 1;
        const uintptr_t start = info->dlpi_addr + offset;
        if (bytes > UINTPTR_MAX - start || bytes > UINT32_MAX - result.bytes) return 1;
        bool executable = false;
        for (size_t j = 0; j < info->dlpi_phnum; ++j) {
            const auto& ph = info->dlpi_phdr[j];
            if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) &&
                offset >= ph.p_vaddr && offset - ph.p_vaddr <= ph.p_filesz &&
                bytes <= ph.p_filesz - (offset - ph.p_vaddr)) executable = true;
        }
        if (!executable) return 1;
        for (uintptr_t position = 0; position < bytes;) {
            const auto size = std::min<uintptr_t>(buffer.size(), bytes - position);
            if (!result.reader.read(start + position, size, buffer.data())) return 1;
            for (size_t j = 0; j < size; ++j)
                result.crc = kTable[(result.crc ^ buffer[j]) & 0xff] ^ (result.crc >> 8);
            position += size;
        }
        result.bytes += bytes;
        ++result.segments;
    }
    result.complete = result.segments != 0;
    return 1;
}
} // namespace

SelfTextVerification verify_build_text_checksum() {
    if (expected.magic != 0x44435243u || !expected.bytes || !expected.segments || expected.segments > kMaxRanges)
        return SelfTextVerification::kUnavailable;
    Observation result{reinterpret_cast<uintptr_t>(&verify_build_text_checksum), {}};
    if (!result.reader.available()) return SelfTextVerification::kUnavailable;
    dl_iterate_phdr(collect, &result);
    if (!result.complete) return SelfTextVerification::kUnavailable;
    return result.bytes == expected.bytes && result.segments == expected.segments &&
        (result.crc ^ 0xffffffffu) == expected.crc
        ? SelfTextVerification::kMatched : SelfTextVerification::kModified;
}
}
