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

#include "memory/detectors/debug_link_map_detector.h"
#include "memory/common/native_copy.h"
#include "memory/common/page_access.h"
#include <link.h>
#include <algorithm>
#include <utility>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>

namespace duckdetector::memory {
namespace {
constexpr size_t kMaxPhdrs = 256;
constexpr size_t kMaxDynamic = 512;
constexpr size_t kMaxObjects = 512;

template<typename T>
bool read_value(PipeMemoryReader& reader, uintptr_t address, T& value) {
    return address && reader.read(address, sizeof(value), reinterpret_cast<uint8_t*>(&value));
}

struct Scan {
    PipeMemoryReader reader;
    std::set<uintptr_t> expected;
    std::set<uintptr_t> debugger;
    bool debug_available = false;
    bool invalid = false;
    size_t objects = 0;
};

// NDK link_map/r_debug ABI, not private soinfo offsets. The inspected Bionic
// dl_iterate_phdr wrapper holds g_dl_mutex while calling the callback.
bool collect_debugger(Scan& state, uintptr_t address) {
    r_debug first{};
    if (!read_value(state.reader, address, first) || first.r_version != 1 ||
        first.r_state != r_debug::RT_CONSISTENT || !first.r_map) return false;
    std::set<uintptr_t> visited;
    uintptr_t previous = 0;
    auto next = reinterpret_cast<uintptr_t>(first.r_map);
    while (next) {
        if (visited.size() == kMaxObjects || !visited.insert(next).second) return false;
        link_map node{};
        if (!read_value(state.reader, next, node) || reinterpret_cast<uintptr_t>(node.l_prev) != previous) return false;
        if (node.l_ld) state.debugger.insert(reinterpret_cast<uintptr_t>(node.l_ld));
        previous = next;
        next = reinterpret_cast<uintptr_t>(node.l_next);
    }
    r_debug last{};
    return read_value(state.reader, address, last) && last.r_version == first.r_version &&
        last.r_state == r_debug::RT_CONSISTENT && last.r_map == first.r_map;
}

int collect(dl_phdr_info* info, size_t, void* raw) {
    auto& state = *static_cast<Scan*>(raw);
    if (!info || !info->dlpi_phdr || info->dlpi_phnum > kMaxPhdrs || ++state.objects > kMaxObjects) {
        state.invalid = true;
        return 1;
    }
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        ElfW(Phdr) ph{};
        if (!read_value(state.reader, reinterpret_cast<uintptr_t>(info->dlpi_phdr + i), ph)) {
            state.invalid = true;
            return 1;
        }
        if (ph.p_type != PT_DYNAMIC) continue;
        if (ph.p_vaddr > std::numeric_limits<uintptr_t>::max() - info->dlpi_addr) {
            state.invalid = true;
            return 1;
        }
        const uintptr_t dynamic = info->dlpi_addr + ph.p_vaddr;
        const std::string_view name = info->dlpi_name ? info->dlpi_name : "";
        // Exclude executable/linker/vDSO and synthetic objects. Compare loaded
        // named DSOs by dynamic table address, not basename or allocator order.
        if (name.starts_with('/') && name.find(".so") != std::string_view::npos) state.expected.insert(dynamic);
        if (state.objects != 1) continue;
        const size_t count = std::min<size_t>(ph.p_memsz / sizeof(ElfW(Dyn)), kMaxDynamic);
        for (size_t j = 0; j < count; ++j) {
            ElfW(Dyn) entry{};
            if (dynamic > std::numeric_limits<uintptr_t>::max() - j * sizeof(entry) ||
                !read_value(state.reader, dynamic + j * sizeof(entry), entry)) break;
            if (entry.d_tag == DT_NULL) break;
            if (entry.d_tag == DT_DEBUG && entry.d_un.d_ptr) {
                state.debug_available = collect_debugger(state, entry.d_un.d_ptr);
                break;
            }
        }
    }
    return 0;
}

std::vector<Finding> note(const char* label, std::string detail, FindingSeverity severity,
                          copy::CopyText labelCopy, copy::CopyText detailCopy,
                          FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {{"LINKER", "DEBUG_LINK_MAP", label, std::move(detail), severity, false, {}, coverage,
             std::move(labelCopy), std::move(detailCopy)}};
}
} // namespace

std::vector<Finding> inspect_debug_link_map() {
    Scan scan;
    if (!scan.reader.available() || dl_iterate_phdr(collect, &scan) != 0 || scan.invalid ||
        !scan.debug_available || scan.expected.empty()) {
        return note("Debugger link map unavailable",
                    "DT_DEBUG or a complete consistent link_map could not be read.",
                    FindingSeverity::kLow, copy::DebugLinkMapUnavailable(),
                    copy::DebugLinkMapDetailUnavailable(), FindingCoverage::kIncomplete);
    }
    size_t missing = 0;
    for (auto dynamic : scan.expected) if (!scan.debugger.contains(dynamic)) ++missing;
    if (missing) return note("Debugger link map mismatch",
        std::to_string(missing) + " named DSO dynamic tables absent from debugger link_map; review linker visibility, not proof of injection.",
        FindingSeverity::kMedium, copy::DebugLinkMapMismatch(),
        copy::DebugLinkMapDetailMismatch(std::to_string(missing)));
    return {};
}
} // namespace duckdetector::memory
