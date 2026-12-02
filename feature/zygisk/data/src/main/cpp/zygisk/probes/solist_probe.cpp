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

#include "zygisk/probes/solist_probe.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <link.h>
#include <set>

namespace duckdetector::zygisk {

namespace {

constexpr size_t kMaxDebugMapEntries = 4096;

struct WritableRange {
    uintptr_t start = 0;
    uintptr_t end = 0;
};

struct EnumeratedObject {
    uintptr_t load_bias = 0;
    const char* name_ptr = nullptr;
    std::string name;
    std::vector<WritableRange> writable_ranges;
};

struct DebugMapEntry {
    uintptr_t node_address = 0;
    uintptr_t load_bias = 0;
    const char* name_ptr = nullptr;
    bool matched = false;
};

struct SoListScanState {
    int callback_index = 0;
    int empty_path_count = 0;
    std::set<std::string> named_libraries;
    bool has_counters = false;
    uint64_t dlpi_adds = 0;
    uint64_t dlpi_subs = 0;
    bool counters_inconsistent = false;
    std::vector<EnumeratedObject> enumerated_objects;
    bool debug_map_attempted = false;
    std::vector<DebugMapEntry> debug_map;
    std::string debug_map_unavailable_reason;
};

std::string normalize_library_path(std::string path) {
    constexpr std::string_view kDeletedSuffix = " (deleted)";
    if (path.size() > kDeletedSuffix.size() &&
        path.compare(path.size() - kDeletedSuffix.size(), kDeletedSuffix.size(), kDeletedSuffix) == 0) {
        path.erase(path.size() - kDeletedSuffix.size());
    }
    return path;
}

std::vector<WritableRange> collect_writable_load_ranges(const dl_phdr_info& info) {
    std::vector<WritableRange> ranges;
    if (info.dlpi_phdr == nullptr) {
        return ranges;
    }
    const uintptr_t bias = static_cast<uintptr_t>(info.dlpi_addr);
    for (ElfW(Half) index = 0; index < info.dlpi_phnum; ++index) {
        const ElfW(Phdr)& phdr = info.dlpi_phdr[index];
        if (phdr.p_type != PT_LOAD || (phdr.p_flags & PF_W) == 0 || phdr.p_memsz == 0) {
            continue;
        }
        const uintptr_t vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
        const uintptr_t memsz = static_cast<uintptr_t>(phdr.p_memsz);
        if (std::numeric_limits<uintptr_t>::max() - bias < vaddr) {
            continue;
        }
        const uintptr_t start = bias + vaddr;
        if (std::numeric_limits<uintptr_t>::max() - start < memsz) {
            continue;
        }
        ranges.push_back({start, start + memsz});
    }
    return ranges;
}

bool within_writable_ranges(
    const std::vector<WritableRange>& ranges,
    const uintptr_t address,
    const size_t size
) {
    if (size == 0 || std::numeric_limits<uintptr_t>::max() - address < size) {
        return false;
    }
    const uintptr_t end = address + size;
    for (const auto& range : ranges) {
        if (address >= range.start && end <= range.end) {
            return true;
        }
    }
    return false;
}

bool covered_by_load_segment(
    const dl_phdr_info& info,
    const uintptr_t segment_vaddr,
    const uintptr_t segment_memsz
) {
    if (info.dlpi_phdr == nullptr || segment_memsz == 0) {
        return false;
    }
    const uintptr_t bias = static_cast<uintptr_t>(info.dlpi_addr);
    if (std::numeric_limits<uintptr_t>::max() - bias < segment_vaddr) {
        return false;
    }
    const uintptr_t runtime_start = bias + segment_vaddr;
    if (std::numeric_limits<uintptr_t>::max() - runtime_start < segment_memsz) {
        return false;
    }
    for (ElfW(Half) index = 0; index < info.dlpi_phnum; ++index) {
        const ElfW(Phdr)& phdr = info.dlpi_phdr[index];
        if (phdr.p_type != PT_LOAD) {
            continue;
        }
        const uintptr_t load_vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
        const uintptr_t load_memsz = static_cast<uintptr_t>(phdr.p_memsz);
        if (segment_vaddr >= load_vaddr &&
            (segment_vaddr - load_vaddr) <= load_memsz &&
            segment_memsz <= load_memsz - (segment_vaddr - load_vaddr)) {
            return true;
        }
    }
    return false;
}

void capture_debug_link_map(const dl_phdr_info& info, SoListScanState& state) {
    if (state.debug_map_attempted || info.dlpi_phdr == nullptr) {
        return;
    }
    for (ElfW(Half) index = 0; index < info.dlpi_phnum; ++index) {
        const ElfW(Phdr)& phdr = info.dlpi_phdr[index];
        if (phdr.p_type != PT_DYNAMIC) {
            continue;
        }
        const uintptr_t dyn_vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
        const uintptr_t dyn_memsz = static_cast<uintptr_t>(phdr.p_memsz);
        if (dyn_memsz < sizeof(ElfW(Dyn)) ||
            !covered_by_load_segment(info, dyn_vaddr, dyn_memsz)) {
            continue;
        }
        const auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(
            static_cast<uintptr_t>(info.dlpi_addr) + dyn_vaddr
        );
        const size_t max_entries = dyn_memsz / sizeof(ElfW(Dyn));
        for (size_t dyn_index = 0; dyn_index < max_entries; ++dyn_index) {
            if (dyn[dyn_index].d_tag == DT_NULL) {
                break;
            }
            if (dyn[dyn_index].d_tag != DT_DEBUG || dyn[dyn_index].d_un.d_ptr == 0) {
                continue;
            }
            state.debug_map_attempted = true;
            const auto* debug_info = reinterpret_cast<const r_debug*>(
                static_cast<uintptr_t>(dyn[dyn_index].d_un.d_ptr)
            );
            // SVR4 / Bionic r_debug::RT_CONSISTENT has integer value 0 across glibc and Bionic.
            if (debug_info->r_version < 1 ||
                static_cast<int>(debug_info->r_state) != 0 ||
                debug_info->r_map == nullptr) {
                state.debug_map_unavailable_reason = "r_debug_unusable";
                return;
            }
            const link_map* prev = nullptr;
            const link_map* cur = debug_info->r_map;
            for (size_t step = 0; cur != nullptr && step < kMaxDebugMapEntries; ++step) {
                if (cur->l_prev != prev) {
                    state.debug_map.clear();
                    state.debug_map_unavailable_reason = "r_map_prev_mismatch";
                    return;
                }
                state.debug_map.push_back({
                    reinterpret_cast<uintptr_t>(cur),
                    static_cast<uintptr_t>(cur->l_addr),
                    cur->l_name,
                    false,
                });
                prev = cur;
                cur = cur->l_next;
            }
            if (cur != nullptr) {
                state.debug_map.clear();
                state.debug_map_unavailable_reason = "r_map_exceeded_limit";
            }
            return;
        }
    }
}

}  // namespace

SoListProbeOutput collect_solist_probe() {
    SoListScanState state;
    dl_iterate_phdr(
        [](dl_phdr_info* info, size_t size, void* user_data) -> int {
            auto* state = reinterpret_cast<SoListScanState*>(user_data);
            if (state == nullptr || info == nullptr) {
                return 0;
            }
            if (size >= offsetof(dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs)) {
                const uint64_t adds = static_cast<uint64_t>(info->dlpi_adds);
                const uint64_t subs = static_cast<uint64_t>(info->dlpi_subs);
                if (!state->has_counters) {
                    state->has_counters = true;
                    state->dlpi_adds = adds;
                    state->dlpi_subs = subs;
                } else if (state->dlpi_adds != adds || state->dlpi_subs != subs) {
                    state->counters_inconsistent = true;
                }
            }
            capture_debug_link_map(*info, *state);
            const std::string name = info->dlpi_name == nullptr ? std::string() : std::string(info->dlpi_name);
            state->enumerated_objects.push_back({
                static_cast<uintptr_t>(info->dlpi_addr),
                info->dlpi_name,
                name,
                collect_writable_load_ranges(*info),
            });
            if (state->callback_index > 0 && name.empty()) {
                state->empty_path_count += 1;
            }
            if (!name.empty() && name.find(".so") != std::string::npos) {
                state->named_libraries.insert(normalize_library_path(name));
            }
            state->callback_index += 1;
            return 0;
        },
        &state
    );

    const auto maps = read_proc_maps();
    std::set<std::string> mapped_shared_objects;
    std::vector<AllocatorVma> allocator_vmas;
    for (const auto& entry : maps) {
        if (entry.path.find(".so") != std::string::npos && entry.executable()) {
            mapped_shared_objects.insert(normalize_library_path(entry.path));
        } else if (entry.path == "[anon:linker_alloc]" && entry.end > entry.start) {
            allocator_vmas.push_back({entry.start, entry.end});
        }
    }

    SoListObservation observation;
    observation.total_entries = state.callback_index;
    observation.empty_path_count = state.empty_path_count;
    observation.named_library_count = static_cast<int>(state.named_libraries.size());
    observation.mapped_shared_object_count = static_cast<int>(mapped_shared_objects.size());
    observation.has_counters = state.has_counters;
    observation.dlpi_adds = state.dlpi_adds;
    observation.dlpi_subs = state.dlpi_subs;
    observation.counters_inconsistent = state.counters_inconsistent;
    observation.allocator_vmas = std::move(allocator_vmas);

    if (!state.debug_map_attempted) {
        observation.link_map_unavailable_reason = "dt_debug_unavailable";
    } else if (!state.debug_map_unavailable_reason.empty()) {
        observation.link_map_unavailable_reason = state.debug_map_unavailable_reason;
    } else if (!state.debug_map.empty()) {
        observation.link_map_nodes.reserve(state.enumerated_objects.size());
        observation.link_map_addresses.reserve(state.enumerated_objects.size());
        for (const auto& object : state.enumerated_objects) {
            for (auto& node : state.debug_map) {
                if (!node.matched &&
                    node.load_bias == object.load_bias &&
                    node.name_ptr == object.name_ptr) {
                    node.matched = true;
                    observation.link_map_nodes.push_back({
                        node.node_address,
                        object.name,
                        within_writable_ranges(object.writable_ranges, node.node_address, sizeof(link_map)),
                    });
                    observation.link_map_addresses.push_back(node.node_address);
                    break;
                }
            }
        }
    }

    return analyze_solist_observation(observation);
}

}  // namespace duckdetector::zygisk
