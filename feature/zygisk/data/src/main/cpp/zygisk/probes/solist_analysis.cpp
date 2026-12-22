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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <map>
#include <sstream>
#include <unordered_set>

namespace duckdetector::zygisk {

namespace {

constexpr size_t kMinAllocatorBlocks = 7;
constexpr size_t kMinModalStrideCount = 6;
constexpr uintptr_t kMinSoinfoStride = sizeof(uintptr_t) * 4;
constexpr uintptr_t kMaxSoinfoStride = 4096;
// AOSP platform/bionic/linker/linker_block_allocator.cpp:
// - Android 10-14: kAllocateSize = PAGE_SIZE * 100 (400 KiB on 4 KiB pages)
// - Android 15-16: kAllocateSize = kMaxPageSize * 6 (384 KiB on 4 KiB / 16 KiB pages)
// Requiring an exact single-page [anon:linker_alloc] VMA prevents Linux vma_merge of two
// adjacent allocator pages from being misclassified as one contiguous slot run.
constexpr uintptr_t kAndroid15PlusAllocatorPageSize = 65536U * 6U;
constexpr uintptr_t kLegacyAllocatorPageSize = 4096U * 100U;

bool is_single_allocator_page_size(const uintptr_t vma_size) {
    return vma_size == kAndroid15PlusAllocatorPageSize ||
           vma_size == kLegacyAllocatorPageSize;
}

bool find_containing_vma(
    const uintptr_t address,
    const std::vector<AllocatorVma>& vmas,
    size_t* out_index
) {
    for (size_t index = 0; index < vmas.size(); ++index) {
        if (vmas[index].end > vmas[index].start &&
            address >= vmas[index].start &&
            address < vmas[index].end) {
            *out_index = index;
            return true;
        }
    }
    return false;
}

// AOSP platform/bionic/linker/linker_main.cpp + dlfcn.cpp (get_libdl_info):
// solinker is placement-new'ed into static __libdl_info_buf inside the linker's own .bss
// (writable PT_LOAD) rather than allocated from g_soinfo_allocator, with realpath set from
// PT_INTERP (/system/bin/[bootstrap/]linker* or /apex/com.android.runtime*/bin/linker*).
bool is_bionic_linker_interp_path(const std::string_view path) {
    const bool valid_dir = starts_with(std::string(path), "/system/bin/") ||
        (starts_with(std::string(path), "/apex/com.android.runtime") &&
         path.find("/bin/") != std::string_view::npos);
    if (!valid_dir) {
        return false;
    }
    const size_t slash = path.find_last_of('/');
    const std::string_view base = slash == std::string_view::npos ? path : path.substr(slash + 1);
    return base == "linker" || base == "linker64" ||
           base == "linker_asan" || base == "linker_asan64" ||
           base == "linker_hwasan" || base == "linker_hwasan64";
}

bool is_static_solinker_node(const MatchedLinkMapNode& node) {
    return node.in_own_writable_segment && is_bionic_linker_interp_path(node.path);
}

// A linker can also take solinker from g_soinfo_allocator. It then allocates solinker before the
// executable's soinfo but puts the executable first in the list, so the node sits in the first
// slot of its page behind the executable in list order.
bool is_allocator_backed_solinker_node(const MatchedLinkMapNode& node) {
    return !node.in_own_writable_segment && is_bionic_linker_interp_path(node.path);
}

}  // namespace

const char* solist_accounting_state_name(const SolistAccountingState state) {
    switch (state) {
        case SolistAccountingState::kNotEvaluated:
            return "NOT_EVALUATED";
        case SolistAccountingState::kEvaluated:
            return "EVALUATED";
        case SolistAccountingState::kPartial:
            return "PARTIAL";
        case SolistAccountingState::kUnavailable:
            return "UNAVAILABLE";
    }
    return "NOT_EVALUATED";
}

SoInfoBlockAccounting measure_soinfo_block_accounting(
    const std::vector<MatchedLinkMapNode>& link_map_nodes,
    const std::vector<AllocatorVma>& allocator_vmas
) {
    SoInfoBlockAccounting accounting;
    if (link_map_nodes.size() < kMinAllocatorBlocks) {
        accounting.matched_blocks = link_map_nodes.size();
        accounting.unresolved_reason = "insufficient_matched_blocks";
        return accounting;
    }
    if (allocator_vmas.empty()) {
        accounting.matched_blocks = link_map_nodes.size();
        accounting.unresolved_reason = "allocator_vma_unavailable";
        return accounting;
    }

    std::unordered_set<uintptr_t> seen;
    seen.reserve(link_map_nodes.size());
    std::map<size_t, std::vector<uintptr_t>> ordered_by_page;
    size_t allocator_blocks = 0;
    bool has_allocator_solinker = false;
    size_t allocator_solinker_page = 0;
    uintptr_t allocator_solinker_address = 0;
    for (const MatchedLinkMapNode& node : link_map_nodes) {
        if (!seen.insert(node.address).second) {
            accounting.matched_blocks = allocator_blocks;
            accounting.unresolved_reason = "duplicate_link_map_address";
            return accounting;
        }
        size_t vma_index = 0;
        if (!find_containing_vma(node.address, allocator_vmas, &vma_index)) {
            if (is_static_solinker_node(node)) {
                if (accounting.static_solinker_excluded || has_allocator_solinker) {
                    accounting.matched_blocks = allocator_blocks;
                    accounting.unresolved_reason = "duplicate_static_solinker";
                    return accounting;
                }
                accounting.static_solinker_excluded = true;
                continue;
            }
            accounting.matched_blocks = allocator_blocks;
            accounting.unresolved_reason = "link_map_outside_allocator_vma";
            return accounting;
        }
        const uintptr_t vma_size = allocator_vmas[vma_index].end - allocator_vmas[vma_index].start;
        if (!is_single_allocator_page_size(vma_size)) {
            accounting.matched_blocks = allocator_blocks;
            accounting.unresolved_reason = "ambiguous_allocator_page_boundary";
            return accounting;
        }
        if (is_allocator_backed_solinker_node(node)) {
            if (accounting.static_solinker_excluded || has_allocator_solinker) {
                accounting.matched_blocks = allocator_blocks;
                accounting.unresolved_reason = "duplicate_static_solinker";
                return accounting;
            }
            has_allocator_solinker = true;
            allocator_solinker_page = vma_index;
            allocator_solinker_address = node.address;
        }
        ordered_by_page[vma_index].push_back(node.address);
        ++allocator_blocks;
    }

    accounting.matched_blocks = allocator_blocks;
    if (allocator_blocks < kMinAllocatorBlocks) {
        accounting.unresolved_reason = "insufficient_matched_blocks";
        return accounting;
    }

    std::map<size_t, std::vector<uintptr_t>> sorted_by_page;
    std::map<uintptr_t, size_t> delta_histogram;
    for (const auto& [page_index, addresses] : ordered_by_page) {
        std::vector<uintptr_t> sorted = addresses;
        std::sort(sorted.begin(), sorted.end());
        for (size_t index = 1; index < sorted.size(); ++index) {
            const uintptr_t delta = sorted[index] - sorted[index - 1];
            if (delta >= kMinSoinfoStride &&
                delta <= kMaxSoinfoStride &&
                (delta % alignof(uintptr_t)) == 0) {
                delta_histogram[delta] += 1;
            }
        }
        sorted_by_page.emplace(page_index, std::move(sorted));
    }

    uintptr_t modal_stride = 0;
    size_t modal_count = 0;
    bool stride_tied = false;
    for (const auto& [delta, count] : delta_histogram) {
        if (count > modal_count) {
            modal_stride = delta;
            modal_count = count;
            stride_tied = false;
        } else if (count == modal_count) {
            stride_tied = true;
        }
    }
    if (modal_stride == 0 || modal_count < kMinModalStrideCount || stride_tied) {
        accounting.unresolved_reason = "ambiguous_stride";
        return accounting;
    }

    // An allocator-backed solinker in the first slot of its page is the allocator's first block,
    // not a reclaimed one: keep it for the hole count, but leave it out of the list-order walk.
    // It is the lowest address of the page, so no other block's comparison depends on it and the
    // walk still counts every other inversion. Anywhere else it is accounted like any other block.
    if (has_allocator_solinker &&
        sorted_by_page[allocator_solinker_page].front() == allocator_solinker_address) {
        auto& ordered = ordered_by_page[allocator_solinker_page];
        ordered.erase(std::find(ordered.begin(), ordered.end(), allocator_solinker_address));
        accounting.allocator_solinker_excluded = true;
    }

    uint64_t unfilled_holes = 0;
    uint64_t reclaimed_blocks = 0;
    for (const auto& [page_index, sorted] : sorted_by_page) {
        for (size_t index = 1; index < sorted.size(); ++index) {
            const uintptr_t delta = sorted[index] - sorted[index - 1];
            if ((delta % modal_stride) != 0) {
                accounting.unresolved_reason = "non_stride_aligned_within_page";
                return accounting;
            }
            unfilled_holes += static_cast<uint64_t>((delta / modal_stride) - 1);
        }

        // Within a single proven LinkerBlockAllocatorPage, fresh slots advance monotonically
        // while solist appends at the tail. Any live entry below an earlier live entry in the
        // same page must have been popped from free_block_list_ after a prior free().
        uintptr_t prefix_max = 0;
        bool has_prefix = false;
        for (const uintptr_t address : ordered_by_page[page_index]) {
            if (!has_prefix) {
                prefix_max = address;
                has_prefix = true;
            } else if (address < prefix_max) {
                reclaimed_blocks += 1;
            } else if (address > prefix_max) {
                prefix_max = address;
            }
        }
    }

    accounting.resolved = true;
    accounting.stride = modal_stride;
    accounting.unfilled_holes = unfilled_holes;
    accounting.reclaimed_blocks = reclaimed_blocks;
    return accounting;
}

SoInfoBlockAccounting measure_soinfo_block_accounting(
    const std::vector<uintptr_t>& link_map_addresses,
    const std::vector<AllocatorVma>& allocator_vmas
) {
    std::vector<MatchedLinkMapNode> nodes;
    nodes.reserve(link_map_addresses.size());
    for (const uintptr_t address : link_map_addresses) {
        nodes.push_back({address, {}, false});
    }
    return measure_soinfo_block_accounting(nodes, allocator_vmas);
}

SoListProbeOutput analyze_solist_observation(const SoListObservation& observation) {
    SoListProbeOutput output;
    ProbeResult& result = output.signals;
    SolistAccountingObservation& accounting = output.accounting;

    accounting.dlpi_adds = observation.dlpi_adds;
    accounting.dlpi_subs = observation.dlpi_subs;
    accounting.observed_entries =
        observation.total_entries > 0 ? static_cast<size_t>(observation.total_entries) : 0;
    accounting.matched_blocks = !observation.link_map_nodes.empty()
        ? observation.link_map_nodes.size()
        : observation.link_map_addresses.size();

    if (observation.empty_path_count > 0) {
        result.traces.push_back({
            SignalGroup::kLinker,
            SignalSeverity::kWarning,
            "SoList empty-path drift",
            "dl_iterate_phdr exposed " + std::to_string(observation.empty_path_count) +
                " additional shared-object entries with empty names.",
        });
    }

    if (observation.mapped_shared_object_count > observation.named_library_count + 3) {
        std::ostringstream detail;
        detail << "Executable maps expose " << observation.mapped_shared_object_count
               << " unique shared-object paths while dl_iterate_phdr only reported "
               << observation.named_library_count << " named libraries.";
        result.traces.push_back({
            SignalGroup::kLinker,
            SignalSeverity::kWarning,
            "Module visibility drift",
            detail.str(),
        });
    }

    if (!observation.has_counters) {
        accounting.state = SolistAccountingState::kUnavailable;
        accounting.reason = "counters_unavailable";
    } else if (observation.counters_inconsistent) {
        accounting.state = SolistAccountingState::kUnavailable;
        accounting.reason = "counters_inconsistent";
    } else if (observation.total_entries <= 0) {
        accounting.state = SolistAccountingState::kUnavailable;
        accounting.reason = "no_enumerated_entries";
    } else {
        accounting.counters_evaluated = true;
        const uint64_t observed_entries = static_cast<uint64_t>(observation.total_entries);
        // On stock Bionic, failed dlopen() (e.g. missing DT_NEEDED) increments
        // g_module_unload_counter without incrementing g_module_load_counter, so
        // dlpi_subs > dlpi_adds is a valid non-injected state and must not alert.
        if (observation.dlpi_adds >= observation.dlpi_subs) {
            const uint64_t expected_active = observation.dlpi_adds - observation.dlpi_subs;
            if (expected_active > observed_entries) {
                std::ostringstream detail;
                detail << "Linker counters account for " << expected_active
                       << " active objects (dlpi_adds=" << observation.dlpi_adds
                       << ", dlpi_subs=" << observation.dlpi_subs
                       << ") while dl_iterate_phdr only exposed " << observed_entries
                       << " entries (missing " << (expected_active - observed_entries) << ").";
                result.traces.push_back({
                    SignalGroup::kLinker,
                    SignalSeverity::kWarning,
                    "Linker counter drift",
                    detail.str(),
                });
            }
        }

        const SoInfoBlockAccounting block_accounting = !observation.link_map_nodes.empty()
            ? measure_soinfo_block_accounting(observation.link_map_nodes, observation.allocator_vmas)
            : measure_soinfo_block_accounting(observation.link_map_addresses, observation.allocator_vmas);
        accounting.matched_blocks = block_accounting.matched_blocks;
        if (block_accounting.resolved) {
            accounting.allocator_evaluated = true;
            accounting.unfilled_holes = block_accounting.unfilled_holes;
            accounting.reclaimed_blocks = block_accounting.reclaimed_blocks;
            accounting.state = SolistAccountingState::kEvaluated;
            if (observation.dlpi_subs > observation.dlpi_adds) {
                accounting.reason = "dlpi_subs_exceeds_dlpi_adds_failed_load_baseline";
            }
            if (block_accounting.minimum_freed_blocks() > observation.dlpi_subs) {
                std::ostringstream detail;
                detail << "Soinfo block allocator retains at least "
                       << block_accounting.minimum_freed_blocks()
                       << " freed slots (holes=" << block_accounting.unfilled_holes
                       << ", reclaimed=" << block_accounting.reclaimed_blocks
                       << ", stride=0x" << std::hex << block_accounting.stride << std::dec
                       << ") while dlpi_subs only accounts for "
                       << observation.dlpi_subs << " unloads.";
                result.traces.push_back({
                    SignalGroup::kLinker,
                    SignalSeverity::kWarning,
                    "Linker block allocator drift",
                    detail.str(),
                });
            }
        } else {
            accounting.state = SolistAccountingState::kPartial;
            accounting.reason = !observation.link_map_unavailable_reason.empty()
                ? observation.link_map_unavailable_reason
                : block_accounting.unresolved_reason;
        }
    }

    result.hit_count = static_cast<int>(result.traces.size());
    if (result.hit_count > 0) {
        result.heuristic_families.insert(HeuristicFamily::kSolist);
    }
    return output;
}

}  // namespace duckdetector::zygisk
