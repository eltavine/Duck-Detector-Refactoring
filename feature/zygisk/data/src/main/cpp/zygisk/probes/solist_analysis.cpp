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

namespace duckdetector::zygisk {

namespace {

constexpr size_t kMinMatchedBlocks = 8;
constexpr size_t kMinModalStrideCount = 6;
constexpr uintptr_t kMinSoinfoStride = sizeof(uintptr_t) * 4;
constexpr uintptr_t kMaxSoinfoStride = 4096;
constexpr uintptr_t kMaxHoleSlotsPerGap = 64;

}  // namespace

SoInfoBlockAccounting measure_soinfo_block_accounting(
    const std::vector<uintptr_t>& link_map_addresses
) {
    SoInfoBlockAccounting accounting;
    if (link_map_addresses.size() < kMinMatchedBlocks) {
        return accounting;
    }

    std::vector<uintptr_t> sorted = link_map_addresses;
    std::sort(sorted.begin(), sorted.end());
    for (size_t index = 1; index < sorted.size(); ++index) {
        if (sorted[index] == sorted[index - 1]) {
            return accounting;
        }
    }

    std::map<uintptr_t, size_t> delta_histogram;
    for (size_t index = 1; index < sorted.size(); ++index) {
        const uintptr_t delta = sorted[index] - sorted[index - 1];
        if (delta >= kMinSoinfoStride &&
            delta <= kMaxSoinfoStride &&
            (delta % alignof(uintptr_t)) == 0) {
            delta_histogram[delta] += 1;
        }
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
        return accounting;
    }

    // Partition sorted blocks into contiguous LinkerBlockAllocator page runs.
    std::map<uintptr_t, size_t> run_by_address;
    size_t current_run = 0;
    uint64_t unfilled_holes = 0;
    run_by_address.emplace(sorted.front(), current_run);
    for (size_t index = 1; index < sorted.size(); ++index) {
        const uintptr_t delta = sorted[index] - sorted[index - 1];
        if ((delta % modal_stride) == 0 &&
            ((delta / modal_stride) - 1) <= kMaxHoleSlotsPerGap) {
            unfilled_holes += static_cast<uint64_t>((delta / modal_stride) - 1);
        } else {
            current_run += 1;
        }
        run_by_address.emplace(sorted[index], current_run);
    }

    // Fresh slots within one LinkerBlockAllocator page advance monotonically while solist
    // appends at the tail. Any live entry whose slot address falls below an earlier live entry
    // in the same run must have been popped from free_block_list_ after a prior free().
    // Because reclaimed entries are live and unfilled_holes are absent, the two sets of freed
    // slots are disjoint, giving a strict lower bound on LinkerBlockAllocator::free() calls.
    std::map<size_t, uintptr_t> prefix_max_by_run;
    uint64_t reclaimed_blocks = 0;
    for (const uintptr_t address : link_map_addresses) {
        const size_t run = run_by_address[address];
        const auto [it, inserted] = prefix_max_by_run.emplace(run, address);
        if (!inserted) {
            if (address < it->second) {
                reclaimed_blocks += 1;
            } else if (address > it->second) {
                it->second = address;
            }
        }
    }

    accounting.resolved = true;
    accounting.stride = modal_stride;
    accounting.unfilled_holes = unfilled_holes;
    accounting.reclaimed_blocks = reclaimed_blocks;
    return accounting;
}

ProbeResult analyze_solist_observation(const SoListObservation& observation) {
    ProbeResult result;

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

    if (observation.has_counters && !observation.counters_inconsistent && observation.total_entries > 0) {
        if (observation.dlpi_subs > observation.dlpi_adds) {
            std::ostringstream detail;
            detail << "Linker unload counter exceeds load counter (dlpi_adds="
                   << observation.dlpi_adds << ", dlpi_subs=" << observation.dlpi_subs << ").";
            result.traces.push_back({
                SignalGroup::kLinker,
                SignalSeverity::kWarning,
                "Linker counter underflow",
                detail.str(),
            });
        } else {
            const uint64_t expected_active = observation.dlpi_adds - observation.dlpi_subs;
            const uint64_t observed_entries = static_cast<uint64_t>(observation.total_entries);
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

            const SoInfoBlockAccounting block_accounting =
                measure_soinfo_block_accounting(observation.link_map_addresses);
            if (block_accounting.resolved &&
                block_accounting.minimum_freed_blocks() > observation.dlpi_subs) {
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
        }
    }

    result.hit_count = static_cast<int>(result.traces.size());
    if (result.hit_count > 0) {
        result.heuristic_families.insert(HeuristicFamily::kSolist);
    }
    return result;
}

}  // namespace duckdetector::zygisk
