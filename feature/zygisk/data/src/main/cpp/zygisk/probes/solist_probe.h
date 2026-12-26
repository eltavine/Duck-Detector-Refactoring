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
#include <string>
#include <vector>

#include "zygisk/common/types.h"

namespace duckdetector::zygisk {

struct AllocatorVma {
    uintptr_t start = 0;
    uintptr_t end = 0;
};

struct MatchedLinkMapNode {
    uintptr_t address = 0;
    std::string path;
    bool in_own_writable_segment = false;
};

struct SoInfoBlockAccounting {
    bool resolved = false;
    bool static_solinker_excluded = false;
    bool allocator_solinker_excluded = false;
    uintptr_t stride = 0;
    size_t matched_blocks = 0;
    uint64_t unfilled_holes = 0;
    uint64_t reclaimed_blocks = 0;
    std::string unresolved_reason;

    uint64_t minimum_freed_blocks() const {
        return unfilled_holes + reclaimed_blocks;
    }
};

struct SoListObservation {
    int total_entries = 0;
    int empty_path_count = 0;
    int named_library_count = 0;
    int mapped_shared_object_count = 0;
    bool has_counters = false;
    uint64_t dlpi_adds = 0;
    uint64_t dlpi_subs = 0;
    bool counters_inconsistent = false;
    std::vector<MatchedLinkMapNode> link_map_nodes;
    std::vector<uintptr_t> link_map_addresses;
    std::vector<AllocatorVma> allocator_vmas;
    std::string link_map_unavailable_reason;
};

struct SoListProbeOutput {
    ProbeResult signals;
    SolistAccountingObservation accounting;
};

const char* solist_accounting_state_name(SolistAccountingState state);
SoInfoBlockAccounting measure_soinfo_block_accounting(
    const std::vector<MatchedLinkMapNode>& link_map_nodes,
    const std::vector<AllocatorVma>& allocator_vmas = {}
);
SoInfoBlockAccounting measure_soinfo_block_accounting(
    const std::vector<uintptr_t>& link_map_addresses,
    const std::vector<AllocatorVma>& allocator_vmas = {}
);
SoListProbeOutput analyze_solist_observation(const SoListObservation& observation);
SoListProbeOutput collect_solist_probe();

}  // namespace duckdetector::zygisk
