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

#include <cassert>
#include <cstdint>
#include <string>
#include <vector>

namespace {

using duckdetector::zygisk::AllocatorVma;
using duckdetector::zygisk::HeuristicFamily;
using duckdetector::zygisk::SoInfoBlockAccounting;
using duckdetector::zygisk::SoListObservation;
using duckdetector::zygisk::SoListProbeOutput;
using duckdetector::zygisk::SolistAccountingState;
using duckdetector::zygisk::analyze_solist_observation;
using duckdetector::zygisk::measure_soinfo_block_accounting;

constexpr uintptr_t kPageSize384K = 65536U * 6U;  // 0x60000 (Android 15-16)
constexpr uintptr_t kStride = 0x300U;

bool has_trace_label(const SoListProbeOutput& output, const std::string& label) {
    for (const auto& trace : output.signals.traces) {
        if (trace.label == label) {
            return true;
        }
    }
    return false;
}

std::vector<uintptr_t> make_page_slots(
    const uintptr_t page_base,
    const size_t start_slot,
    const size_t count,
    const uintptr_t stride = kStride
) {
    std::vector<uintptr_t> slots;
    slots.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        slots.push_back(page_base + 0x10U + (start_slot + i) * stride);
    }
    return slots;
}

}  // namespace

int main() {
    // 1. Stock preload-unload baseline: single 384 KiB page, 1 hole accounted for by dlpi_subs=1.
    {
        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation obs;
        obs.total_entries = 10;
        obs.has_counters = true;
        obs.dlpi_adds = 11;
        obs.dlpi_subs = 1;
        obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        for (size_t i = 0; i < 11; ++i) {
            if (i == 4) continue;  // 1 legitimate unloaded slot
            obs.link_map_addresses.push_back(kBase + 0x10U + i * kStride);
        }
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 0);
        assert(output.accounting.state == SolistAccountingState::kEvaluated);
        assert(output.accounting.counters_evaluated);
        assert(output.accounting.allocator_evaluated);
        assert(output.accounting.unfilled_holes == 1);
        assert(output.accounting.reclaimed_blocks == 0);
    }

    // 2. Regression [P1]: failed dlopen (missing DT_NEEDED) makes dlpi_subs > dlpi_adds on stock Bionic.
    // 12 ordinary failed dlopen() calls turn (adds=8, subs=0, entries=8) into (adds=8, subs=12, entries=8).
    {
        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation obs;
        obs.total_entries = 8;
        obs.has_counters = true;
        obs.dlpi_adds = 8;
        obs.dlpi_subs = 12;
        obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        obs.link_map_addresses = make_page_slots(kBase, 0, 8);
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 0);
        assert(output.accounting.state == SolistAccountingState::kEvaluated);
        assert(output.accounting.counters_evaluated);
        assert(output.accounting.allocator_evaluated);
        assert(output.accounting.dlpi_adds == 8);
        assert(output.accounting.dlpi_subs == 12);
        assert(output.accounting.reason == "dlpi_subs_exceeds_dlpi_adds_failed_load_baseline");
    }

    // 3. Regression [P1]: two contiguous 0x60000-byte pages, stride 0x300, higher-address page
    // allocated first followed by lower-address page, ZERO free() calls.
    // 3a. Represented as two separate single-page 0x60000 VMAs -> 0 holes, 0 reclaimed, 0 hits.
    {
        constexpr uintptr_t kLowPage = 0x7000000000ULL;
        constexpr uintptr_t kHighPage = kLowPage + kPageSize384K;
        const size_t slots_per_page = (kPageSize384K - 16U) / kStride;  // 511
        std::vector<uintptr_t> addrs;
        addrs.reserve(slots_per_page * 2);
        for (size_t i = 0; i < slots_per_page; ++i) {
            addrs.push_back(kHighPage + 0x10U + i * kStride);
        }
        for (size_t i = 0; i < slots_per_page; ++i) {
            addrs.push_back(kLowPage + 0x10U + i * kStride);
        }

        SoListObservation obs;
        obs.total_entries = static_cast<int>(addrs.size());
        obs.has_counters = true;
        obs.dlpi_adds = addrs.size();
        obs.dlpi_subs = 0;
        obs.link_map_addresses = addrs;
        obs.allocator_vmas = {
            {kLowPage, kLowPage + kPageSize384K},
            {kHighPage, kHighPage + kPageSize384K},
        };
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 0);
        assert(output.accounting.state == SolistAccountingState::kEvaluated);
        assert(output.accounting.unfilled_holes == 0);
        assert(output.accounting.reclaimed_blocks == 0);
    }

    // 3b. Same two adjacent 0x60000 pages merged by Linux vma_merge into one 0xC0000 VMA:
    // page boundaries cannot be proved, so fail closed as PARTIAL (0 hits, unresolved).
    {
        constexpr uintptr_t kLowPage = 0x7000000000ULL;
        constexpr uintptr_t kHighPage = kLowPage + kPageSize384K;
        const size_t slots_per_page = (kPageSize384K - 16U) / kStride;
        std::vector<uintptr_t> addrs;
        addrs.reserve(slots_per_page * 2);
        for (size_t i = 0; i < slots_per_page; ++i) {
            addrs.push_back(kHighPage + 0x10U + i * kStride);
        }
        for (size_t i = 0; i < slots_per_page; ++i) {
            addrs.push_back(kLowPage + 0x10U + i * kStride);
        }

        SoListObservation obs;
        obs.total_entries = static_cast<int>(addrs.size());
        obs.has_counters = true;
        obs.dlpi_adds = addrs.size();
        obs.dlpi_subs = 0;
        obs.link_map_addresses = addrs;
        obs.allocator_vmas = {{kLowPage, kHighPage + kPageSize384K}};
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 0);
        assert(output.accounting.state == SolistAccountingState::kPartial);
        assert(output.accounting.counters_evaluated);
        assert(!output.accounting.allocator_evaluated);
        assert(output.accounting.reason == "ambiguous_allocator_page_boundary");
    }

    // 4. Clean LIFO unload with rewound counters leaves 0 holes and 0 reclaimed blocks.
    {
        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation obs;
        obs.total_entries = 10;
        obs.has_counters = true;
        obs.dlpi_adds = 10;
        obs.dlpi_subs = 0;
        obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        obs.link_map_addresses = make_page_slots(kBase, 0, 10);
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 0);
        assert(output.accounting.state == SolistAccountingState::kEvaluated);
    }

    // 5. Non-LIFO unload with rewound dlpi_subs=0 leaves an unfilled hole -> detected.
    {
        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation obs;
        obs.total_entries = 10;
        obs.has_counters = true;
        obs.dlpi_adds = 10;
        obs.dlpi_subs = 0;
        obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        for (size_t i = 0; i < 11; ++i) {
            if (i == 5) continue;
            obs.link_map_addresses.push_back(kBase + 0x10U + i * kStride);
        }
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 1);
        assert(has_trace_label(output, "Linker block allocator drift"));
        assert(output.signals.heuristic_families.count(HeuristicFamily::kSolist) == 1);
        assert(output.accounting.unfilled_holes == 1);
    }

    // 6. Refilled hole (reclaimed slot appears later in solist load order) -> detected even with 0 holes.
    {
        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation obs;
        obs.total_entries = 10;
        obs.has_counters = true;
        obs.dlpi_adds = 10;
        obs.dlpi_subs = 0;
        obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        for (size_t i = 0; i < 10; ++i) {
            if (i == 4) continue;
            obs.link_map_addresses.push_back(kBase + 0x10U + i * kStride);
        }
        obs.link_map_addresses.push_back(kBase + 0x10U + 4 * kStride);  // refilled at tail
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 1);
        assert(has_trace_label(output, "Linker block allocator drift"));
        assert(output.accounting.unfilled_holes == 0);
        assert(output.accounting.reclaimed_blocks == 1);
    }

    // 7. Unlinked object without rewinding counters -> Linker counter drift.
    {
        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation obs;
        obs.total_entries = 9;
        obs.has_counters = true;
        obs.dlpi_adds = 10;
        obs.dlpi_subs = 0;
        obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        obs.link_map_addresses = make_page_slots(kBase, 0, 9);
        const auto output = analyze_solist_observation(obs);
        assert(output.signals.hit_count == 1);
        assert(has_trace_label(output, "Linker counter drift"));
    }

    // 8. Regression [P2]: unevaluated states (missing DT_DEBUG, too few matched nodes, absent counters)
    // must report PARTIAL / UNAVAILABLE explicitly instead of EVALUATED.
    {
        SoListObservation missing_dt_debug;
        missing_dt_debug.total_entries = 12;
        missing_dt_debug.has_counters = true;
        missing_dt_debug.dlpi_adds = 12;
        missing_dt_debug.dlpi_subs = 0;
        missing_dt_debug.link_map_unavailable_reason = "dt_debug_unavailable";
        const auto out1 = analyze_solist_observation(missing_dt_debug);
        assert(out1.signals.hit_count == 0);
        assert(out1.accounting.state == SolistAccountingState::kPartial);
        assert(out1.accounting.counters_evaluated);
        assert(!out1.accounting.allocator_evaluated);
        assert(out1.accounting.reason == "dt_debug_unavailable");

        constexpr uintptr_t kBase = 0x7000000000ULL;
        SoListObservation too_few;
        too_few.total_entries = 4;
        too_few.has_counters = true;
        too_few.dlpi_adds = 4;
        too_few.dlpi_subs = 0;
        too_few.allocator_vmas = {{kBase, kBase + kPageSize384K}};
        too_few.link_map_addresses = make_page_slots(kBase, 0, 4);
        const auto out2 = analyze_solist_observation(too_few);
        assert(out2.signals.hit_count == 0);
        assert(out2.accounting.state == SolistAccountingState::kPartial);
        assert(out2.accounting.reason == "insufficient_matched_blocks");

        SoListObservation absent_counters;
        absent_counters.total_entries = 12;
        absent_counters.has_counters = false;
        const auto out3 = analyze_solist_observation(absent_counters);
        assert(out3.signals.hit_count == 0);
        assert(out3.accounting.state == SolistAccountingState::kUnavailable);
        assert(!out3.accounting.counters_evaluated);
        assert(!out3.accounting.allocator_evaluated);
        assert(out3.accounting.reason == "counters_unavailable");
    }

    // 9. Fail-closed without allocator VMAs.
    {
        const SoInfoBlockAccounting acc = measure_soinfo_block_accounting(
            make_page_slots(0x7000000000ULL, 0, 10), {}
        );
        assert(!acc.resolved);
        assert(acc.unresolved_reason == "allocator_vma_unavailable");
    }

    return 0;
}
