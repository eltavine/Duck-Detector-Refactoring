// SPDX-License-Identifier: Apache-2.0
#include "zygisk/heuristic_evidence.h"
#include "zygisk/probes/solist_probe.h"

#include <cassert>
#include <cstdint>
#include <vector>

using namespace duckdetector::zygisk;

namespace {

constexpr uintptr_t kBaseRun0 = 0x71000000u;
constexpr uintptr_t kBaseRun1 = 0x72000000u;
constexpr uintptr_t kStaticLinkerBlock = 0x70001020u;
constexpr uintptr_t kStride = 0x220u;

std::vector<uintptr_t> make_slots(uintptr_t base, const std::vector<size_t>& indices) {
    std::vector<uintptr_t> addresses;
    addresses.reserve(indices.size());
    for (const size_t index : indices) {
        addresses.push_back(base + index * kStride);
    }
    return addresses;
}

}  // namespace

int main() {
    // 1. Stock baseline: dlpi_adds - dlpi_subs matches total_entries, with preload unloads
    //    leaving both unfilled holes and free-list reuses bounded by dlpi_subs.
    //    Sequence: 0, 2, 4, 1, 3, 5, 6, 7, 8, 9, 12, 13 -> holes {10, 11} = 2,
    //    reclaimed {1, 3} (both < prefix_max 4) = 2; minimum_freed = 4 <= dlpi_subs (5).
    SoListObservation clean_exact;
    clean_exact.total_entries = 12;
    clean_exact.named_library_count = 11;
    clean_exact.mapped_shared_object_count = 11;
    clean_exact.has_counters = true;
    clean_exact.dlpi_adds = 17;
    clean_exact.dlpi_subs = 5;
    clean_exact.link_map_addresses = make_slots(
        kBaseRun0,
        {0, 2, 4, 1, 3, 5, 6, 7, 8, 9, 12, 13}
    );
    const auto stock_accounting = measure_soinfo_block_accounting(clean_exact.link_map_addresses);
    assert(stock_accounting.resolved);
    assert(stock_accounting.stride == kStride);
    assert(stock_accounting.unfilled_holes == 2);
    assert(stock_accounting.reclaimed_blocks == 2);
    assert(stock_accounting.minimum_freed_blocks() == 4);
    const auto exact_result = analyze_solist_observation(clean_exact);
    assert(exact_result.traces.empty());
    assert(exact_result.hit_count == 0);
    assert(exact_result.heuristic_families.empty());

    // 2. Stock baseline across a static linker block and two allocator pages, with bootstrap slack.
    SoListObservation clean_multirun = clean_exact;
    clean_multirun.total_entries = 15;
    clean_multirun.dlpi_adds = 13;
    clean_multirun.dlpi_subs = 0;
    clean_multirun.link_map_addresses = {kStaticLinkerBlock};
    for (size_t i = 0; i < 8; ++i) {
        clean_multirun.link_map_addresses.push_back(kBaseRun0 + i * kStride);
    }
    for (size_t i = 0; i < 4; ++i) {
        clean_multirun.link_map_addresses.push_back(kBaseRun1 + i * kStride);
    }
    const auto multirun_accounting = measure_soinfo_block_accounting(clean_multirun.link_map_addresses);
    assert(multirun_accounting.resolved);
    assert(multirun_accounting.minimum_freed_blocks() == 0);
    assert(analyze_solist_observation(clean_multirun).traces.empty());

    // 3. LIFO module unload + counter rewind: releasing slots 11 then 10 restores free_block_list_
    //    to 10 -> 11 -> 12..., so subsequent app loads take 10, 11 monotonically with 0 holes.
    SoListObservation lifo_clean;
    lifo_clean.total_entries = 12;
    lifo_clean.named_library_count = 11;
    lifo_clean.mapped_shared_object_count = 11;
    lifo_clean.has_counters = true;
    lifo_clean.dlpi_adds = 12;
    lifo_clean.dlpi_subs = 0;
    lifo_clean.link_map_addresses = make_slots(
        kBaseRun0,
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
    );
    assert(analyze_solist_observation(lifo_clean).traces.empty());

    // 4. Non-LIFO (FIFO) unload + counter rewind, followed by a single app dlopen:
    //    releasing slot 10 then slot 11 leaves free_block_list_ = 11 -> 10 -> 12...;
    //    loading one app library pops slot 11, leaving slot 10 as an unfilled hole while dlpi_subs=0.
    SoListObservation fifo_hole = lifo_clean;
    fifo_hole.total_entries = 11;
    fifo_hole.dlpi_adds = 11;
    fifo_hole.dlpi_subs = 0;
    fifo_hole.link_map_addresses = make_slots(
        kBaseRun0,
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11}
    );
    const auto fifo_hole_result = analyze_solist_observation(fifo_hole);
    assert(fifo_hole_result.hit_count == 1);
    assert(fifo_hole_result.traces.front().label == "Linker block allocator drift");
    assert(fifo_hole_result.traces.front().detail.find("holes=1, reclaimed=0") != std::string::npos);
    assert(count_heuristic_families({&fifo_hole_result}) == 1);

    // 5. Non-LIFO (FIFO) unload + counter rewind, followed by two app dlopens that refill every hole:
    //    slots 11 then 10 are popped, leaving 0 unfilled holes but 1 reclaimed-slot inversion (10 < 11).
    SoListObservation fifo_refilled = lifo_clean;
    fifo_refilled.link_map_addresses = make_slots(
        kBaseRun0,
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 10}
    );
    const auto fifo_refilled_result = analyze_solist_observation(fifo_refilled);
    assert(fifo_refilled_result.hit_count == 1);
    assert(fifo_refilled_result.traces.front().label == "Linker block allocator drift");
    assert(fifo_refilled_result.traces.front().detail.find("holes=0, reclaimed=1") != std::string::npos);
    assert(count_heuristic_families({&fifo_refilled_result}) == 1);

    // 6. Unaccounted solist unlinking: counters claim more active objects than dl_iterate_phdr exposed.
    SoListObservation unlinked = lifo_clean;
    unlinked.total_entries = 10;
    unlinked.link_map_addresses.clear();
    const auto drift_result = analyze_solist_observation(unlinked);
    assert(drift_result.hit_count == 1);
    assert(drift_result.traces.size() == 1);
    assert(drift_result.traces.front().label == "Linker counter drift");
    assert(drift_result.traces.front().detail.find("missing 2") != std::string::npos);
    assert(count_heuristic_families({&drift_result}) == 1);

    // 7. Corrupted / over-rewound counters: dlpi_subs > dlpi_adds.
    SoListObservation underflow = lifo_clean;
    underflow.dlpi_adds = 10;
    underflow.dlpi_subs = 12;
    const auto underflow_result = analyze_solist_observation(underflow);
    assert(underflow_result.hit_count == 1);
    assert(underflow_result.traces.front().label == "Linker counter underflow");
    assert(count_heuristic_families({&underflow_result}) == 1);

    // 8. Guard conditions: insufficient blocks, duplicate addresses, tied strides, or missing counters
    //    must fail closed without false positives.
    assert(!measure_soinfo_block_accounting(make_slots(kBaseRun0, {0, 1, 2, 3})).resolved);
    assert(!measure_soinfo_block_accounting(make_slots(kBaseRun0, {0, 1, 2, 3, 3, 4, 5, 6, 7})).resolved);
    std::vector<uintptr_t> tied_strides;
    uintptr_t cursor = kBaseRun0;
    for (int i = 0; i < 6; ++i) {
        tied_strides.push_back(cursor);
        cursor += 0x200u;
    }
    for (int i = 0; i < 6; ++i) {
        tied_strides.push_back(cursor);
        cursor += 0x240u;
    }
    tied_strides.push_back(cursor);
    assert(!measure_soinfo_block_accounting(tied_strides).resolved);

    SoListObservation no_counters = fifo_hole;
    no_counters.has_counters = false;
    assert(analyze_solist_observation(no_counters).traces.empty());

    SoListObservation inconsistent = fifo_hole;
    inconsistent.counters_inconsistent = true;
    assert(analyze_solist_observation(inconsistent).traces.empty());

    // 9. Multiple solist signals remain correlated under one HeuristicFamily::kSolist.
    SoListObservation combined = fifo_hole;
    combined.dlpi_adds = 13;
    combined.empty_path_count = 1;
    combined.mapped_shared_object_count = 16;
    const auto combined_result = analyze_solist_observation(combined);
    assert(combined_result.hit_count == 4);
    assert(count_heuristic_families({&combined_result}) == 1);
}
