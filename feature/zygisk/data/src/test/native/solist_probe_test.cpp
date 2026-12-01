// SPDX-License-Identifier: Apache-2.0
#include "zygisk/heuristic_evidence.h"
#include "zygisk/probes/solist_probe.h"

#include <cassert>

using namespace duckdetector::zygisk;

int main() {
    // Stock baseline: dlpi_adds - dlpi_subs matches total_entries, even with non-zero preload unloads.
    SoListObservation clean_exact;
    clean_exact.total_entries = 120;
    clean_exact.named_library_count = 117;
    clean_exact.mapped_shared_object_count = 118;
    clean_exact.has_counters = true;
    clean_exact.dlpi_adds = 127;
    clean_exact.dlpi_subs = 7;
    const auto exact_result = analyze_solist_observation(clean_exact);
    assert(exact_result.traces.empty());
    assert(exact_result.hit_count == 0);
    assert(exact_result.heuristic_families.empty());

    // Stock baseline with bootstrap slack (total_entries > dlpi_adds - dlpi_subs).
    SoListObservation clean_slack = clean_exact;
    clean_slack.total_entries = 123;
    assert(analyze_solist_observation(clean_slack).traces.empty());

    // Unaccounted solist unlinking: counters claim more active objects than dl_iterate_phdr exposed.
    SoListObservation unlinked = clean_exact;
    unlinked.total_entries = 118;
    const auto drift_result = analyze_solist_observation(unlinked);
    assert(drift_result.hit_count == 1);
    assert(drift_result.traces.size() == 1);
    assert(drift_result.traces.front().label == "Linker counter drift");
    assert(drift_result.traces.front().detail.find("missing 2") != std::string::npos);
    assert(count_heuristic_families({&drift_result}) == 1);

    // Corrupted / over-rewound counters: dlpi_subs > dlpi_adds.
    SoListObservation underflow = clean_exact;
    underflow.dlpi_adds = 10;
    underflow.dlpi_subs = 12;
    const auto underflow_result = analyze_solist_observation(underflow);
    assert(underflow_result.hit_count == 1);
    assert(underflow_result.traces.front().label == "Linker counter underflow");
    assert(count_heuristic_families({&underflow_result}) == 1);

    // Unavailable or mid-walk inconsistent counters must not produce false positives.
    SoListObservation no_counters = unlinked;
    no_counters.has_counters = false;
    assert(analyze_solist_observation(no_counters).traces.empty());

    SoListObservation inconsistent = unlinked;
    inconsistent.counters_inconsistent = true;
    assert(analyze_solist_observation(inconsistent).traces.empty());

    // Multiple solist signals remain correlated under one HeuristicFamily::kSolist.
    SoListObservation combined = unlinked;
    combined.empty_path_count = 1;
    combined.mapped_shared_object_count = 130;
    const auto combined_result = analyze_solist_observation(combined);
    assert(combined_result.hit_count == 3);
    assert(count_heuristic_families({&combined_result}) == 1);
}
