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
#include <link.h>
#include <set>
#include <sstream>

namespace duckdetector::zygisk {

namespace {

struct SoListScanState {
    int callback_index = 0;
    int empty_path_count = 0;
    std::set<std::string> named_libraries;
    bool has_counters = false;
    uint64_t dlpi_adds = 0;
    uint64_t dlpi_subs = 0;
    bool counters_inconsistent = false;
};

std::string normalize_library_path(std::string path) {
    constexpr std::string_view kDeletedSuffix = " (deleted)";
    if (path.size() > kDeletedSuffix.size() &&
        path.compare(path.size() - kDeletedSuffix.size(), kDeletedSuffix.size(), kDeletedSuffix) == 0) {
        path.erase(path.size() - kDeletedSuffix.size());
    }
    return path;
}

}  // namespace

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
        }
    }

    result.hit_count = static_cast<int>(result.traces.size());
    if (result.hit_count > 0) {
        result.heuristic_families.insert(HeuristicFamily::kSolist);
    }
    return result;
}

ProbeResult collect_solist_probe() {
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
            const std::string name = info->dlpi_name == nullptr ? std::string() : std::string(info->dlpi_name);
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
    for (const auto& entry : maps) {
        if (entry.path.find(".so") != std::string::npos && entry.executable()) {
            mapped_shared_objects.insert(normalize_library_path(entry.path));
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
    return analyze_solist_observation(observation);
}

}  // namespace duckdetector::zygisk
