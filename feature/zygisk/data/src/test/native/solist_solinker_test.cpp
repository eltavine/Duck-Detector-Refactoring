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


// Allocator-backed solinker: the dynamic linker's own soinfo can be the first block of the
// soinfo page and still follow the executable in list order. That single inversion is not a
// reclaimed block, and it must not hide any other one.

#include "zygisk/probes/solist_probe.h"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <string>

namespace {

using duckdetector::zygisk::SoListObservation;
using duckdetector::zygisk::SoListProbeOutput;
using duckdetector::zygisk::SolistAccountingState;
using duckdetector::zygisk::analyze_solist_observation;
using duckdetector::zygisk::measure_soinfo_block_accounting;

constexpr uintptr_t kBase = 0x767baaa000ULL;
constexpr uintptr_t kPageSize384K = 65536U * 6U;
constexpr uintptr_t kStride = 0x2b8U;
constexpr char kDrift[] = "Linker block allocator drift";

uintptr_t slot(const size_t index) {
    return kBase + 0xe0U + index * kStride;
}

bool has_trace_label(const SoListProbeOutput& output, const std::string& label) {
    return std::any_of(output.signals.traces.begin(), output.signals.traces.end(),
                       [&](const auto& trace) { return trace.label == label; });
}

void seal(SoListObservation& obs) {
    obs.has_counters = true;
    obs.allocator_vmas = {{kBase, kBase + kPageSize384K}};
    obs.total_entries = static_cast<int>(obs.link_map_nodes.size());
    obs.dlpi_adds = obs.link_map_nodes.size();
    obs.dlpi_subs = 0;
}

}  // namespace

int main() {
    // Executable in slot 1, linker in slot 0, every later object in the next slot.
    SoListObservation device;
    device.link_map_nodes.push_back({slot(1), "/system/bin/app_process64", false});
    device.link_map_nodes.push_back({slot(0), "/system/bin/linker64", false});
    device.link_map_nodes.push_back({slot(2), "[vdso]", false});
    for (size_t i = 3; i < 12; ++i) {
        device.link_map_nodes.push_back({slot(i), "/system/lib64/libutils.so", false});
    }
    seal(device);
    const auto device_out = analyze_solist_observation(device);
    assert(device_out.signals.hit_count == 0);
    assert(!has_trace_label(device_out, kDrift));
    assert(device_out.accounting.state == SolistAccountingState::kEvaluated);
    assert(device_out.accounting.allocator_evaluated);
    assert(device_out.accounting.matched_blocks == 12);
    assert(device_out.accounting.unfilled_holes == 0);
    assert(device_out.accounting.reclaimed_blocks == 0);
    const auto device_acc = measure_soinfo_block_accounting(
        device.link_map_nodes, device.allocator_vmas);
    assert(device_acc.allocator_solinker_excluded);
    assert(!device_acc.static_solinker_excluded);

    // A block reclaimed after an uncounted unload is still found next to it.
    auto reclaimed = device;
    std::swap(reclaimed.link_map_nodes[6].address, reclaimed.link_map_nodes[11].address);
    const auto reclaimed_out = analyze_solist_observation(reclaimed);
    assert(has_trace_label(reclaimed_out, kDrift));
    assert(reclaimed_out.accounting.reclaimed_blocks >= 1);

    // A linker-named node anywhere but the first slot gets no exemption.
    SoListObservation moved;
    moved.link_map_nodes.push_back({slot(0), "/system/bin/app_process64", false});
    moved.link_map_nodes.push_back({slot(1), "[vdso]", false});
    for (size_t i = 2; i < 10; ++i) {
        if (i != 4) {
            moved.link_map_nodes.push_back({slot(i), "/system/lib64/libutils.so", false});
        }
    }
    moved.link_map_nodes.push_back({slot(4), "/system/bin/linker64", false});
    seal(moved);
    const auto moved_out = analyze_solist_observation(moved);
    assert(has_trace_label(moved_out, kDrift));
    assert(moved_out.accounting.reclaimed_blocks == 1);
    assert(!measure_soinfo_block_accounting(
        moved.link_map_nodes, moved.allocator_vmas).allocator_solinker_excluded);

    // A second solinker claim, static or allocator-backed, fails closed.
    for (const bool static_claim : {true, false}) {
        auto both = device;
        both.link_map_nodes.push_back({
            static_claim ? 0x7100123400ULL : slot(12), "/system/bin/linker64", static_claim,
        });
        both.total_entries += 1;
        both.dlpi_adds += 1;
        const auto both_out = analyze_solist_observation(both);
        assert(both_out.signals.hit_count == 0);
        assert(both_out.accounting.state == SolistAccountingState::kPartial);
        assert(both_out.accounting.reason == "duplicate_static_solinker");
    }

    // The exemption covers the linker's own inversion only: with the linker first in the list
    // as well, nothing is excluded from the count that follows.
    auto ordered = device;
    std::swap(ordered.link_map_nodes[0], ordered.link_map_nodes[1]);
    const auto ordered_out = analyze_solist_observation(ordered);
    assert(ordered_out.signals.hit_count == 0);
    assert(ordered_out.accounting.reclaimed_blocks == 0);
    std::swap(ordered.link_map_nodes[5].address, ordered.link_map_nodes[9].address);
    assert(has_trace_label(analyze_solist_observation(ordered), kDrift));

    return 0;
}
