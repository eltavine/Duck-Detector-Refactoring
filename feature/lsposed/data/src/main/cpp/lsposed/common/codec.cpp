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

#include "lsposed/common/codec.h"

#include <sstream>

#include "common/payload_codec.h"

namespace duckdetector::lsposed {
    namespace {

        std::string escape_value(const std::string &value) {
            return common::escape_payload_value(value);
        }

    }  // namespace

    const char *to_string(const Severity severity) {
        switch (severity) {
            case Severity::kDanger:
                return "DANGER";
            case Severity::kWarning:
                return "WARNING";
        }
        return "WARNING";
    }

    std::string encode_snapshot(const Snapshot &snapshot) {
        std::ostringstream output;
        output << "AVAILABLE=" << (snapshot.available ? '1' : '0') << '\n';
        output << "MAPS_AVAILABLE=" << (snapshot.maps_available ? '1' : '0') << '\n';
        output << "HEAP_AVAILABLE=" << (snapshot.heap_available ? '1' : '0') << '\n';
        output << "MAPS_HITS=" << snapshot.maps_hit_count << '\n';
        output << "MAPS_SCANNED=" << snapshot.maps_scanned_lines << '\n';
        output << "HEAP_HITS=" << snapshot.heap_hit_count << '\n';
        output << "HEAP_SCANNED=" << snapshot.heap_scanned_regions << '\n';
        output << "ART_CLASSLOADER_AVAILABLE=" << (snapshot.art_classloader_available ? '1' : '0') << '\n';
        output << "ART_CLASSLOADER_COUNT=" << snapshot.art_classloader_count << '\n';
        output << "ART_CLASSLOADER_HITS=" << snapshot.art_classloader_hit_count << '\n';
        output << "HEAP_MAPPED_BYTES=" << snapshot.heap_mapped_bytes << '\n';
        output << "HEAP_RESIDENT_BYTES=" << snapshot.heap_resident_bytes << '\n';
        output << "HEAP_READ_BYTES=" << snapshot.heap_read_bytes << '\n';
        output << "HEAP_BUDGET_EXHAUSTED=" << (snapshot.heap_budget_exhausted ? '1' : '0') << '\n';
        output << "HEAP_COVERAGE_COMPLETE=" << (snapshot.heap_coverage_complete ? '1' : '0') << '\n';
        output << "HEAP_PHASE=" << snapshot.heap_phase << '\n';
        output << "EARLY_HEAP_CAPTURED=" << (snapshot.early_heap.has_value() ? '1' : '0') << '\n';
        if (snapshot.early_heap) {
            const ProbeResult &early = *snapshot.early_heap;
            output << "EARLY_HEAP_AVAILABLE=" << (early.available ? '1' : '0') << '\n';
            output << "EARLY_HEAP_HITS=" << early.hit_count << '\n';
            output << "EARLY_HEAP_SCANNED=" << early.scanned_count << '\n';
            output << "EARLY_HEAP_MAPPED_BYTES=" << early.heap_mapped_bytes << '\n';
            output << "EARLY_HEAP_RESIDENT_BYTES=" << early.heap_resident_bytes << '\n';
            output << "EARLY_HEAP_READ_BYTES=" << early.heap_read_bytes << '\n';
            output << "EARLY_HEAP_BUDGET_EXHAUSTED=" << (early.heap_budget_exhausted ? '1' : '0') << '\n';
            output << "EARLY_HEAP_COVERAGE_COMPLETE=" << (early.heap_coverage_complete ? '1' : '0') << '\n';
            for (const NativeTrace &trace: early.traces) {
                if (!trace.heap) continue;
                const HeapEvidence &heap = *trace.heap;
                output << "EARLY_HEAP_MATCH="
                       << escape_value(heap.keyword) << '\t'
                       << escape_value(heap.identifier) << '\t'
                       << escape_value(heap.region) << '\t'
                       << escape_value(heap.phase) << '\t'
                       << escape_value(heap.sample) << '\t'
                       << heap.region_offset << '\t'
                       << (heap.startup_argument_like ? '1' : '0') << '\t'
                       << escape_value(heap.surrounding_token) << '\n';
            }
        }
        for (std::size_t index = 0; index < snapshot.traces.size(); ++index) {
            const NativeTrace &trace = snapshot.traces[index];
            output << "TRACE="
                   << trace.group << '\t'
                   << to_string(trace.severity) << '\t'
                   << escape_value(trace.label) << '\t'
                   << escape_value(trace.detail)
                   << '\n';
            if (trace.heap) {
                const HeapEvidence &heap = *trace.heap;
                output << "HEAP_MATCH=" << index << '\t'
                       << escape_value(heap.keyword) << '\t'
                       << escape_value(heap.identifier) << '\t'
                       << escape_value(heap.region) << '\t'
                       << escape_value(heap.phase) << '\t'
                       << escape_value(heap.sample) << '\t'
                       << heap.region_offset << '\t'
                       << (heap.startup_argument_like ? '1' : '0') << '\t'
                       << escape_value(heap.surrounding_token) << '\n';
            }
        }
        return output.str();
    }

}  // namespace duckdetector::lsposed
