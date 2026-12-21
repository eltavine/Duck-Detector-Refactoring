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

#include "lsposed/snapshot_builder.h"

#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include "common/witness_ledger.h"
#include "lsposed/probes/art_classloader_probe.h"
#include "lsposed/probes/heap_probe.h"
#include "lsposed/probes/maps_probe.h"

namespace duckdetector::lsposed {
    namespace {
        std::mutex heap_snapshot_mutex;
        std::optional<ProbeResult> early_heap_snapshot;

        void append_probe(
                Snapshot &snapshot,
                const ProbeResult &probe,
                std::set<std::string> &dedupe,
                const std::string &phase = {}
        ) {
            for (const NativeTrace &trace: probe.traces) {
                NativeTrace reported = trace;
                if (!phase.empty()) reported.detail += "; phase=" + phase;
                if (reported.heap) reported.heap->phase = phase;
                const std::string key = reported.group + "|" + reported.label + "|" + reported.detail;
                if (!dedupe.insert(key).second) {
                    continue;
                }
                snapshot.traces.push_back(std::move(reported));
            }
        }

    }  // namespace

    void capture_early_heap_snapshot() {
        std::lock_guard lock(heap_snapshot_mutex);
        if (early_heap_snapshot) return;
        ProbeResult captured = scan_heap_residuals();
        for (NativeTrace &trace: captured.traces)
            if (trace.heap) trace.heap->phase = "early-native-activity";
        early_heap_snapshot = std::move(captured);
    }

    Snapshot collect_heap_snapshot() {
        Snapshot snapshot;
        snapshot.available = true;

        // Runtime heap must be sampled on every scan, before this scan's Java
        // probes can introduce their own framework-related strings.
        const ProbeResult heap_probe = scan_heap_residuals();
        {
            std::lock_guard lock(heap_snapshot_mutex);
            snapshot.early_heap = early_heap_snapshot;
        }

        snapshot.heap_available = heap_probe.available;
        snapshot.heap_hit_count = heap_probe.hit_count;
        snapshot.heap_scanned_regions = heap_probe.scanned_count;
        snapshot.heap_mapped_bytes = heap_probe.heap_mapped_bytes;
        snapshot.heap_resident_bytes = heap_probe.heap_resident_bytes;
        snapshot.heap_read_bytes = heap_probe.heap_read_bytes;
        snapshot.heap_budget_exhausted = heap_probe.heap_budget_exhausted;
        snapshot.heap_coverage_complete = heap_probe.heap_coverage_complete;

        std::set<std::string> dedupe;
        append_probe(snapshot, heap_probe, dedupe, snapshot.heap_phase);
        return snapshot;
    }

    Snapshot collect_maps_snapshot() {
        Snapshot snapshot;
        snapshot.available = true;
        const ProbeResult maps_probe = scan_runtime_maps();
        snapshot.maps_available = maps_probe.available;
        snapshot.maps_hit_count = maps_probe.hit_count;
        snapshot.maps_scanned_lines = maps_probe.scanned_count;
        std::set<std::string> dedupe;
        append_probe(snapshot, maps_probe, dedupe);
        for (const NativeTrace &trace: maps_probe.traces) {
            if (trace.severity == Severity::kDanger) {
                common::witness_record("lsposed", common::kWitnessSeverityDanger);
                break;
            }
        }
        return snapshot;
    }

    Snapshot collect_art_classloader_snapshot(JavaVM *jvm) {
        Snapshot snapshot;
        snapshot.available = true;
        const ArtClassLoaderProbeResult art = scan_art_classloaders(jvm);
        snapshot.art_classloader_available = art.available;
        snapshot.art_classloader_count = art.classloader_count;
        snapshot.art_classloader_hit_count = art.hit_count;
        snapshot.traces = art.traces;
        return snapshot;
    }

    Snapshot collect_snapshot() {
        // Retain the combined entry point for existing JNI consumers.
        Snapshot maps = collect_maps_snapshot();
        Snapshot heap = collect_heap_snapshot();
        maps.heap_available = heap.heap_available;
        maps.heap_hit_count = heap.heap_hit_count;
        maps.heap_scanned_regions = heap.heap_scanned_regions;
        maps.heap_mapped_bytes = heap.heap_mapped_bytes;
        maps.heap_resident_bytes = heap.heap_resident_bytes;
        maps.heap_read_bytes = heap.heap_read_bytes;
        maps.heap_budget_exhausted = heap.heap_budget_exhausted;
        maps.heap_coverage_complete = heap.heap_coverage_complete;
        maps.heap_phase = std::move(heap.heap_phase);
        maps.early_heap = std::move(heap.early_heap);
        maps.traces.insert(maps.traces.end(), heap.traces.begin(), heap.traces.end());
        return maps;
    }
}  // namespace duckdetector::lsposed
