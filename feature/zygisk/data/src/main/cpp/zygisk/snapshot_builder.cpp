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

#include "common/witness_ledger.h"
#include "zygisk/snapshot_builder.h"
#include "zygisk/heuristic_evidence.h"

#include "zygisk/probes/atexit_probe.h"
#include "zygisk/probes/environment_probe.h"
#include "zygisk/probes/fd_probe.h"
#include "zygisk/probes/heap_entropy_probe.h"
#include "zygisk/probes/linker_hook_probe.h"
#include "zygisk/probes/namespace_probe.h"
#include "zygisk/probes/pthread_key_probe.h"
#include "zygisk/probes/smaps_probe.h"
#include "zygisk/probes/solist_probe.h"
#include "zygisk/probes/thread_probe.h"
#include "zygisk/probes/vmap_probe.h"

#include <string_view>
#include <sys/system_properties.h>

namespace duckdetector::zygisk {

    namespace {

        void merge_probe(
                Snapshot &snapshot,
                const ProbeResult &probe
        ) {
            snapshot.strong_hits += probe.strong_hits;
            snapshot.traces.insert(snapshot.traces.end(), probe.traces.begin(), probe.traces.end());
        }

    }  // namespace

    Snapshot collect_snapshot() {
        Snapshot snapshot;
        snapshot.simd_stack = early_simd_stack_observation();
        // Magisk 31.1 ZygiskState::set_prop prefixes the previous bridge, if any.
        // Never treat a missing property as evidence that the bridge is disabled.
        if (const auto *bridge = __system_property_find("ro.dalvik.vm.native.bridge")) {
            __system_property_read_callback(bridge, [](void *out, const char *, const char *value, uint32_t) {
                if (*value) {
                    *static_cast<std::optional<bool> *>(out) = std::string_view(value).starts_with("libzygisk.so");
                }
            }, &snapshot.zygisk_bridge);
        }
        const auto maps = read_proc_maps();
        if (maps.empty()) {
            return snapshot;
        }

        snapshot.available = true;

        const auto solist = collect_solist_probe();
        const auto environment = collect_environment_probe();
        const auto vmap = collect_vmap_probe();
        const auto atexit = collect_atexit_probe();
        const auto pthread_keys = collect_pthread_key_probe();
        const auto smaps = collect_smaps_probe();
        const auto namespace_probe = collect_namespace_probe();
        const auto linker_hook = collect_linker_hook_probe();
        const auto heap = collect_heap_entropy_probe();
        const auto threads = collect_thread_probe();
        const auto fd = collect_fd_probe();

        snapshot.heap_available = heap.supported;
        snapshot.tracer_pid = threads.numeric_value;

        snapshot.solist_hits = solist.signals.hit_count;
        snapshot.solist_accounting = solist.accounting;
        snapshot.vmap_hits = vmap.hit_count;
        snapshot.atexit_hits = atexit.signals.hit_count;
        snapshot.atexit_table = atexit.table;
        snapshot.pthread_key_hits = pthread_keys.signals.hit_count;
        snapshot.pthread_key_table = pthread_keys.table;
        snapshot.smaps_hits = smaps.hit_count;
        snapshot.namespace_hits = namespace_probe.hit_count;
        snapshot.linker_hook_hits = linker_hook.hit_count;
        snapshot.heap_hits = heap.hit_count;
        snapshot.thread_hits = threads.hit_count;
        snapshot.fd_hits = fd.hit_count;

        merge_probe(snapshot, solist.signals);
        merge_probe(snapshot, environment);
        merge_probe(snapshot, vmap);
        merge_probe(snapshot, atexit.signals);
        merge_probe(snapshot, pthread_keys.signals);
        merge_probe(snapshot, smaps);
        merge_probe(snapshot, namespace_probe);
        merge_probe(snapshot, linker_hook);
        merge_probe(snapshot, heap);
        merge_probe(snapshot, threads);
        merge_probe(snapshot, fd);
        // Different procfs views of loader-path residue are one heuristic family.
        snapshot.heuristic_hits = count_heuristic_families({
                &solist.signals, &environment, &vmap, &atexit.signals, &pthread_keys.signals,
                &smaps, &namespace_probe, &linker_hook, &heap, &threads, &fd,
        });
        if (snapshot.tracer_pid > 0 || snapshot.strong_hits > 0) {
            common::witness_record("zygisk", common::kWitnessSeverityDanger);
        }

        return snapshot;
    }

}  // namespace duckdetector::zygisk
