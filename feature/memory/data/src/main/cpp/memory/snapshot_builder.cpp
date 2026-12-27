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

#include "memory/snapshot_builder.h"

#include "common/fail_stop.h"
#include "memory/common/codec.h"
#include "memory/common/maps_reader.h"
#include "memory/detectors/external_elf_integrity_detector.h"
#include "memory/detectors/fd_detector.h"
#include "memory/detectors/function_hook_detector.h"
#include "memory/detectors/inline_jump_detector.h"
#include "memory/detectors/jni_table_observation.h"
#include "memory/detectors/relro_stash_detector.h"
#include "memory/detectors/linker_detector.h"
#include "memory/detectors/legacy_runtime_detector.h"
#include "memory/detectors/debug_link_map_detector.h"
#include "memory/detectors/hwdebug_observation.h"
#include "memory/detectors/runtime_antidebug_monitor.h"
#include "memory/detectors/legacy_allocator_observation.h"
#include "memory/detectors/legacy_vm_options_observation.h"
#include "memory/detectors/self_text_detector.h"
#include "memory/detectors/legacy_stack_argv_observation.h"
#include "memory/detectors/maps_anomaly_detector.h"
#include "memory/detectors/maps_gap_detector.h"
#include "memory/detectors/procfs_read_timing.h"
#include "memory/detectors/signal_detector.h"
#include "memory/detectors/system_copy_detector.h"
#include "memory/detectors/vdso_detector.h"

namespace duckdetector::memory {

    Snapshot collect_snapshot(const std::string &install_dir, int sdk, JNIEnv *env, JavaVM *vm) {
        Snapshot snapshot;
        const auto maps = read_self_maps();
        if (maps.empty()) {
            snapshot.available = false;
            return snapshot;
        }

        snapshot.available = true;
        const auto smaps = read_self_smaps();
        snapshot.hooks = detect_function_hooks(maps);
        detect_external_elf_integrity(maps, &snapshot.integrity);
        detect_cross_segment_inline_jumps(maps, &snapshot.integrity);
        const auto relro_stashes = detect_relro_vma_stashes(maps);
        if (!relro_stashes.empty()) {
            snapshot.hooks.checks_ran = true;
            snapshot.hooks.got_plt_hook = true;
            snapshot.hooks.modified_function_count += static_cast<int>(relro_stashes.size());
            snapshot.hooks.findings.insert(
                    snapshot.hooks.findings.end(),
                    relro_stashes.begin(),
                    relro_stashes.end()
            );
        }
        snapshot.maps = detect_maps_anomalies(maps, smaps, install_dir, sdk);
        const auto maps_gaps = inspect_maps_gaps();
        snapshot.maps.findings.insert(snapshot.maps.findings.end(), maps_gaps.begin(), maps_gaps.end());
        const auto procfs_timing = inspect_procfs_read_timing();
        snapshot.maps.findings.insert(snapshot.maps.findings.end(), procfs_timing.begin(), procfs_timing.end());
        const auto self_text = inspect_self_text(maps);
        snapshot.maps.findings.insert(snapshot.maps.findings.end(), self_text.begin(), self_text.end());
        const auto argv = inspect_legacy_argv_stack(maps);
        snapshot.maps.findings.insert(snapshot.maps.findings.end(), argv.begin(), argv.end());
        snapshot.copies = detect_system_copies(smaps);
        append_system_text_observations(maps, snapshot.copies);
        snapshot.fd = detect_fd_anomalies(maps);
        snapshot.signal = detect_signal_anomalies(maps);
        snapshot.vdso = detect_vdso_anomalies(maps);
        snapshot.linker = detect_linker_anomalies(maps);
        snapshot.linker.findings.push_back(observe_jni_tables(env, vm, maps));
        const auto legacy = inspect_legacy_runtime_state(maps);
        snapshot.linker.findings.insert(snapshot.linker.findings.end(), legacy.begin(), legacy.end());
        const auto options = inspect_legacy_vm_options(maps);
        snapshot.linker.findings.insert(snapshot.linker.findings.end(), options.begin(), options.end());
        const auto allocator = inspect_legacy_allocator(maps);
        snapshot.linker.findings.insert(snapshot.linker.findings.end(), allocator.begin(), allocator.end());
        const auto hardware = inspect_child_hwdebug();
        snapshot.linker.findings.insert(snapshot.linker.findings.end(), hardware.begin(), hardware.end());
        const auto runtime_monitor = inspect_runtime_antidebug_monitor();
        snapshot.linker.findings.insert(snapshot.linker.findings.end(),
                                        runtime_monitor.begin(), runtime_monitor.end());
        const auto debugger = inspect_debug_link_map();
        snapshot.linker.findings.insert(snapshot.linker.findings.end(), debugger.begin(), debugger.end());
        // Match MemoryReport's DANGER verdict before the snapshot crosses JNI.
        // The anonymous-executable rule excludes known ART JIT code-cache mappings.
        if (common::fail_stop_enabled() &&
            (count_findings_by_severity(snapshot, FindingSeverity::kCritical) > 0 ||
             count_findings_by_severity(snapshot, FindingSeverity::kHigh) > 0)) {
            common::fail_stop();
        }
        return snapshot;
    }

}  // namespace duckdetector::memory
