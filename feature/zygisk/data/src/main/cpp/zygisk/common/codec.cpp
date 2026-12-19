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

#include "zygisk/common/codec.h"
#include "zygisk/probes/atexit/table.h"
#include "zygisk/probes/pthread_key/key_table.h"
#include "zygisk/probes/solist_probe.h"

#include <sstream>

#include "common/payload_codec.h"

namespace duckdetector::zygisk {

    namespace {

        const char *group_to_string(const SignalGroup group) {
            switch (group) {
                case SignalGroup::kCrossProcess:
                    return "CROSS_PROCESS";
                case SignalGroup::kRuntime:
                    return "RUNTIME";
                case SignalGroup::kLinker:
                    return "LINKER";
                case SignalGroup::kMaps:
                    return "MAPS";
                case SignalGroup::kHeap:
                    return "HEAP";
                case SignalGroup::kThreads:
                    return "THREADS";
                case SignalGroup::kFd:
                    return "FD";
            }
            return "MAPS";
        }

        const char *severity_to_string(const SignalSeverity severity) {
            switch (severity) {
                case SignalSeverity::kDanger:
                    return "DANGER";
                case SignalSeverity::kWarning:
                    return "WARNING";
            }
            return "WARNING";
        }

    }  // namespace

    std::string escape_value(const std::string &value) {
        return common::escape_payload_value(value);
    }

    std::string encode_snapshot(const Snapshot &snapshot) {
        std::ostringstream output;
        output << "AVAILABLE=" << (snapshot.available ? '1' : '0') << '\n';
        output << "SIMD_STACK_STATE=" << simd_stack_state_name(snapshot.simd_stack.state) << '\n';
        output << "SIMD_STACK_LOCATORS=" << snapshot.simd_stack.locators << '\n';
        output << "SIMD_STACK_DESCRIPTORS=" << snapshot.simd_stack.descriptors << '\n';
        output << "HEAP_AVAILABLE=" << (snapshot.heap_available ? '1' : '0') << '\n';
        output << "TRACER_PID=" << snapshot.tracer_pid << '\n';
        if (snapshot.zygisk_bridge.has_value()) {
            output << "ZYGISK_BRIDGE=" << (*snapshot.zygisk_bridge ? '1' : '0') << '\n';
        }
        output << "STRONG_HITS=" << snapshot.strong_hits << '\n';
        output << "HEURISTIC_HITS=" << snapshot.heuristic_hits << '\n';
        output << "SOLIST_HITS=" << snapshot.solist_hits << '\n';
        output << "SOLIST_ACCOUNTING_STATE="
               << solist_accounting_state_name(snapshot.solist_accounting.state) << '\n';
        output << "SOLIST_COUNTERS_EVALUATED="
               << (snapshot.solist_accounting.counters_evaluated ? '1' : '0') << '\n';
        output << "SOLIST_ALLOCATOR_EVALUATED="
               << (snapshot.solist_accounting.allocator_evaluated ? '1' : '0') << '\n';
        output << "SOLIST_DLPI_ADDS=" << snapshot.solist_accounting.dlpi_adds << '\n';
        output << "SOLIST_DLPI_SUBS=" << snapshot.solist_accounting.dlpi_subs << '\n';
        output << "SOLIST_OBSERVED_ENTRIES=" << snapshot.solist_accounting.observed_entries << '\n';
        output << "SOLIST_MATCHED_BLOCKS=" << snapshot.solist_accounting.matched_blocks << '\n';
        output << "SOLIST_UNFILLED_HOLES=" << snapshot.solist_accounting.unfilled_holes << '\n';
        output << "SOLIST_RECLAIMED_BLOCKS=" << snapshot.solist_accounting.reclaimed_blocks << '\n';
        output << "SOLIST_ACCOUNTING_REASON="
               << escape_value(snapshot.solist_accounting.reason) << '\n';
        output << "VMAP_HITS=" << snapshot.vmap_hits << '\n';
        output << "ATEXIT_HITS=" << snapshot.atexit_hits << '\n';
        output << "ATEXIT_TABLE_STATE=" << atexit::state_name(snapshot.atexit_table.state) << '\n';
        output << "ATEXIT_TABLE_DUMPABLE=" << snapshot.atexit_table.dumpable << '\n';
        output << "ATEXIT_TABLE_ENTRIES=" << snapshot.atexit_table.entries << '\n';
        output << "ATEXIT_TABLE_NULLS=" << snapshot.atexit_table.null_entries << '\n';
        output << "ATEXIT_TABLE_EXTRACTED=" << snapshot.atexit_table.extracted_entries << '\n';
        output << "ATEXIT_TABLE_GAPS=" << snapshot.atexit_table.anchored_gaps << '\n';
        output << "ATEXIT_TABLE_CALLBACKS=" << snapshot.atexit_table.anonymous_callbacks << '\n';
        output << "ATEXIT_TABLE_UNMAPPED_CALLBACKS=" << snapshot.atexit_table.unmapped_callbacks << '\n';
        output << "ATEXIT_TABLE_METADATA_DRIFT=" << (snapshot.atexit_table.metadata_drift ? '1' : '0') << '\n';
        output << "ATEXIT_TABLE_DETAIL=" << escape_value(snapshot.atexit_table.detail) << '\n';
        output << "PTHREAD_KEY_HITS=" << snapshot.pthread_key_hits << '\n';
        output << "PTHREAD_KEY_STATE=" << pthread_key::state_name(snapshot.pthread_key_table.state) << '\n';
        output << "PTHREAD_KEY_DUMPABLE=" << snapshot.pthread_key_table.dumpable << '\n';
        output << "PTHREAD_KEY_ACTIVE=" << snapshot.pthread_key_table.active_keys << '\n';
        output << "PTHREAD_KEY_DELETED=" << snapshot.pthread_key_table.deleted_keys << '\n';
        output << "PTHREAD_KEY_STALE_UNMAPPED=" << snapshot.pthread_key_table.stale_unmapped_destructors << '\n';
        output << "PTHREAD_KEY_DANGLING_ACTIVE=" << snapshot.pthread_key_table.dangling_active_destructors << '\n';
        output << "PTHREAD_KEY_ANONYMOUS=" << snapshot.pthread_key_table.anonymous_destructors << '\n';
        output << "PTHREAD_KEY_DETAIL=" << escape_value(snapshot.pthread_key_table.detail) << '\n';
        output << "SMAPS_HITS=" << snapshot.smaps_hits << '\n';
        output << "NAMESPACE_HITS=" << snapshot.namespace_hits << '\n';
        output << "LINKER_HOOK_HITS=" << snapshot.linker_hook_hits << '\n';
        output << "HEAP_HITS=" << snapshot.heap_hits << '\n';
        output << "THREAD_HITS=" << snapshot.thread_hits << '\n';
        output << "FD_HITS=" << snapshot.fd_hits << '\n';
        for (const auto &trace: snapshot.traces) {
            output << "TRACE="
                   << group_to_string(trace.group) << '\t'
                   << severity_to_string(trace.severity) << '\t'
                   << escape_value(trace.label) << '\t'
                   << escape_value(trace.detail) << '\n';
        }
        return output.str();
    }

}  // namespace duckdetector::zygisk
