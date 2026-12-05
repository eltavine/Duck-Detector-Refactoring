// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/pthread_key_probe.h"
#include "zygisk/probes/pthread_key/key_table.h"

#include <sys/prctl.h>

namespace duckdetector::zygisk {

    PthreadKeyProbeResult collect_pthread_key_probe() {
        PthreadKeyProbeResult output;
        output.table.dumpable = prctl(PR_GET_DUMPABLE);
        auto &result = output.signals;

        const auto before_maps = read_proc_maps();
        if (before_maps.empty()) {
            result.available = false;
            output.table.state = PthreadKeyTableState::kUnavailable;
            output.table.detail = "This process's memory map could not be read.";
            return output;
        }

        const auto snapshot = pthread_key::read_key_table(before_maps);
        output.table.state = snapshot.state;
        output.table.detail = snapshot.detail;
        if (snapshot.state != PthreadKeyTableState::kCollected) {
            return output;
        }

        const auto after_maps = read_proc_maps();
        if (after_maps.empty()) {
            output.table.state = PthreadKeyTableState::kUnavailable;
            output.table.detail = "Post-read memory map could not be verified.";
            return output;
        }

        const auto evidence = pthread_key::interpret_key_table(
                snapshot.first_slots,
                snapshot.second_slots,
                snapshot.page_size,
                before_maps,
                after_maps
        );
        if (!evidence.layout_valid) {
            output.table.state = PthreadKeyTableState::kInvalid;
            output.table.detail = "Libc pthread_key table contents failed structural validation.";
            return output;
        }

        output.table.active_keys = evidence.active_keys;
        output.table.deleted_keys = evidence.deleted_keys;
        output.table.stale_unmapped_destructors = evidence.stale_unmapped_destructors;
        output.table.dangling_active_destructors = evidence.dangling_active_destructors;
        output.table.anonymous_destructors = evidence.anonymous_destructors;

        if (evidence.unstable_slots > 0) {
            output.table.state = PthreadKeyTableState::kPartial;
            output.table.detail += " " + std::to_string(evidence.unstable_slots) +
                                   " slot(s) changed during sampling and were skipped.";
        }

        result.traces.insert(result.traces.end(), evidence.traces.begin(), evidence.traces.end());
        const size_t hits = evidence.stale_unmapped_destructors +
                            evidence.dangling_active_destructors +
                            evidence.anonymous_destructors;
        if (hits > 0) {
            result.hit_count = static_cast<int>(hits);
            result.heuristic_families.insert(HeuristicFamily::kPthreadKey);
        }
        return output;
    }

}  // namespace duckdetector::zygisk
