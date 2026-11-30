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

#pragma once

#include "mount/detector_internal.h"
#include <charconv>
#include <map>
#include <set>
#include <string_view>

namespace duckdetector::mount::detail {

    struct LegacyMountEnvironment {
        size_t missingPeers = 0;
        unsigned allowedMissingPeers = 0;
        bool peerGap = false;
        bool minorGap = false;
        unsigned expectedMinor = 0;
        unsigned observedMinor = 0;
        std::string minorTarget;
    };

    // NativeTest FindMountInfoLoophole: master IDs only (not shared IDs).
    // Its storage allowances reference AOSP Zygote.cpp and vold EmulatedVolume.cpp.
    // /proc/self/mountinfo is scoped to this process's mount namespace; skipped IDs
    // are an original environment heuristic, not proof of root.
    inline LegacyMountEnvironment observe_legacy_mount_environment(
            const std::vector<MountInfoEntry>& entries, int sdk, bool reusePathExists) {
        LegacyMountEnvironment result;
        std::set<unsigned> masters;
        std::map<unsigned, const MountInfoEntry*> unnamed;
        bool noStorage = true, hasSdcardfs = false, reuseUnmounted = reusePathExists;
        for (const auto& entry : entries) {
            unsigned master = 0;
            for (std::string_view field : entry.optionalFields) {
                if (!field.starts_with("master:")) continue;
                field.remove_prefix(7);
                const auto [end, error] = std::from_chars(field.data(), field.data() + field.size(), master);
                if (error != std::errc{} || end != field.data() + field.size()) master = 0;
                break;
            }
            if (master == 0) continue;
            if (entry.target == "/storage") noStorage = false;
            if (sdk >= 30 && entry.fsType == "sdcardfs") hasSdcardfs = true;
            if (entry.target == "/mnt/reuse") reuseUnmounted = false;
            masters.insert(master);
            // The original set comparator orders and deduplicates on minor only,
            // retaining the first mount encountered for a given minor.
            if (entry.major == 0 && entry.root == "/") unnamed.emplace(entry.minor, &entry);
        }
        result.allowedMissingPeers = noStorage + hasSdcardfs + reuseUnmounted;
        // Equivalent to counting false entries in the original bitmap, without
        // allocating memory proportional to a potentially large master ID.
        if (!masters.empty()) result.missingPeers = *masters.rbegin() - masters.size();
        result.peerGap = result.missingPeers > result.allowedMissingPeers;

        unsigned last = 0;
        for (const auto& [minor, entry] : unnamed) {
            if (entry->target == "/dev") {
                last = minor;
                continue;
            }
            if (last != 0 && ++last != minor) {
                result.minorGap = true;
                result.expectedMinor = last;
                result.observedMinor = minor;
                result.minorTarget = entry->target;
                break;
            }
            if (entry->target == "/sys") break;
        }
        return result;
    }
} // namespace duckdetector::mount::detail
