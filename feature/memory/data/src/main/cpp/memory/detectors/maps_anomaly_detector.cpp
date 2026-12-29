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

#include "memory/detectors/maps_anomaly_detector.h"

#include "memory/common/maps_reader.h"
#include "memory/common/native_copy.h"
#include "memory/detectors/legacy_map_identity_detector.h"

#include <sstream>
#include <utility>

namespace duckdetector::memory {
    namespace {

        std::string hex_value(const std::uintptr_t value) {
            std::ostringstream out;
            out << std::hex << value;
            return out.str();
        }

        copy::CopyArg region_copy_arg(const std::string &path) {
            return path.empty() ? copy::CopyArg(copy::MapsRegionAnonymous())
                                : copy::CopyArg(path);
        }

        Finding make_map_finding(
                const char *category,
                const char *label,
                const FindingSeverity severity,
                const std::string &detail,
                copy::CopyText labelCopy,
                copy::CopyText detailCopy
        ) {
            return Finding{
                    .section = "MAPS",
                    .category = category,
                    .label = label,
                    .detail = detail,
                    .severity = severity,
                    .label_copy = std::move(labelCopy),
                    .detail_copy = std::move(detailCopy),
            };
        }

        bool is_relevant_exec_entry(const MapEntry &entry) {
            return entry.executable && !is_benign_art_code_cache_path(entry.path);
        }

    }  // namespace

    MapsSignals detect_maps_anomalies(
            const std::vector<MapEntry> &maps,
            const std::vector<SmapsEntry> &smaps,
            const std::string &install_dir, int sdk
    ) {
        MapsSignals signals;

        for (const MapEntry &entry: maps) {
            if (!is_relevant_exec_entry(entry)) {
                continue;
            }

            if (entry.writable) {
                signals.writable_exec = true;
                std::ostringstream detail;
                detail << "Writable+executable mapping 0x" << std::hex << entry.start
                       << "-0x" << entry.end << " "
                       << (entry.path.empty() ? "[anonymous]" : entry.path);
                signals.findings.push_back(
                        make_map_finding("TEXT_SECTION", "Writable executable region",
                                         FindingSeverity::kHigh, detail.str(),
                                         copy::MapsAnomalyWritableExecutable(),
                                         copy::MapsAnomalyDetailWritableExecutable(
                                                 hex_value(entry.start), hex_value(entry.end),
                                                 region_copy_arg(entry.path)))
                );
            }

            if (is_anonymous_path(entry.path)) {
                signals.anonymous_exec = true;
                std::ostringstream detail;
                detail << "Executable anonymous mapping 0x" << std::hex << entry.start
                       << "-0x" << entry.end << " "
                       << (entry.path.empty() ? "[anonymous]" : entry.path);
                signals.findings.push_back(
                        make_map_finding("SMAPS", "Anonymous executable code",
                                         FindingSeverity::kHigh, detail.str(),
                                         copy::MapsAnomalyAnonymousExecutable(),
                                         copy::MapsAnomalyDetailAnonymousExecutable(
                                                 hex_value(entry.start), hex_value(entry.end),
                                                 region_copy_arg(entry.path)))
                );
            }
        }

        for (const SmapsEntry &entry: smaps) {
            if (!is_relevant_exec_entry(entry.map)) {
                continue;
            }

            if (entry.swap_kb > 0) {
                signals.swapped_exec = true;
                std::ostringstream detail;
                detail << entry.map.path << " has " << entry.swap_kb
                       << " kB swapped executable pages";
                signals.findings.push_back(
                        make_map_finding("SMAPS", "Swapped executable pages",
                                         FindingSeverity::kMedium, detail.str(),
                                         copy::MapsAnomalySwappedExecutable(),
                                         copy::MapsAnomalyDetailSwappedExecutable(
                                                 entry.map.path, entry.swap_kb))
                );
            }

            if (entry.shared_dirty_kb > 0 && is_system_path(entry.map.path)) {
                signals.shared_dirty_exec = true;
                std::ostringstream detail;
                detail << entry.map.path << " has " << entry.shared_dirty_kb
                       << " kB shared-dirty executable pages";
                signals.findings.push_back(
                        make_map_finding("SMAPS", "Shared-dirty system code",
                                         FindingSeverity::kHigh, detail.str(),
                                         copy::MapsAnomalySharedDirtySystem(),
                                         copy::MapsAnomalyDetailSharedDirtySystem(
                                                 entry.map.path, entry.shared_dirty_kb))
                );
            }
        }

        const auto legacyFindings = inspect_legacy_map_identities(maps, install_dir, sdk);
        signals.findings.insert(
                signals.findings.end(), legacyFindings.begin(), legacyFindings.end());

        return signals;
    }

}  // namespace duckdetector::memory
