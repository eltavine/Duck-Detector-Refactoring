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
#include "memory/detectors/legacy_map_identity_detector.h"

#include <sstream>

namespace duckdetector::memory {
    namespace {

        Finding make_map_finding(
                const char *category,
                const char *label,
                const FindingSeverity severity,
                const std::string &detail
        ) {
            return Finding{
                    .section = "MAPS",
                    .category = category,
                    .label = label,
                    .detail = detail,
                    .severity = severity,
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

        bool has_flutter_runtime = false;
        for (const MapEntry &entry: maps) {
            if (entry.path.empty()) {
                continue;
            }
            const std::string base = to_lower_ascii(basename_of(entry.path));
            if (base == "libflutter.so" || base == "libapp.so") {
                has_flutter_runtime = true;
                break;
            }
        }

        constexpr std::uintptr_t kSmallTrampolineLimitBytes = 256U * 1024U;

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
                                         FindingSeverity::kHigh, detail.str())
                );
            }

            if (is_anonymous_path(entry.path)) {
                const std::uintptr_t seg_bytes =
                        entry.end > entry.start ? (entry.end - entry.start) : 0U;
                const size_t seg_kb = static_cast<size_t>((seg_bytes + 1023U) / 1024U);
                const bool is_small_trampoline = seg_bytes < kSmallTrampolineLimitBytes;

                std::ostringstream detail;
                detail << "Executable anonymous mapping 0x" << std::hex << entry.start
                       << "-0x" << entry.end << std::dec << " (" << seg_kb << " kB) "
                       << (entry.path.empty() ? "[anonymous]" : entry.path);

                if (is_small_trampoline && !has_flutter_runtime) {
                    signals.anonymous_exec = true;
                    detail << " [< 256 kB trampoline / hidden-module profile]";
                    signals.findings.push_back(
                            make_map_finding("SMAPS", "Small anonymous executable region",
                                             FindingSeverity::kHigh, detail.str())
                    );
                } else {
                    if (!has_flutter_runtime) {
                        signals.anonymous_exec = true;
                    }
                    detail << (has_flutter_runtime
                            ? " [Flutter/Dart VM runtime present; downgraded to review unless corroborated]"
                            : " [>= 256 kB anonymous executable heap outside ART/Flutter]");
                    signals.findings.push_back(
                            make_map_finding(
                                    "SMAPS",
                                    has_flutter_runtime
                                            ? "Anonymous executable code (Flutter runtime)"
                                            : "Large anonymous executable heap",
                                    has_flutter_runtime
                                            ? FindingSeverity::kMedium
                                            : FindingSeverity::kHigh,
                                    detail.str()
                            )
                    );
                }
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
                                         FindingSeverity::kMedium, detail.str())
                );
            }

            if (entry.shared_dirty_kb > 0 && is_system_path(entry.map.path)) {
                signals.shared_dirty_exec = true;
                std::ostringstream detail;
                detail << entry.map.path << " has " << entry.shared_dirty_kb
                       << " kB shared-dirty executable pages";
                signals.findings.push_back(
                        make_map_finding("SMAPS", "Shared-dirty system code",
                                         FindingSeverity::kHigh, detail.str())
                );
            }
        }

        const auto legacyFindings = inspect_legacy_map_identities(maps, install_dir, sdk);
        signals.findings.insert(
                signals.findings.end(), legacyFindings.begin(), legacyFindings.end());

        return signals;
    }

}  // namespace duckdetector::memory
