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

#include "systemproperties/prop_area_probe.h"

#include "systemproperties/prop_area_file.h"

#include <android/api-level.h>
#include <string>

namespace systemproperties {
    PropAreaSnapshot scan_prop_area_holes() {
        PropAreaSnapshot snapshot;

        const int api = android_get_device_api_level();
        for (const auto &context : discover_prop_area_contexts()) {
            const std::string path = std::string(kPropDir) + "/" + context;
            const auto area = inspect_prop_area(path, /*mark_dirty_backup=*/api >= 30, {},
                                                /*scan_layout=*/api >= 26);
            if (const auto metadata = describe_prop_area_metadata(area.metadata, context,
                    PropAreaMetadataView::kStableRegularLink)) {
                snapshot.findings.push_back(PropAreaFinding{
                        .context = context, .hole_count = 0, .detail = *metadata});
            }
            if (!area.holes) {
                if (area.allocation_overlap) {
                    // NativeTest ScanArea records error 810 separately from property modification.
                    snapshot.findings.push_back(PropAreaFinding{
                            .context = context, .hole_count = 0,
                            .detail = "Overlapping or repeated property area allocations",
                            .allocation_overlap = true});
                    ++snapshot.parse_failure_count;
                } else if (area.readable) {
                    // Access denied to other property contexts is normal.
                    ++snapshot.parse_failure_count;
                }
                continue;
            }
            snapshot.available = true;
            ++snapshot.context_count;
            if (!area.holes->empty()) {
                snapshot.hole_count += static_cast<int>(area.holes->size());
                snapshot.findings.push_back(PropAreaFinding{
                        .context = context,
                        .hole_count = static_cast<int>(area.holes->size()),
                        .detail = describe_prop_area_holes(context, *area.holes)});
            }
        }

        return snapshot;
    }

}  // namespace systemproperties
