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

#include "customrom/property_integrity_probe.h"
#include "customrom/property_integrity_internal.h"

#include "systemproperties/prop_area_file.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace customrom::detail {

    bool starts_with_ro(const std::string &name) {
        return name.rfind("ro.", 0) == 0;
    }

    bool is_detect_property(std::string_view name) {
        for (std::string_view property: kDetectProperties) {
            if (property == name) {
                return true;
            }
        }
        return false;
    }

    std::string hex_u32(uint32_t value) {
        std::ostringstream stream;
        stream << "0x" << std::hex << std::nouppercase << value;
        return stream.str();
    }

    int android_sdk_level() {
        char value[PROP_VALUE_MAX] = {0};
        if (__system_property_get("ro.build.version.sdk", value) <= 0) {
            return 0;
        }
        return std::atoi(value);
    }

    bool has_tail_bytes(const std::array<char, PROP_VALUE_MAX> &value) {
        bool seen_terminator = false;
        for (char byte: value) {
            if (!seen_terminator) {
                if (byte == '\0') {
                    seen_terminator = true;
                }
                continue;
            }
            if (byte != '\0') {
                return true;
            }
        }
        return !seen_terminator;
    }

}  // namespace customrom::detail


namespace customrom {

    using namespace detail;

    PropertyIntegritySnapshot scan_property_integrity() {
        PropertyIntegritySnapshot snapshot;

        const bool mark_dirty_backup = android_sdk_level() >= 30;
        for (const auto &context : systemproperties::discover_prop_area_contexts()) {
            const std::string path = std::string(systemproperties::kPropDir) + "/" + context;
            std::vector<ParsedProperty> properties;
            const auto area = systemproperties::inspect_prop_area(
                    path, mark_dirty_backup,
                    [&context, &properties](const systemproperties::PropAreaParser &parser,
                                            uint32_t offset,
                                            const systemproperties::DiskPropInfo &prop,
                                            std::string_view name) {
                        collect_detect_property(parser, offset, prop, name, context, &properties);
                    });
            const auto metadata = systemproperties::describe_prop_area_metadata(
                    area.metadata, context, systemproperties::PropAreaMetadataView::kResolvedPath);
            // Item positives from bounded, reachable records are independent of
            // allocation/metadata results, as in NativeTest FindResetProp.
            for (const auto &property : properties) {
                inspect_property(snapshot, property);
            }
            if (!area.holes) {
                if (area.readable) ++snapshot.parse_failure_count;
                if (area.allocation_overlap) snapshot.overlap_contexts.push_back(context);
                // Preserve CustomROM's previous context-count semantics.
                // Already validated property-item positives above remain intact.
                if (metadata) {
                    snapshot.available = true;
                    ++snapshot.context_count;
                    add_area_anomaly(snapshot, context, *metadata);
                }
                continue;
            }
            snapshot.available = true;
            ++snapshot.context_count;
            if (metadata) {
                add_area_anomaly(snapshot, context, *metadata);
            } else if (!area.holes->empty()) {
                std::vector<PropertyIntegrityFinding::HoleRange> ranges;
                for (const auto &hole : *area.holes) {
                    if (ranges.size() >= 3) {
                        break;
                    }
                    ranges.push_back({hole.offset, hole.length});
                }
                add_area_anomaly(
                        snapshot,
                        context,
                        systemproperties::describe_prop_area_holes(context, *area.holes),
                        static_cast<int>(area.holes->size()),
                        std::move(ranges)
                );
            }
        }

        return snapshot;
    }

}  // namespace customrom
