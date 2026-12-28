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
#include "systemproperties/prop_area_format.h"
#include "systemproperties/prop_area_parser.h"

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

    void collect_detect_property(
                const systemproperties::PropAreaParser &,
                const uint32_t,
                const systemproperties::DiskPropInfo &prop,
                const std::string_view name,
                const std::string &context,
                std::vector<ParsedProperty> *properties
        ) {
            const std::string property_name(name);

            if (is_detect_property(property_name)) {
                ParsedProperty entry;
                entry.context = context;
                entry.name = property_name;
                entry.serial = prop.serial;
                entry.is_long = name.starts_with("ro.") && (prop.serial & systemproperties::kLongFlag) != 0;

                // Both original item predicates ignore long read-only values.
                // Only fixed short-value storage is needed for the NUL-tail check.
                if (!entry.is_long) {
                    std::memcpy(entry.value.data(), prop.value, entry.value.size());
                }

                properties->push_back(std::move(entry));
            }
        }

    void add_area_anomaly(
            PropertyIntegritySnapshot &snapshot,
            const std::string &signal,
            const std::string &detail,
            const int hole_count,
            std::vector<PropertyIntegrityFinding::HoleRange> hole_ranges
    ) {
        snapshot.findings.push_back(PropertyIntegrityFinding{
                .category = "Prop area",
                .signal = signal,
                .summary = "Abnormal prop area",
                .detail = detail,
                .kind = "prop-area",
                .copy_context = signal,
                .hole_count = hole_count,
                .hole_ranges = std::move(hole_ranges),
        });
        if (snapshot.area_anomaly_count < 16) {
            ++snapshot.area_anomaly_count;
        }
    }

    void add_property_anomaly(
            PropertyIntegritySnapshot &snapshot,
            const std::string &category,
            const std::string &signal,
            const std::string &summary,
            const std::string &detail,
            const std::string &kind,
            const std::string &copy_context
    ) {
        snapshot.findings.push_back(PropertyIntegrityFinding{
                .category = category,
                .signal = signal,
                .summary = summary,
                .detail = detail,
                .kind = kind,
                .copy_context = copy_context,
        });
        if (snapshot.item_anomaly_count < 16) {
            ++snapshot.item_anomaly_count;
        }
    }

    void inspect_property(
            PropertyIntegritySnapshot &snapshot,
            const ParsedProperty &property
    ) {
        if ((property.serial & systemproperties::kLongFlag) == 0 &&
            (property.serial & kSerialResidueMask) != 0) {
            add_property_anomaly(
                    snapshot,
                    "Prop serial",
                    property.name,
                    "Abnormal prop serial",
                    property.context + " serial=" + hex_u32(property.serial),
                    "prop-serial"
            );
        }

        if (!property.is_long && starts_with_ro(property.name) && has_tail_bytes(property.value)) {
            add_property_anomaly(
                    snapshot,
                    "Prop tail",
                    property.name,
                    "Residual prop value",
                    property.context + " contains data after the first NUL byte",
                    "prop-tail",
                    property.context
            );
        }
    }

}  // namespace customrom::detail
