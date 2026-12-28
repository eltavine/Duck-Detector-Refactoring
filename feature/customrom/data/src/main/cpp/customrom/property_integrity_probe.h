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

#include <cstdint>
#include <string>
#include <vector>

namespace customrom {

    struct PropertyIntegrityFinding {
        std::string category;
        std::string signal;
        std::string summary;
        std::string detail;
        // Producer kind ("prop-area", "prop-serial", "prop-tail") lets presentation localize
        // synthesized copy without parsing the canonical English fields above.
        std::string kind;
        // Context used only to explain a typed detail; never replaces canonical detail.
        std::string copy_context;
        int hole_count = 0;
        struct HoleRange {
            uint64_t offset = 0;
            uint64_t length = 0;
        };
        std::vector<HoleRange> hole_ranges;
    };

    struct PropertyIntegritySnapshot {
        bool available = false;
        int context_count = 0;
        int area_anomaly_count = 0;
        int item_anomaly_count = 0;
        int parse_failure_count = 0;
        std::vector<std::string> overlap_contexts;
        std::vector<PropertyIntegrityFinding> findings;
    };

    PropertyIntegritySnapshot scan_property_integrity();

}  // namespace customrom
