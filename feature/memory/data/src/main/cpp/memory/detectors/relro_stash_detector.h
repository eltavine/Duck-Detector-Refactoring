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

#ifndef DUCKDETECTOR_MEMORY_DETECTORS_RELRO_STASH_DETECTOR_H
#define DUCKDETECTOR_MEMORY_DETECTORS_RELRO_STASH_DETECTOR_H

#include "memory/common/types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace duckdetector::memory {

    struct RelroAddressRange {
        std::uintptr_t start = 0;
        std::uintptr_t end = 0;
    };

    struct LoadedRelroObject {
        std::string name;
        std::vector<RelroAddressRange> load_ranges;
        std::uintptr_t exec_probe_address = 0;
        bool has_exec_segment = false;
        std::uintptr_t relro_start = 0;
        std::uintptr_t relro_end = 0;
        std::uint64_t relro_file_offset = 0;
        std::uint64_t load_file_offset_start = 0;
        std::uint64_t load_file_offset_end = 0;
        bool has_relro = false;
    };

    std::vector<Finding> analyze_relro_vma_stashes(
            const std::vector<LoadedRelroObject> &objects,
            const std::vector<MapEntry> &maps
    );

    std::vector<Finding> detect_relro_vma_stashes(const std::vector<MapEntry> &maps);

}  // namespace duckdetector::memory

#endif  // DUCKDETECTOR_MEMORY_DETECTORS_RELRO_STASH_DETECTOR_H
