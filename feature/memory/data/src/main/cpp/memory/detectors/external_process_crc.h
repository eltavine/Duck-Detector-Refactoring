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

#ifndef DUCKDETECTOR_MEMORY_DETECTORS_EXTERNAL_PROCESS_CRC_H
#define DUCKDETECTOR_MEMORY_DETECTORS_EXTERNAL_PROCESS_CRC_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace duckdetector::memory {

    constexpr size_t kMaxExternalTargets = 32U;

    struct ExternalCrcSpec {
        std::uintptr_t mem_start = 0;
        size_t length = 0;
    };

    struct ExternalCrcResponse {
        std::int32_t read_errno = -1;
        std::uint32_t count = 0;
        std::uint32_t crcs[kMaxExternalTargets] = {};
        std::uint8_t ok[kMaxExternalTargets] = {};
    };

    std::uint32_t update_crc32_bytes(std::uint32_t crc, const std::uint8_t *data, size_t len);

    bool verify_crc_from_child_process(
            const std::vector<ExternalCrcSpec> &specs,
            ExternalCrcResponse *out
    );

}  // namespace duckdetector::memory

#endif  // DUCKDETECTOR_MEMORY_DETECTORS_EXTERNAL_PROCESS_CRC_H
