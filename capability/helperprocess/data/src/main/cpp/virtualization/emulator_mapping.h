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

#include <string_view>

namespace duckdetector::virtualization::snapshot_scan {

    inline bool is_emulator_mapping(std::string_view line) {
        if (line.find("goldfish") == line.npos && line.find("ranchu") == line.npos &&
            line.find("qemu") == line.npos) {
            return false;
        }

        // ACK show_map_vma emits address, permissions, offset, device and inode
        // before the optional pathname. Keep spaces inside the pathname intact.
        constexpr std::string_view whitespace = " \t";
        for (int field = 0; field < 5; ++field) {
            const auto start = line.find_first_not_of(whitespace);
            if (start == line.npos) return false;
            const auto end = line.find_first_of(whitespace, start);
            if (end == line.npos) return false;
            line.remove_prefix(end);
        }
        const auto path = line.find_first_not_of(whitespace);
        if (path == line.npos) return false;

        // Bionic can map a property context before finding a value, including
        // qemu_sf_lcd_density_prop on physical devices.
        return !line.substr(path).starts_with("/dev/__properties__/");
    }

}  // namespace duckdetector::virtualization::snapshot_scan
