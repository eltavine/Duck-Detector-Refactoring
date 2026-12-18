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

#include "virtualization/emulator_mapping.h"

#include <cassert>
#include <string>

using duckdetector::virtualization::snapshot_scan::is_emulator_mapping;

int main() {
    const std::string header = "7a12340000-7a12360000 r--s 00000000 00:15 1234";
    const std::string area = "/dev/__properties__/u:object_r:qemu_sf_lcd_density_prop:s0";
    assert(!is_emulator_mapping(header + "      " + area));
    assert(!is_emulator_mapping(header + "\t" + area + " (deleted)"));
    assert(!is_emulator_mapping(header + " /system/lib64/libc.so"));
    assert(!is_emulator_mapping(header));
    assert(!is_emulator_mapping(""));
    assert(!is_emulator_mapping("truncated qemu"));

    const std::string code = "12340000-12360000 r-xp 00001000 08:01 42   ";
    assert(is_emulator_mapping(code + "/vendor/lib64/libqemu.so"));
    assert(is_emulator_mapping(code + "/vendor/lib/hw/gralloc.goldfish.so"));
    assert(is_emulator_mapping(code + "/vendor/lib64/lib ranchu.so (deleted)"));
    assert(is_emulator_mapping(code + "/dev/__properties__backup/libqemu.so"));
    assert(is_emulator_mapping(code + "/data/local/tmp/dev/__properties__/libqemu.so"));
}
