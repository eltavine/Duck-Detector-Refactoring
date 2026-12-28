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

#include "customrom/property_integrity_probe.h"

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

    constexpr uint32_t kSerialResidueMask = 0x00fffffeU;

    constexpr std::string_view kDetectProperties[] = {
            "ro.boot.vbmeta.device_state",
            "ro.boot.verifiedbootstate",
            "ro.boot.flash.locked",
            "ro.boot.veritymode",
            "ro.boot.warranty_bit",
            "ro.warranty_bit",
            "ro.debuggable",
            "ro.secure",
            "ro.build.type",
            "ro.build.tags",
            "ro.vendor.boot.warranty_bit",
            "ro.vendor.warranty_bit",
            "vendor.boot.vbmeta.device_state",
            "vendor.boot.verifiedbootstate",
            "ro.bootmode",
            "ro.boot.mode",
            "vendor.boot.mode",
            "ro.dalvik.vm.native.bridge",
    };

    struct ParsedProperty {
        std::string context;
        std::string name;
        uint32_t serial = 0;
        bool is_long = false;
        std::array<char, PROP_VALUE_MAX> value{};
    };

    bool starts_with_ro(const std::string &name);

    bool is_detect_property(std::string_view name);

    std::string hex_u32(uint32_t value);

    int android_sdk_level();

    bool has_tail_bytes(const std::array<char, PROP_VALUE_MAX> &value);

    void collect_detect_property(
            const systemproperties::PropAreaParser &area,
            uint32_t offset,
            const systemproperties::DiskPropInfo &prop,
            std::string_view name,
            const std::string &context,
            std::vector<ParsedProperty> *properties
    );

    void add_area_anomaly(
            PropertyIntegritySnapshot &snapshot,
            const std::string &signal,
            const std::string &detail,
            int hole_count = 0,
            std::vector<PropertyIntegrityFinding::HoleRange> hole_ranges = {}
    );

    void add_property_anomaly(
            PropertyIntegritySnapshot &snapshot,
            const std::string &category,
            const std::string &signal,
            const std::string &summary,
            const std::string &detail,
            const std::string &kind = {},
            const std::string &copy_context = {}
    );

    void inspect_property(
            PropertyIntegritySnapshot &snapshot,
            const ParsedProperty &property
    );

}  // namespace customrom::detail
