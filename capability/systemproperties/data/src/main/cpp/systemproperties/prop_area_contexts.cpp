/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

#include "systemproperties/prop_area_contexts.h"
#include "systemproperties/prop_area_file.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>

namespace systemproperties {
    std::vector<std::string> read_prop_area_contexts() {
        // AOSP creates the directory with mode 0711, so ordinary apps cannot enumerate its files.
        // Read context names from property_info, as ContextsSerialized does.
        // Android 17, bionic/libc/system_properties/contexts_serialized.cpp:45 and :109.
        // Keep mapped-value candidates restricted to the validated property_info catalog.
        return read_catalog_prop_area_contexts();
    }

}  // namespace systemproperties
