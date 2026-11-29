/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <optional>
#include <string>
#include <vector>

namespace systemproperties {

    struct PropAreaValueRead {
        std::string property;
        std::string context;
        std::string area_value;
        std::optional<std::string> libc_value;
        std::string area_property;
    };

    struct PropAreaReadSnapshot {
        int context_count = 0;
        std::vector<PropAreaValueRead> reads;
    };

    PropAreaReadSnapshot read_mapped_properties(const std::vector<std::string> &properties);

}  // namespace systemproperties
