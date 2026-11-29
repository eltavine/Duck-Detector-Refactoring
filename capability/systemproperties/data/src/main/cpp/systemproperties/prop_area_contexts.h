/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <string>
#include <vector>

namespace systemproperties {

    inline constexpr char kPropAreaDirectory[] = "/dev/__properties__";

    std::vector<std::string> read_prop_area_contexts();

}  // namespace systemproperties
