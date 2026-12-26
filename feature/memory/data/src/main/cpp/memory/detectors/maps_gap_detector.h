// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "memory/common/types.h"

namespace duckdetector::memory {

// Observes inherited VMAs in a disposable child; never reserves addresses in the app.
std::vector<Finding> inspect_maps_gaps();

}  // namespace duckdetector::memory
