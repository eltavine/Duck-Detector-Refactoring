// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <string>
#include <vector>

namespace duckdetector::mount {
    /** One fixed copy template selected by the native probe, with its raw arguments. */
    struct MountCopyPartRecord {
        std::string code;
        std::vector<std::string> args;
    };
}
