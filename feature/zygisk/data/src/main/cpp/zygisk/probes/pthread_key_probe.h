// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "zygisk/common/types.h"

namespace duckdetector::zygisk {

    struct PthreadKeyProbeResult {
        ProbeResult signals;
        PthreadKeyObservation table;
    };

    PthreadKeyProbeResult collect_pthread_key_probe();

}  // namespace duckdetector::zygisk
