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

#ifndef DUCKDETECTOR_SELINUXPOLICY_ISOLATED_DATA_BOUNDARY_PROBE_H
#define DUCKDETECTOR_SELINUXPOLICY_ISOLATED_DATA_BOUNDARY_PROBE_H

#include <string>

namespace duckdetector::selinux {

    enum class IsolatedProbeState {
        kComplete,
        kUnsupported,
        kTraced,
        kUnavailable,
    };

    enum class IsolatedEnforceState {
        kNotRead,
        kZero,
        kNonZero,
        kUnreadable,
        kUnparseable,
    };

    struct IsolatedDataBoundarySnapshot {
        IsolatedProbeState state = IsolatedProbeState::kUnavailable;
        int uid = -1;
        std::string context;
        int tracer_pid = -1;
        std::string data_dir;
        int stat_ret = -1;
        int stat_errno = 0;
        IsolatedEnforceState enforce_state = IsolatedEnforceState::kNotRead;
        int enforce_value = -1;
        std::string reason;
    };

    IsolatedDataBoundarySnapshot collect_isolated_data_boundary_probe(const std::string &data_dir);

}  // namespace duckdetector::selinux

#endif
