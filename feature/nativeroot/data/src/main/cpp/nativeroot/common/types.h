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

#ifndef DUCKDETECTOR_NATIVEROOT_COMMON_TYPES_H
#define DUCKDETECTOR_NATIVEROOT_COMMON_TYPES_H

#include <string>
#include <vector>

#include "copy_text.h"

namespace duckdetector::nativeroot {

    enum class Severity {
        kDanger,
        kWarning,
        kInfo,
    };

    struct DetectionFlags {
        bool root = false;
        bool kernel_su = false;
        bool apatch = false;
        bool magisk = false;
        bool susfs = false;
    };

    struct Finding {
        std::string group;
        std::string label;
        std::string value;
        std::string detail;
        Severity severity = Severity::kWarning;
        copy::CopyText label_copy{};
        copy::CopyText value_copy{};
        copy::CopyText detail_copy{};
    };

    struct ProbeResult {
        DetectionFlags flags;
        int hit_count = 0;
        int checked_count = 0;
        int denied_count = 0;
        long numeric_value = 0;
        long extra_numeric_value = 0;
        long aux_flags = 0;
        std::string extra_text;
        copy::CopyText extra_copy{};
        std::vector<Finding> findings;
    };

    struct Snapshot {
        bool available = false;
        DetectionFlags flags;
        long kernel_su_version = 0;
        bool prctl_probe_hit = false;
        bool kernelpatch_side_channel_detected = false;
        bool kernelpatch_side_channel_available = false;
        std::string kernelpatch_side_channel_detail;
        copy::CopyText kernelpatch_side_channel_detail_copy{};
        bool kernelpatch_superkey_detected = false;
        bool kernelpatch_superkey_available = false;
        int kernelpatch_superkey_checked_count = 0;
        int kernelpatch_superkey_hit_count = 0;
        std::string kernelpatch_superkey_detail;
        copy::CopyText kernelpatch_superkey_detail_copy{};
        bool devpts_abnormal_permission_detected = false;
        bool devpts_abnormal_permission_available = false;
        int devpts_abnormal_permission_checked_count = 0;
        int devpts_abnormal_permission_denied_count = 0;
        std::string devpts_abnormal_permission_detail;
        copy::CopyText devpts_abnormal_permission_detail_copy{};
        bool permission_boundary_detected = false;
        bool permission_boundary_available = false;
        std::string permission_boundary_detail;
        copy::CopyText permission_boundary_detail_copy{};
        bool ksu_supercall_attempted = false;
        bool ksu_supercall_probe_hit = false;
        bool ksu_supercall_blocked = false;
        bool ksu_supercall_safe_mode = false;
        bool ksu_supercall_lkm = false;
        bool ksu_supercall_late_load = false;
        bool ksu_supercall_pr_build = false;
        bool ksu_supercall_manager = false;
        bool susfs_probe_hit = false;
        long susfs_probe_outcome = 0;
        std::string susfs_probe_detail;
        copy::CopyText susfs_probe_detail_copy{};
        bool self_su_domain = false;
        std::string self_context;
        int self_ksu_driver_fd_count = 0;
        int self_ksu_fdwrapper_count = 0;
        int path_hit_count = 0;
        int path_check_count = 0;
        int path_denied_count = 0;
        int process_hit_count = 0;
        int process_checked_count = 0;
        int process_denied_count = 0;
        int kernel_hit_count = 0;
        int kernel_source_count = 0;
        int property_hit_count = 0;
        int property_check_count = 0;
        std::vector<Finding> findings;
    };

    const char *to_string(Severity severity);

    void merge_flags(DetectionFlags &target, const DetectionFlags &source);

}  // namespace duckdetector::nativeroot

#endif  // DUCKDETECTOR_NATIVEROOT_COMMON_TYPES_H
