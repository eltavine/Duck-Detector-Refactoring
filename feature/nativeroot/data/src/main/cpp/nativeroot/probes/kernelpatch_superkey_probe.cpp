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

#include "nativeroot/probes/kernelpatch_superkey_probe.h"
#include "nativeroot/probes/kernelpatch_superkey_measurement.h"
#include "nativeroot/probes/kernelpatch_supercall_abi.h"
#include "nativeroot/common/native_copy.h"

#include "common/seccomp_child.h"

#include <csignal>
#include <cstdio>
#include <string>
#include <cstdint>

#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

namespace duckdetector::nativeroot {

#if defined(__aarch64__)
    using superkey_measurement::KernelScope;
    using superkey_measurement::SuperkeyResult;
    using superkey_measurement::inspect_kernel_scope;
    using superkey_measurement::kAttempts;
    using superkey_measurement::run_attempts_in_child;

    ProbeResult run_kernelpatch_superkey_check() {
        ProbeResult result;
        bool blocked = false;
        SuperkeyResult residency{};

        if (!run_attempts_in_child(residency, blocked)) {
            if (blocked) {
                result.checked_count = 1;
                result.denied_count = 1;
                result.findings.push_back(
                    Finding{
                        .group = "SECCOMP",
                        .label = "System Call Filtered",
                        .value = "SIGSYS Received",
                        // The parent only learns that seccomp trapped the
                        // child, not which syscall it trapped, so the syscall
                        // number is not claimed here.
                        .detail = "Seccomp trapped the child process with SIGSYS, so the probe was blocked by Seccomp on ARM64.",
                        .severity = Severity::kDanger,
                        .label_copy = copy::SyscallFilteredLabel(),
                        .value_copy = copy::SyscallFilteredValueSigsys(),
                        .detail_copy = copy::KpSuperkeyDetailSigsys(),
                    }
                );
            }
            return result;
        }

        result.checked_count = residency.checked;

        const KernelScope kernel_scope = inspect_kernel_scope();

        // Measurement validity and semantic validity are intentionally
        // separate. Even a technically perfect mincore run cannot support a
        // Clean verdict on kernels where KernelPatch may use nofault uaccess.
        //
        // Require all attempts to complete. map_failed is included explicitly:
        // the result struct and comments already treat a failed page mapping as
        // an invalid attempt, so allowing 3/4 attempts to become Clean would
        // contradict that contract.
        const bool measurement_valid =
                residency.control_failed == 0 &&
                residency.control_resident == 0 &&
                residency.map_failed == 0 &&
                residency.mincore_failed == 0 &&
                residency.pre_resident == 0 &&
                residency.checked == kAttempts;

        const bool usable =
                measurement_valid &&
                kernel_scope.version_known &&
                kernel_scope.faulting_uaccess_scope;

        if (usable) {
            result.aux_flags |= kSuperkeyAuxUsable;
        }

        const char *kernel_release =
                kernel_scope.release.empty() ? "<unknown>" : kernel_scope.release.c_str();

        char detail[448];
        snprintf(
                detail,
                sizeof(detail),
                "Probed attempts: %u, page faulted in: %u, pre-resident: %u, control resident: %u, "
                "control unmapped: %u, page unmapped: %u, mincore errors: %u, "
                "kernel: %s, faulting-uaccess scope: %s, usable: %s",
                static_cast<unsigned>(residency.checked),
                static_cast<unsigned>(residency.hit),
                static_cast<unsigned>(residency.pre_resident),
                static_cast<unsigned>(residency.control_resident),
                static_cast<unsigned>(residency.control_failed),
                static_cast<unsigned>(residency.map_failed),
                static_cast<unsigned>(residency.mincore_failed),
                kernel_release,
                kernel_scope.version_known && kernel_scope.faulting_uaccess_scope
                        ? "yes" : "no",
                usable ? "yes" : "no"
        );

        result.extra_text = detail;
        const copy::CopyText detail_copy = copy::KpSuperkeyDetailProbe(
                residency.checked,
                residency.hit,
                residency.pre_resident,
                residency.control_resident,
                residency.control_failed,
                residency.map_failed,
                residency.mincore_failed,
                kernel_release,
                kernel_scope.version_known && kernel_scope.faulting_uaccess_scope
                        ? copy::CopyArg(copy::CommonValueYes())
                        : copy::CopyArg(copy::CommonValueNo()),
                usable ? copy::CopyArg(copy::CommonValueYes())
                       : copy::CopyArg(copy::CommonValueNo())
        );
        result.extra_copy = detail_copy;

        // A single resident page is conclusive on its own: nothing but the
        // supercall handler can read a page this run never touched, so a hit is
        // reported even if the rest of the run looked anomalous. Validity only
        // guards the opposite direction, an absent hit.
        if (residency.hit > 0) {
            result.flags.apatch = true;
            result.hit_count = residency.hit;

            result.findings.push_back(
                    Finding{
                            .group = "SYSCALL",
                            .label = "KernelPatch superkey read",
                            .value = "Detected",
                            .detail = detail,
                            .severity = Severity::kDanger,
                            .label_copy = copy::KpSuperkeyLabelRead(),
                            .value_copy = copy::CommonValueDetected(),
                            .detail_copy = detail_copy,
                    }
            );
        }

        return result;
    }

#else

    ProbeResult run_kernelpatch_superkey_check() {
        ProbeResult result;
        result.extra_text = kKernelPatchArm64Only;
        result.extra_copy = copy::KpNrDetailArm64Only();
        return result;
    }

#endif // aarch64

} // namespace duckdetector::nativeroot
