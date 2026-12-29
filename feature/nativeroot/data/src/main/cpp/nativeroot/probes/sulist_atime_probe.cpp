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

#include "nativeroot/probes/sulist_atime_probe.h"
#include "nativeroot/probes/legacy_timing_thresholds.h"
#include "nativeroot/common/native_copy.h"
#include <array>
#include <cerrno>
#include <cstdio>
#include <csignal>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <chrono>

namespace duckdetector::nativeroot {
namespace {
// Use five groups of five children per condition.
// PR_SET_DUMPABLE is applied only to the disposable child, never the app.
constexpr int kGroups = legacy_timing::kSulistGroups;
constexpr int kChildren = legacy_timing::kSulistChildren;
struct Sample { int before = 0; int error = 0; };

bool delay_ms(long ms) {
    timespec delay{0, ms * 1000000L};
    return nanosleep(&delay, nullptr) == 0;
}

class Children {
public:
    std::array<pid_t, kChildren> ids{};
    int start() {
        const auto parent = getpid();
        for (auto& pid : ids) {
            pid = fork();
            if (pid == 0) {
                // Keep the child asleep without orphaning it if its parent dies.
                // Check whether the parent exited before PDEATHSIG was armed.
                if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent) _exit(3);
                if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) _exit(3);
                for (;;) pause();
            }
            if (pid < 0) { const int error = errno; pid = 0; return error; }
        }
        return 0;
    }
    int check_live() {
        for (auto& pid : ids) {
            if (pid <= 0) return ECHILD;
            int status{};
            pid_t rv;
            do { rv = waitpid(pid, &status, WNOHANG); } while (rv < 0 && errno == EINTR);
            if (rv != 0) {
                const int error = rv < 0 ? errno : ECHILD;
                if (rv == pid || error == ECHILD) pid = 0;
                return error;
            }
        }
        return 0;
    }
    int finish() {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
        int error = 0;
        // Terminate and reap each child in order. Even after a timeout,
        // signal every remaining child and attempt to reap it.
        for (auto& pid : ids) {
            if (pid <= 0) continue;
            int status{};
            pid_t rv;
            do { rv = waitpid(pid, &status, WNOHANG); } while (rv < 0 && errno == EINTR);
            if (rv == pid || (rv < 0 && errno == ECHILD)) {
                if (!error) error = rv == pid ? ECHILD : errno;
                pid = 0;
                continue;
            }
            if (rv < 0 && !error) error = errno;
            if (kill(pid, SIGKILL) != 0 && errno != ESRCH && !error) error = errno;
            for (;;) {
                do { rv = waitpid(pid, &status, WNOHANG); } while (rv < 0 && errno == EINTR);
                if (rv == pid || rv < 0) {
                    if (rv < 0 && !error) error = errno;
                    if (rv == pid || errno == ECHILD) pid = 0;
                    break;
                }
                if (std::chrono::steady_clock::now() >= deadline) {
                    if (!error) error = ETIMEDOUT;
                    break;
                }
                delay_ms(1);
            }
        }
        // On the exceptional path do not discard ownership of a child just
        // because the polling deadline expired. All remaining children have
        // already been signalled; drain their exit status before returning.
        // This can exceed the normal cleanup budget, but the result remains
        // unavailable and no later sample runs with outstanding children.
        for (auto& pid : ids) {
            if (pid <= 0) continue;
            int status{};
            pid_t rv;
            do { rv = waitpid(pid, &status, 0); } while (rv < 0 && errno == EINTR);
            if (rv == pid || (rv < 0 && errno == ECHILD)) pid = 0;
            else if (!error) error = errno;
        }
        return error;
    }
};

Sample sample(bool trigger) {
    Children children;
    Sample result{};
    result.error = children.start();
    if (!result.error && trigger) {
        const int fd = open("/system/bin/app_process", O_RDONLY | O_CLOEXEC);
        if (fd < 0) result.error = errno;
        else {
            char byte;
            const auto count = TEMP_FAILURE_RETRY(read(fd, &byte, 1));
            if (count != 1) result.error = count < 0 ? errno : EIO;
            close(fd);
        }
    }
    timespec reference{};
    if (!result.error && (!delay_ms(25) || clock_gettime(CLOCK_REALTIME_COARSE, &reference) != 0 || !delay_ms(5))) {
        result.error = errno ? errno : EIO;
    }
    if (!result.error) {
        for (const auto child : children.ids) {
            char path[64];
            std::snprintf(path, sizeof(path), "/proc/%d", static_cast<int>(child));
            struct stat st{};
            if (stat(path, &st) != 0) { result.error = errno; break; }
            result.before += st.st_atim.tv_sec < reference.tv_sec ||
                (st.st_atim.tv_sec == reference.tv_sec && st.st_atim.tv_nsec < reference.tv_nsec);
        }
    }
    // Validate liveness after the timestamp reads, not between reference and stat.
    if (!result.error) result.error = children.check_live();
    const int cleanup = children.finish();
    if (!result.error) result.error = cleanup;
    return result;
}
} // namespace

ProbeResult run_sulist_atime_observation() {
    ProbeResult result;
    int trigger_before = 0, control_before = 0;
    std::string trigger_groups, control_groups;
    // Sample all triggered groups before the controls. A failed group is
    // unavailable and cannot become an evaluated negative.
    for (int i = 0; i < kGroups; ++i) {
        const auto observed = sample(true);
        if (observed.error) {
            result.findings.push_back(Finding{
                    .group = "SYSCALL",
                    .label = "Procfs child atime observation",
                    .value = "Unavailable",
                    .detail = "Triggered child group, procfs stat, or cleanup failed: errno=" +
                              std::to_string(observed.error),
                    .severity = Severity::kInfo,
                    .label_copy = copy::SulistLabel(),
                    .value_copy = copy::CommonValueUnavailable(),
                    .detail_copy = copy::SulistDetailTriggerFailed(observed.error),
            });
            return result;
        }
        trigger_before += observed.before;
        trigger_groups += (i ? "," : "") + std::to_string(observed.before);
    }
    for (int i = 0; i < kGroups; ++i) {
        const auto observed = sample(false);
        if (observed.error) {
            result.findings.push_back(Finding{
                    .group = "SYSCALL",
                    .label = "Procfs child atime observation",
                    .value = "Unavailable",
                    .detail = "Control child group, procfs stat, or cleanup failed: errno=" +
                              std::to_string(observed.error),
                    .severity = Severity::kInfo,
                    .label_copy = copy::SulistLabel(),
                    .value_copy = copy::CommonValueUnavailable(),
                    .detail_copy = copy::SulistDetailControlFailed(observed.error),
            });
            return result;
        }
        control_before += observed.before;
        control_groups += (i ? "," : "") + std::to_string(observed.before);
    }
    const int difference = trigger_before - control_before;
    const bool elevated = legacy_timing::sulist(trigger_before, control_before) == legacy_timing::Threshold::kMet;
    const copy::CopyText conclusion_copy = elevated ? copy::SulistConclusionPositive()
                                                    : copy::SulistConclusionBelow();
    const copy::CopyText detail_copy = copy::SulistDetail(
            trigger_before, control_before, difference, legacy_timing::kSulistDifference,
            elevated ? copy::CopyArg(copy::CommonValueMet()) : copy::CopyArg(copy::CommonValueNotMet()),
            trigger_groups, control_groups, conclusion_copy);
    result.findings.push_back(Finding{
            .group = "SYSCALL",
            .label = "Procfs child atime observation",
            .value = elevated ? "Elevated difference" : "Below threshold",
            .detail = "Earlier than reference: trigger=" + std::to_string(trigger_before) + "/25, control=" + std::to_string(control_before) +
                      "/25; difference=" + std::to_string(difference) + "; legacy cutoff >= " + std::to_string(legacy_timing::kSulistDifference) + ": " + (elevated ? "met" : "not met") +
                      ". Groups (trigger/control): [" + trigger_groups + "]/[" + control_groups + "]; PR_SET_DUMPABLE=1 applied only to child; inode lifetime and atime policy can explain either result. " +
                      (elevated ? "NativeTest FindSulist positive" : "NativeTest FindSulist below threshold") + "; not proof of a particular root family.",
            .severity = elevated ? Severity::kDanger : Severity::kInfo,
            .label_copy = copy::SulistLabel(),
            .value_copy = elevated ? copy::SulistValueElevated() : copy::SulistValueBelow(),
            .detail_copy = detail_copy,
    });
    return result;
}
} // namespace duckdetector::nativeroot
