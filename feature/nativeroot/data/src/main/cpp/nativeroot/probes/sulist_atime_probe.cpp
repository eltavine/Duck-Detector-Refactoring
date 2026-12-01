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
// Match NativeTest's five groups of five children in the same condition order.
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
    int fds[2]{-1, -1};
    std::array<pid_t, kChildren> ids{};
    int start() {
        if (pipe2(fds, O_CLOEXEC) != 0) return errno;
        for (auto& pid : ids) {
            pid = fork();
            if (pid == 0) {
                close(fds[1]);
                if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) _exit(3);
                char byte;
                while (read(fds[0], &byte, 1) < 0 && errno == EINTR) {}
                _exit(0);
            }
            if (pid < 0) { const int error = errno; pid = 0; return error; }
        }
        close(fds[0]); fds[0] = -1;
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
        for (auto pid : ids) if (pid > 0) kill(pid, SIGKILL);
        for (auto& fd : fds) if (fd >= 0) { close(fd); fd = -1; }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
        int error = 0;
        for (;;) {
            bool pending = false;
            for (auto& pid : ids) {
                if (pid <= 0) continue;
                int status{};
                pid_t rv;
                do { rv = waitpid(pid, &status, WNOHANG); } while (rv < 0 && errno == EINTR);
                if (rv == pid) pid = 0;
                else if (rv < 0) { error = errno; pid = 0; }
                else pending = true;
            }
            if (!pending) return error;
            if (std::chrono::steady_clock::now() >= deadline) return ETIMEDOUT;
            delay_ms(1);
        }
    }
    ~Children() { for (auto fd : fds) if (fd >= 0) close(fd); }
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
    if (!result.error) result.error = children.check_live();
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
    const int cleanup = children.finish();
    if (!result.error) result.error = cleanup;
    return result;
}
} // namespace

ProbeResult run_sulist_atime_observation() {
    ProbeResult result;
    int trigger_before = 0, control_before = 0;
    // NativeTest samples all triggered groups before its controls, rather
    // than alternating. Preserve that order; a failed child/control is
    // unavailable and cannot become an evaluated negative.
    for (int i = 0; i < kGroups; ++i) {
        const auto observed = sample(true);
        if (observed.error) {
            result.findings.push_back({"SYSCALL", "Procfs child atime observation", "Unavailable",
                "Triggered child group, procfs stat, or cleanup failed: errno=" +
                std::to_string(observed.error), Severity::kInfo});
            return result;
        }
        trigger_before += observed.before;
    }
    for (int i = 0; i < kGroups; ++i) {
        const auto observed = sample(false);
        if (observed.error) {
            result.findings.push_back({"SYSCALL", "Procfs child atime observation", "Unavailable",
                "Control child group, procfs stat, or cleanup failed: errno=" +
                std::to_string(observed.error), Severity::kInfo});
            return result;
        }
        control_before += observed.before;
    }
    const int difference = trigger_before - control_before;
    const bool elevated = legacy_timing::sulist(trigger_before, control_before) == legacy_timing::Threshold::kMet;
    result.findings.push_back({"SYSCALL", "Procfs child atime observation", elevated ? "Elevated difference" : "Below threshold",
        "Earlier than reference: trigger=" + std::to_string(trigger_before) + "/25, control=" + std::to_string(control_before) +
        "/25; difference=" + std::to_string(difference) + "; legacy cutoff >= " + std::to_string(legacy_timing::kSulistDifference) + ": " + (elevated ? "met" : "not met") +
        ". PR_SET_DUMPABLE=1 applied only to child; inode lifetime and atime policy can explain either result. NativeTest FindSulist positive; not proof of a particular root family.", elevated ? Severity::kDanger : Severity::kInfo});
    return result;
}
} // namespace duckdetector::nativeroot
