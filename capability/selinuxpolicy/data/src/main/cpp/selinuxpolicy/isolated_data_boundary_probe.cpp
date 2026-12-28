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

#include "selinuxpolicy/isolated_data_boundary_probe.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace duckdetector::selinux {
namespace {
    constexpr int kIsolatedUidBase = 90000;
    constexpr int kPerUserRange = 100000;

    // An unreadable or missing status line cannot prove the process is untraced.
    int read_tracer_pid() {
        FILE *file = std::fopen("/proc/self/status", "re");
        if (!file) return -1;
        char line[256]{};
        int tracer = -1;
        while (std::fgets(line, sizeof(line), file)) {
            if (std::strncmp(line, "TracerPid:", 10) == 0) {
                tracer = std::atoi(line + 10);
                break;
            }
        }
        std::fclose(file);
        return tracer;
    }

    std::string read_self_context() {
        FILE *file = std::fopen("/proc/self/attr/current", "re");
        if (!file) return {};
        char buffer[512]{};
        const size_t count = std::fread(buffer, 1, sizeof(buffer) - 1, file);
        std::fclose(file);
        std::string value(buffer, count);
        while (!value.empty() && (value.back() == '\n' || value.back() == '\0')) {
            value.pop_back();
        }
        return value;
    }

    void read_enforce(IsolatedEnforceState &state, int &value) {
        state = IsolatedEnforceState::kUnreadable;
        value = -1;
        const int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        char buffer[64]{};
        errno = 0;
        const ssize_t count = read(fd, buffer, sizeof(buffer) - 1);
        const int read_error = errno;
        close(fd);
        if (count <= 0) {
            if (read_error == EINTR) return;
            return;
        }
        buffer[count] = '\0';
        char *cursor = buffer;
        while (*cursor == ' ' || *cursor == '\t' || *cursor == '\n' || *cursor == '\r') {
            ++cursor;
        }
        if (*cursor != '-' && (*cursor < '0' || *cursor > '9')) {
            state = IsolatedEnforceState::kUnparseable;
            return;
        }
        char *end = nullptr;
        errno = 0;
        const long parsed = std::strtol(cursor, &end, 10);
        if (end == cursor || errno != 0) {
            state = IsolatedEnforceState::kUnparseable;
            return;
        }
        value = static_cast<int>(parsed);
        state = parsed == 0 ? IsolatedEnforceState::kZero : IsolatedEnforceState::kNonZero;
    }

    bool is_isolated_uid(const int uid) {
        if (uid < 0) return false;
        const int remainder = uid % kPerUserRange;
        return remainder >= kIsolatedUidBase && remainder < kPerUserRange;
    }
}  // namespace

IsolatedDataBoundarySnapshot collect_isolated_data_boundary_probe(const std::string &data_dir) {
    IsolatedDataBoundarySnapshot snapshot;
    snapshot.data_dir = data_dir;
    snapshot.uid = static_cast<int>(getuid());
    snapshot.context = read_self_context();
    snapshot.tracer_pid = read_tracer_pid();

    if (!is_isolated_uid(snapshot.uid)) {
        snapshot.state = IsolatedProbeState::kUnsupported;
        snapshot.reason = "Process UID is not in the isolated range";
        return snapshot;
    }
    if (snapshot.tracer_pid < 0) {
        snapshot.state = IsolatedProbeState::kUnavailable;
        snapshot.reason = "Cannot read TracerPid from /proc/self/status";
        return snapshot;
    }
    if (snapshot.tracer_pid > 0) {
        snapshot.state = IsolatedProbeState::kTraced;
        snapshot.reason = "TracerPid is nonzero";
        return snapshot;
    }
    if (data_dir.empty()) {
        snapshot.state = IsolatedProbeState::kUnavailable;
        snapshot.reason = "Application data directory is unavailable";
        return snapshot;
    }

    struct stat info{};
    errno = 0;
    snapshot.stat_ret = fstatat(AT_FDCWD, data_dir.c_str(), &info, 0);
    snapshot.stat_errno = snapshot.stat_ret == 0 ? 0 : errno;
    if (snapshot.stat_ret == 0) {
        read_enforce(snapshot.enforce_state, snapshot.enforce_value);
    }
    snapshot.state = IsolatedProbeState::kComplete;
    return snapshot;
}

}  // namespace duckdetector::selinux
