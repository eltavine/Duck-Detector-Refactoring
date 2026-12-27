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

#include "selinux/tiocsti_boundary_probe.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sstream>
#include <string>
#include <sys/ioctl.h>
#include <unistd.h>

#include "common/payload_codec.h"

#ifndef TIOCGPTN
#define TIOCGPTN 0x80045430UL
#endif
#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431UL
#endif
#ifndef TIOCSTI
#define TIOCSTI 0x5412UL
#endif

namespace duckdetector::selinux {
namespace {
    constexpr int kAppUidMin = 10000;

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

    struct BoundaryObservation {
        std::string state = "UNAVAILABLE";
        int uid = -1;
        std::string context;
        int tracer_pid = -1;
        int ptmx_open_errno = -1;
        int ptn = -1;
        int tiocgptn_errno = -1;
        int tiocsptlck_errno = -1;
        int pts_open_errno = -1;
        int tiocsti_ret = -1;
        int tiocsti_errno = 0;
        std::string reason;
    };

    void probe_pty(BoundaryObservation &observation) {
        const int fd = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (fd < 0) {
            observation.ptmx_open_errno = errno;
            observation.reason = "open /dev/ptmx failed";
            return;
        }
        observation.ptmx_open_errno = 0;

        unsigned int number = 0;
        errno = 0;
        if (ioctl(fd, TIOCGPTN, &number) < 0) {
            observation.tiocgptn_errno = errno;
            observation.reason = "TIOCGPTN failed";
            close(fd);
            return;
        }
        observation.tiocgptn_errno = 0;
        observation.ptn = static_cast<int>(number);

        int unlock = 0;
        errno = 0;
        if (ioctl(fd, TIOCSPTLCK, &unlock) < 0) {
            observation.tiocsptlck_errno = errno;
            observation.reason = "TIOCSPTLCK failed";
            close(fd);
            return;
        }
        observation.tiocsptlck_errno = 0;

        char path[64]{};
        std::snprintf(path, sizeof(path), "/dev/pts/%u", number);
        const int pty_fd = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (pty_fd < 0) {
            observation.pts_open_errno = errno;
            observation.reason = "open pty slave failed";
            close(fd);
            return;
        }
        observation.pts_open_errno = 0;

        char character = 'x';
        errno = 0;
        const int result = ioctl(pty_fd, TIOCSTI, &character);
        observation.tiocsti_ret = result;
        observation.tiocsti_errno = result < 0 ? errno : 0;
        close(pty_fd);
        close(fd);
        observation.state = "COMPLETE";
    }

    std::string encode(const BoundaryObservation &observation) {
        std::ostringstream output;
        output << "STATE=" << observation.state << '\n';
        output << "UID=" << observation.uid << '\n';
        output << "CONTEXT=" << duckdetector::common::escape_payload_value(observation.context) << '\n';
        output << "TRACER_PID=" << observation.tracer_pid << '\n';
        output << "PTMX_OPEN_ERRNO=" << observation.ptmx_open_errno << '\n';
        output << "PTN=" << observation.ptn << '\n';
        output << "TIOCGPTN_ERRNO=" << observation.tiocgptn_errno << '\n';
        output << "TIOCSPTLCK_ERRNO=" << observation.tiocsptlck_errno << '\n';
        output << "PTS_OPEN_ERRNO=" << observation.pts_open_errno << '\n';
        output << "TIOCSTI_RET=" << observation.tiocsti_ret << '\n';
        output << "TIOCSTI_ERRNO=" << observation.tiocsti_errno << '\n';
        if (!observation.reason.empty()) {
            output << "REASON=" << duckdetector::common::escape_payload_value(observation.reason) << '\n';
        }
        return output.str();
    }
}  // namespace

std::string collect_tiocsti_boundary_probe() {
    BoundaryObservation observation;
    observation.uid = static_cast<int>(getuid());
    observation.context = read_self_context();
    observation.tracer_pid = read_tracer_pid();

    if (observation.uid < kAppUidMin) {
        observation.reason = "Non-app UID";
        return encode(observation);
    }
    if (observation.tracer_pid < 0) {
        observation.reason = "Cannot read TracerPid from /proc/self/status";
        return encode(observation);
    }
    if (observation.tracer_pid > 0) {
        observation.state = "TRACED";
        observation.reason = "TracerPid is nonzero";
        return encode(observation);
    }
    probe_pty(observation);
    return encode(observation);
}

}  // namespace duckdetector::selinux
