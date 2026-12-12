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

#include "memory/detectors/external_process_crc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

namespace duckdetector::memory {
    namespace {

        constexpr int kExternalTimeoutMs = 2000;
        constexpr unsigned int kChildWatchdogSec = 3U;

        constexpr std::array<std::uint32_t, 256> make_crc32_table() {
            std::array<std::uint32_t, 256> table{};
            for (std::uint32_t i = 0; i < 256U; ++i) {
                std::uint32_t c = i;
                for (int bit = 0; bit < 8; ++bit) {
                    c = (c & 1U) != 0U ? (0xEDB88320U ^ (c >> 1U)) : (c >> 1U);
                }
                table[i] = c;
            }
            return table;
        }

        constexpr std::array<std::uint32_t, 256> kCrc32Table = make_crc32_table();

        // Reads parent executable segments via process_vm_readv without PTRACE_ATTACH so the
        // parent never receives SIGSTOP and TracerPid stays 0 for concurrent monitors.
        [[noreturn]] void run_child_verifier(
                const pid_t ppid,
                const int auth_fd,
                const int out_fd,
                const ExternalCrcSpec *specs,
                const std::uint32_t count
        ) {
            ::alarm(kChildWatchdogSec);
            char token = 0;
            ssize_t r = -1;
            do {
                r = ::read(auth_fd, &token, 1);
            } while (r < 0 && errno == EINTR);
            ::close(auth_fd);

            ExternalCrcResponse resp{};
            resp.count = count;
            if (r == 1) {
                std::uint8_t chunk[16384];
                bool any_ok = false;
                bool fatal_perm = false;
                std::int32_t first_errno = 0;

                for (std::uint32_t i = 0; i < count && !fatal_perm; ++i) {
                    std::uint32_t crc = 0;
                    size_t done = 0;
                    bool ok = specs[i].length > 0;
                    while (done < specs[i].length) {
                        const size_t step = std::min(sizeof(chunk), specs[i].length - done);
                        struct iovec local_iov{chunk, step};
                        struct iovec remote_iov{
                                reinterpret_cast<void *>(specs[i].mem_start + done), step};
                        ssize_t n = -1;
                        do {
                            n = ::process_vm_readv(ppid, &local_iov, 1, &remote_iov, 1, 0);
                        } while (n < 0 && errno == EINTR);
                        if (n <= 0) {
                            const int err = n < 0 ? errno : EIO;
                            if (first_errno == 0) first_errno = err;
                            if (err == EPERM || err == EACCES || err == ENOSYS) {
                                fatal_perm = true;
                            }
                            ok = false;
                            break;
                        }
                        const auto got_bytes = static_cast<size_t>(n);
                        crc = update_crc32_bytes(crc, chunk, got_bytes);
                        done += got_bytes;
                    }
                    resp.ok[i] = ok ? 1U : 0U;
                    resp.crcs[i] = crc;
                    if (ok) any_ok = true;
                }
                resp.read_errno = any_ok ? 0 : (first_errno != 0 ? first_errno : EPERM);
            } else {
                resp.read_errno = EPIPE;
            }

            const auto *bytes = reinterpret_cast<const std::uint8_t *>(&resp);
            size_t written = 0;
            while (written < sizeof(resp)) {
                const ssize_t n = ::write(out_fd, bytes + written, sizeof(resp) - written);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                written += static_cast<size_t>(n);
            }
            ::close(out_fd);
            ::_exit(0);
        }

    }  // namespace

    std::uint32_t update_crc32_bytes(std::uint32_t crc, const std::uint8_t *data, const size_t len) {
        crc = ~crc;
        for (size_t i = 0; i < len; ++i) {
            crc = kCrc32Table[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U);
        }
        return ~crc;
    }

    bool verify_crc_from_child_process(
            const std::vector<ExternalCrcSpec> &specs,
            ExternalCrcResponse *out
    ) {
        if (specs.empty() || out == nullptr) return false;
        const auto count = static_cast<std::uint32_t>(std::min(specs.size(), kMaxExternalTargets));
        ExternalCrcSpec child_specs[kMaxExternalTargets]{};
        for (std::uint32_t i = 0; i < count; ++i) {
            child_specs[i] = specs[i];
        }

        int auth_pipe[2] = {-1, -1};
        int res_pipe[2] = {-1, -1};
        if (::pipe2(auth_pipe, O_CLOEXEC) != 0) return false;
        if (::pipe2(res_pipe, O_CLOEXEC) != 0) {
            ::close(auth_pipe[0]);
            ::close(auth_pipe[1]);
            return false;
        }

        // Do not toggle process-wide PR_SET_DUMPABLE here: runtime_antidebug_monitor manages
        // its own dumpability window and non-dumpable/SELinux-restricted builds degrade cleanly
        // to the in-process PipeMemoryReader CRC view when process_vm_readv returns EPERM/EACCES.
        const pid_t ppid = ::getpid();
        const pid_t child = ::fork();
        if (child < 0) {
            ::close(auth_pipe[0]);
            ::close(auth_pipe[1]);
            ::close(res_pipe[0]);
            ::close(res_pipe[1]);
            return false;
        }
        if (child == 0) {
            ::close(auth_pipe[1]);
            ::close(res_pipe[0]);
            run_child_verifier(ppid, auth_pipe[0], res_pipe[1], child_specs, count);
        }

        ::close(auth_pipe[0]);
        ::close(res_pipe[1]);
        (void) ::prctl(PR_SET_PTRACER, child, 0, 0, 0);
        const char go = 1;
        (void) ::write(auth_pipe[1], &go, 1);
        ::close(auth_pipe[1]);

        auto *dst = reinterpret_cast<std::uint8_t *>(out);
        size_t got = 0;
        while (got < sizeof(*out)) {
            struct pollfd pfd{res_pipe[0], POLLIN, 0};
            const int ready = ::poll(&pfd, 1, kExternalTimeoutMs);
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) break;
            const ssize_t n = ::read(res_pipe[0], dst + got, sizeof(*out) - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += static_cast<size_t>(n);
        }
        ::close(res_pipe[0]);

        if (got != sizeof(*out)) (void) ::kill(child, SIGKILL);
        int status = 0;
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        (void) ::prctl(PR_SET_PTRACER, 0, 0, 0, 0);
        return got == sizeof(*out);
    }

}  // namespace duckdetector::memory
