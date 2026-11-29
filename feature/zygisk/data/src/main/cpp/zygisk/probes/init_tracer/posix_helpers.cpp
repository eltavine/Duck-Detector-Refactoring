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

#include "zygisk/probes/init_tracer/posix_helpers.h"

#if defined(__linux__)

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <ctime>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

namespace duckdetector::zygisk::init_tracer {

    namespace {
        constexpr int kPollSliceMs = 2;
    }  // namespace

    void safe_close(int &fd) {
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
    }

    void reset_child_signals() {
        // Restore default SIGCHLD without SA_NOCLDWAIT so waitpid() reliably reaps children
        // even if the host process configured SIG_IGN or SA_NOCLDWAIT on SIGCHLD.
        struct sigaction chld{};
        chld.sa_handler = SIG_DFL;
        sigemptyset(&chld.sa_mask);
        chld.sa_flags = 0;
        sigaction(SIGCHLD, &chld, nullptr);

        struct sigaction pipe_act{};
        pipe_act.sa_handler = SIG_IGN;
        sigemptyset(&pipe_act.sa_mask);
        pipe_act.sa_flags = 0;
        sigaction(SIGPIPE, &pipe_act, nullptr);

        sigset_t unblock;
        sigemptyset(&unblock);
        sigaddset(&unblock, SIGCHLD);
        sigprocmask(SIG_UNBLOCK, &unblock, nullptr);
    }

    void sleep_ms(const int ms) {
        struct timespec ts{};
        ts.tv_sec = ms / 1000;
        ts.tv_nsec = static_cast<long>(ms % 1000) * 1000L * 1000L;
        nanosleep(&ts, nullptr);
    }

    bool format_positive_pid(const pid_t pid, char *out, const size_t size) {
        if (pid <= 0 || out == nullptr || size < 2) {
            return false;
        }
        char rev[24];
        size_t len = 0;
        unsigned long long value = static_cast<unsigned long long>(pid);
        while (value > 0 && len < sizeof(rev)) {
            rev[len++] = static_cast<char>('0' + (value % 10ULL));
            value /= 10ULL;
        }
        if (value != 0 || len + 1 > size) {
            return false;
        }
        for (size_t i = 0; i < len; ++i) {
            out[i] = rev[len - 1 - i];
        }
        out[len] = '\0';
        return true;
    }

    bool write_all_raw(const int fd, const void *buf, const size_t len) {
        const auto *ptr = static_cast<const uint8_t *>(buf);
        size_t done = 0;
        while (done < len) {
            const ssize_t n = write(fd, ptr + done, len - done);
            if (n > 0) {
                done += static_cast<size_t>(n);
                continue;
            }
            if (n == -1 && errno == EINTR) {
                continue;
            }
            return false;
        }
        return true;
    }

    bool read_exact_timeout(const int fd, void *buf, const size_t len, const int timeout_ms) {
        auto *ptr = static_cast<uint8_t *>(buf);
        size_t done = 0;
        while (done < len) {
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            const int rc = poll(&pfd, 1, timeout_ms);
            if (rc == -1) {
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
            if (rc == 0) {
                return false;
            }
            const ssize_t n = read(fd, ptr + done, len - done);
            if (n > 0) {
                done += static_cast<size_t>(n);
                continue;
            }
            if (n == -1 && errno == EINTR) {
                continue;
            }
            return false;
        }
        return true;
    }

    void wait_for_stop_fd(const int stop_read_fd) {
        uint8_t ch = 0;
        for (;;) {
            const ssize_t n = read(stop_read_fd, &ch, 1);
            if (n == -1 && errno == EINTR) {
                continue;
            }
            break;
        }
    }

    bool wait_pid_timeout(const pid_t pid, int *status, const int timeout_ms, pid_t *reaped_pid) {
        for (int waited = 0; waited < timeout_ms; waited += kPollSliceMs) {
            const pid_t rc = waitpid(pid, status, WNOHANG);
            if (rc > 0) {
                if (reaped_pid != nullptr) {
                    *reaped_pid = rc;
                }
                return true;
            }
            if (rc == -1) {
                if (errno == EINTR) {
                    continue;
                }
                if (reaped_pid != nullptr) {
                    *reaped_pid = -1;
                }
                return false;
            }
            sleep_ms(kPollSliceMs);
        }
        if (reaped_pid != nullptr) {
            *reaped_pid = 0;
        }
        return false;
    }

    void reap_with_kill_fallback(const pid_t pid, const int timeout_ms) {
        if (pid <= 0) {
            return;
        }
        int status = 0;
        for (int waited = 0; waited < timeout_ms; waited += 10) {
            const pid_t rc = waitpid(pid, &status, WNOHANG);
            if (rc == pid || (rc == -1 && errno == ECHILD)) {
                return;
            }
            if (waited == 100) {
                kill(pid, SIGKILL);
            }
            sleep_ms(10);
        }
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
        }
    }

    void drain_remaining_children() {
        int status = 0;
        while (waitpid(-1, &status, WNOHANG) > 0) {
        }
    }

}  // namespace duckdetector::zygisk::init_tracer

#endif
