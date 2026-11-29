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

#include "zygisk/probes/init_tracer/targets.h"
#include "zygisk/probes/init_tracer/posix_helpers.h"

#if defined(__linux__)

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace duckdetector::zygisk::init_tracer {

    namespace {

        constexpr size_t kWorkerStackBytes = 16384;
        constexpr int kReadyTimeoutMs = 2000;
        constexpr int kReapTimeoutMs = 1500;

        struct WorkerArgs {
            int ready_write_fd;
            int stop_read_fd;
        };

        struct TracedReadyPayload {
            pid_t tracee_pid;
            int32_t trace_errno;
        };

        int raw_worker_entry(void *raw_arg) {
            auto *arg = static_cast<WorkerArgs *>(raw_arg);
            const uint8_t ok = 1;
            (void) write_all_raw(arg->ready_write_fd, &ok, 1);
            wait_for_stop_fd(arg->stop_read_fd);
            syscall(SYS_exit, 0);
            return 0;
        }

    }  // namespace

    TargetHandle::~TargetHandle() {
        close_and_reap();
    }

    TargetHandle::TargetHandle(TargetHandle &&other) noexcept
            : target_pid(other.target_pid),
              owner_pid(other.owner_pid),
              stop_write_fd(other.stop_write_fd),
              err_no(other.err_no) {
        other.target_pid = -1;
        other.owner_pid = -1;
        other.stop_write_fd = -1;
        other.err_no = 0;
    }

    TargetHandle &TargetHandle::operator=(TargetHandle &&other) noexcept {
        if (this != &other) {
            close_and_reap();
            target_pid = other.target_pid;
            owner_pid = other.owner_pid;
            stop_write_fd = other.stop_write_fd;
            err_no = other.err_no;
            other.target_pid = -1;
            other.owner_pid = -1;
            other.stop_write_fd = -1;
            other.err_no = 0;
        }
        return *this;
    }

    void TargetHandle::close_and_reap() {
        safe_close(stop_write_fd);
        if (owner_pid > 0) {
            reap_with_kill_fallback(owner_pid, kReapTimeoutMs);
            owner_pid = -1;
        }
        target_pid = -1;
    }

    TargetHandle spawn_untraced_target(const int thread_count) {
        TargetHandle handle;
        if (thread_count < 1 || thread_count > 64) {
            handle.err_no = EINVAL;
            return handle;
        }

        int ready_pipe[2] = {-1, -1};
        int stop_pipe[2] = {-1, -1};
        if (pipe2(ready_pipe, O_CLOEXEC) != 0) {
            handle.err_no = errno;
            return handle;
        }
        if (pipe2(stop_pipe, O_CLOEXEC) != 0) {
            handle.err_no = errno;
            safe_close(ready_pipe[0]);
            safe_close(ready_pipe[1]);
            return handle;
        }

        const pid_t child = fork();
        if (child < 0) {
            handle.err_no = errno;
            safe_close(ready_pipe[0]);
            safe_close(ready_pipe[1]);
            safe_close(stop_pipe[0]);
            safe_close(stop_pipe[1]);
            return handle;
        }

        if (child == 0) {
            reset_child_signals();
            safe_close(ready_pipe[0]);
            safe_close(stop_pipe[1]);

            // Non-dumpable disposable child makes non-root crash_dump PTRACE_SEIZE return EPERM,
            // mirroring PID 1 without mutating the host app process's dumpability.
            if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
                _exit(2);
            }

            const int extra = thread_count - 1;
            if (extra > 0) {
                int worker_ready[2] = {-1, -1};
                if (pipe2(worker_ready, O_CLOEXEC) != 0) {
                    _exit(3);
                }
                const size_t total_stack = static_cast<size_t>(extra) * kWorkerStackBytes;
                void *stacks = mmap(nullptr, total_stack, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (stacks == MAP_FAILED) {
                    _exit(4);
                }
                static WorkerArgs shared_args{};
                shared_args.ready_write_fd = worker_ready[1];
                shared_args.stop_read_fd = stop_pipe[0];

                constexpr int kCloneFlags =
                        CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
                for (int i = 0; i < extra; ++i) {
                    auto *base = static_cast<uint8_t *>(stacks) +
                                 static_cast<size_t>(i + 1) * kWorkerStackBytes;
                    const uintptr_t aligned_top =
                            reinterpret_cast<uintptr_t>(base) & ~uintptr_t{15};
                    if (clone(raw_worker_entry, reinterpret_cast<void *>(aligned_top),
                              kCloneFlags, &shared_args) == -1) {
                        _exit(5);
                    }
                    // Wait serially for each worker so Bionic clone.cpp's cached_pid update
                    // never races with __start_thread() in the newly cloned sibling.
                    uint8_t ack = 0;
                    if (!read_exact_timeout(worker_ready[0], &ack, 1, kReadyTimeoutMs)) {
                        _exit(6);
                    }
                }
                safe_close(worker_ready[0]);
                safe_close(worker_ready[1]);
            }

            const pid_t self_pid = static_cast<pid_t>(syscall(SYS_getpid));
            if (!write_all_raw(ready_pipe[1], &self_pid, sizeof(self_pid))) {
                _exit(7);
            }
            safe_close(ready_pipe[1]);
            wait_for_stop_fd(stop_pipe[0]);
            _exit(0);
        }

        safe_close(ready_pipe[1]);
        safe_close(stop_pipe[0]);

        pid_t reported_pid = -1;
        const bool ok = read_exact_timeout(ready_pipe[0], &reported_pid,
                                           sizeof(reported_pid), kReadyTimeoutMs);
        safe_close(ready_pipe[0]);

        handle.owner_pid = child;
        handle.stop_write_fd = stop_pipe[1];
        if (!ok || reported_pid != child) {
            handle.err_no = EIO;
            handle.close_and_reap();
            return handle;
        }
        handle.target_pid = reported_pid;
        return handle;
    }

    TargetHandle spawn_traced_target() {
        TargetHandle handle;
        int ready_pipe[2] = {-1, -1};
        int stop_pipe[2] = {-1, -1};
        if (pipe2(ready_pipe, O_CLOEXEC) != 0) {
            handle.err_no = errno;
            return handle;
        }
        if (pipe2(stop_pipe, O_CLOEXEC) != 0) {
            handle.err_no = errno;
            safe_close(ready_pipe[0]);
            safe_close(ready_pipe[1]);
            return handle;
        }

        const pid_t holder = fork();
        if (holder < 0) {
            handle.err_no = errno;
            safe_close(ready_pipe[0]);
            safe_close(ready_pipe[1]);
            safe_close(stop_pipe[0]);
            safe_close(stop_pipe[1]);
            return handle;
        }

        if (holder == 0) {
            reset_child_signals();
            safe_close(ready_pipe[0]);
            safe_close(stop_pipe[1]);

            int tracee_ready[2] = {-1, -1};
            if (pipe2(tracee_ready, O_CLOEXEC) != 0) {
                _exit(2);
            }

            const pid_t tracee = fork();
            if (tracee < 0) {
                _exit(3);
            }
            if (tracee == 0) {
                reset_child_signals();
                safe_close(ready_pipe[1]);
                safe_close(tracee_ready[0]);

                // Per ACK kernel/ptrace.c ptrace_traceme(), attaching to real_parent succeeds
                // even when dumpable == 0 and sets TracerPid immediately without stopping.
                int32_t trace_errno = 0;
                if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) {
                    trace_errno = errno;
                }
                (void) write_all_raw(tracee_ready[1], &trace_errno, sizeof(trace_errno));
                safe_close(tracee_ready[1]);
                if (trace_errno != 0) {
                    _exit(4);
                }
                wait_for_stop_fd(stop_pipe[0]);
                _exit(0);
            }

            safe_close(tracee_ready[1]);
            int32_t trace_errno = EIO;
            const bool got = read_exact_timeout(tracee_ready[0], &trace_errno,
                                                sizeof(trace_errno), kReadyTimeoutMs);
            safe_close(tracee_ready[0]);

            const TracedReadyPayload payload{got && trace_errno == 0 ? tracee : -1,
                                             got ? trace_errno : EIO};
            (void) write_all_raw(ready_pipe[1], &payload, sizeof(payload));
            safe_close(ready_pipe[1]);

            if (payload.tracee_pid > 0) {
                wait_for_stop_fd(stop_pipe[0]);
            }
            kill(tracee, SIGKILL);
            int st = 0;
            while (waitpid(tracee, &st, __WALL) == -1 && errno == EINTR) {
            }
            _exit(0);
        }

        safe_close(ready_pipe[1]);
        safe_close(stop_pipe[0]);

        TracedReadyPayload payload{-1, EIO};
        const bool ok = read_exact_timeout(ready_pipe[0], &payload, sizeof(payload),
                                           kReadyTimeoutMs);
        safe_close(ready_pipe[0]);

        handle.owner_pid = holder;
        handle.stop_write_fd = stop_pipe[1];
        if (!ok || payload.tracee_pid <= 0) {
            handle.err_no = payload.trace_errno != 0 ? payload.trace_errno : EIO;
            handle.close_and_reap();
            return handle;
        }
        handle.target_pid = payload.tracee_pid;
        return handle;
    }

}  // namespace duckdetector::zygisk::init_tracer

#else

namespace duckdetector::zygisk::init_tracer {

    TargetHandle::~TargetHandle() = default;
    TargetHandle::TargetHandle(TargetHandle &&) noexcept = default;
    TargetHandle &TargetHandle::operator=(TargetHandle &&) noexcept = default;
    void TargetHandle::close_and_reap() {}
    TargetHandle spawn_untraced_target(int) { return {}; }
    TargetHandle spawn_traced_target() { return {}; }

}  // namespace duckdetector::zygisk::init_tracer

#endif
