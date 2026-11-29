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

#include "zygisk/probes/init_tracer/measure.h"
#include "zygisk/probes/init_tracer/posix_helpers.h"
#include "zygisk/probes/init_tracer/solver.h"

#if defined(__linux__)

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <string_view>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace duckdetector::zygisk::init_tracer {

    namespace {

        constexpr int kStepTimeoutMs = 2500;

        bool read_self_syscr_once(uint64_t *syscr, int *out_errno) {
            const int fd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                if (out_errno != nullptr) {
                    *out_errno = errno;
                }
                return false;
            }
            char buf[2048];
            ssize_t n = -1;
            do {
                n = read(fd, buf, sizeof(buf) - 1);
            } while (n == -1 && errno == EINTR);
            const int read_err = errno;
            close(fd);
            if (n <= 0) {
                if (out_errno != nullptr) {
                    *out_errno = n < 0 ? read_err : EIO;
                }
                return false;
            }
            buf[n] = '\0';
            if (!parse_proc_io_syscr(std::string_view(buf, static_cast<size_t>(n)), syscr)) {
                if (out_errno != nullptr) {
                    *out_errno = EINVAL;
                }
                return false;
            }
            return true;
        }

        MeasureResult run_measurement_in_subreaper(
                const char *crash_dump_path,
                const char *crash_dump_name,
                const char *target_pid_str
        ) {
            MeasureResult result;
            reset_child_signals();

            // Runs strictly inside this disposable forked subreaper child (never the host app).
            // Two kernel/AOSP paths require dumpable == 1 on the subreaper child in release apps:
            // 1) ACK fs/proc/base.c task_dump_owner() assigns root:root 0400 to /proc/self/io when
            //    dumpable == 0, causing EACCES on open("/proc/self/io").
            // 2) AOSP crash_dump.cpp main() opens /proc/<getppid()> before daemonizing; under
            //    hidepid=2 (has_pid_permissions -> ptrace_may_access), dumpable == 0 on the parent
            //    causes outer crash_dump to abort before forking inner.
            (void) prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);

            if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
                result.code = MeasureCode::kSubreaperFailed;
                result.err_no = errno;
                return result;
            }

            // Three consecutive reads verify deterministic self-read overhead (1 per read()).
            uint64_t p0 = 0, p1 = 0, p2 = 0;
            int io_err = 0;
            if (!read_self_syscr_once(&p0, &io_err) ||
                !read_self_syscr_once(&p1, &io_err) ||
                !read_self_syscr_once(&p2, &io_err)) {
                result.err_no = io_err;
                result.code = (io_err == EACCES || io_err == EPERM)
                              ? MeasureCode::kProcIoDenied
                              : MeasureCode::kProcIoUnavailable;
                return result;
            }
            if (p1 <= p0 || p2 <= p1 || (p1 - p0) != (p2 - p1)) {
                result.code = MeasureCode::kInvalidDelta;
                return result;
            }
            result.self_read_overhead = p1 - p0;

            int exec_err_pipe[2] = {-1, -1};
            if (pipe2(exec_err_pipe, O_CLOEXEC) != 0) {
                result.code = MeasureCode::kForkFailed;
                result.err_no = errno;
                return result;
            }

            const pid_t crash_pid = fork();
            if (crash_pid < 0) {
                result.code = MeasureCode::kForkFailed;
                result.err_no = errno;
                safe_close(exec_err_pipe[0]);
                safe_close(exec_err_pipe[1]);
                return result;
            }

            if (crash_pid == 0) {
                safe_close(exec_err_pipe[0]);
                const int devnull = open("/dev/null", O_RDWR);
                if (devnull >= 0) {
                    dup2(devnull, STDIN_FILENO);
                    dup2(devnull, STDOUT_FILENO);
                    dup2(devnull, STDERR_FILENO);
                    if (devnull > STDERR_FILENO) {
                        close(devnull);
                    }
                }
                char *const empty_env[] = {nullptr};
                // AOSP system/core/debuggerd/crash_dump.cpp ParseArgs():
                // argv[1]=g_target_thread, argv[2]=pseudothread_tid, argv[3]=dump_type(0).
                execle(crash_dump_path, crash_dump_name,
                       target_pid_str, target_pid_str, "0",
                       static_cast<char *>(nullptr), empty_env);
                const int32_t exec_errno = errno;
                (void) write_all_raw(exec_err_pipe[1], &exec_errno, sizeof(exec_errno));
                _exit(127);
            }

            safe_close(exec_err_pipe[1]);
            int32_t exec_errno = 0;
            const bool exec_failed =
                    read_exact_timeout(exec_err_pipe[0], &exec_errno, sizeof(exec_errno),
                                       kStepTimeoutMs);
            safe_close(exec_err_pipe[0]);

            int crash_status = 0;
            pid_t reaped_crash = 0;
            if (!wait_pid_timeout(crash_pid, &crash_status, kStepTimeoutMs, &reaped_crash)) {
                kill(crash_pid, SIGKILL);
                wait_pid_timeout(crash_pid, &crash_status, 500, &reaped_crash);
                drain_remaining_children();
                result.code = MeasureCode::kCrashDumpTimeout;
                return result;
            }
            result.crash_status = crash_status;

            if (exec_failed && exec_errno != 0) {
                drain_remaining_children();
                result.err_no = exec_errno;
                result.code = (exec_errno == EACCES || exec_errno == EPERM)
                              ? MeasureCode::kExecDenied
                              : MeasureCode::kExecFailed;
                return result;
            }
            if (!WIFEXITED(crash_status) || WEXITSTATUS(crash_status) != 0) {
                drain_remaining_children();
                result.code = MeasureCode::kUnexpectedCrashExit;
                return result;
            }

            // Reaping outer crash_dump above already merged outer's ioac into signal->ioac.
            // No read() syscalls may execute between before_syscr and after_syscr.
            uint64_t before_syscr = 0;
            if (!read_self_syscr_once(&before_syscr, &io_err)) {
                drain_remaining_children();
                result.err_no = io_err;
                result.code = MeasureCode::kProcIoUnavailable;
                return result;
            }

            int inner_status = 0;
            pid_t inner_pid = 0;
            if (!wait_pid_timeout(-1, &inner_status, kStepTimeoutMs, &inner_pid)) {
                result.code = (inner_pid == -1)
                              ? MeasureCode::kInnerMissing
                              : MeasureCode::kInnerTimeout;
                return result;
            }
            result.inner_status = inner_status;

            uint64_t after_syscr = 0;
            if (!read_self_syscr_once(&after_syscr, &io_err)) {
                drain_remaining_children();
                result.err_no = io_err;
                result.code = MeasureCode::kProcIoUnavailable;
                return result;
            }

            int extra_status = 0;
            if (waitpid(-1, &extra_status, WNOHANG) > 0) {
                drain_remaining_children();
                result.code = MeasureCode::kInvalidDelta;
                return result;
            }

            if (!WIFEXITED(inner_status) || WEXITSTATUS(inner_status) != 1) {
                result.code = MeasureCode::kUnexpectedInnerExit;
                return result;
            }
            if (after_syscr < before_syscr ||
                (after_syscr - before_syscr) < result.self_read_overhead) {
                result.code = MeasureCode::kInvalidDelta;
                return result;
            }

            result.inner_syscr = (after_syscr - before_syscr) - result.self_read_overhead;
            result.code = MeasureCode::kOk;
            return result;
        }

    }  // namespace

    MeasureResult measure_target_syscr(
            const char *crash_dump_path,
            const char *crash_dump_name,
            const pid_t target_pid
    ) {
        MeasureResult result;
        char pid_str[24];
        if (!format_positive_pid(target_pid, pid_str, sizeof(pid_str))) {
            result.code = MeasureCode::kInvalidDelta;
            return result;
        }

        int out_pipe[2] = {-1, -1};
        if (pipe2(out_pipe, O_CLOEXEC) != 0) {
            result.code = MeasureCode::kForkFailed;
            result.err_no = errno;
            return result;
        }

        const pid_t runner = fork();
        if (runner < 0) {
            result.code = MeasureCode::kForkFailed;
            result.err_no = errno;
            safe_close(out_pipe[0]);
            safe_close(out_pipe[1]);
            return result;
        }

        if (runner == 0) {
            safe_close(out_pipe[0]);
            const MeasureResult child_res =
                    run_measurement_in_subreaper(crash_dump_path, crash_dump_name, pid_str);
            (void) write_all_raw(out_pipe[1], &child_res, sizeof(child_res));
            safe_close(out_pipe[1]);
            _exit(0);
        }

        safe_close(out_pipe[1]);
        const bool got = read_exact_timeout(out_pipe[0], &result, sizeof(result),
                                            kStepTimeoutMs * 2 + 1000);
        safe_close(out_pipe[0]);

        reap_with_kill_fallback(runner, 1500);
        if (!got) {
            result.code = MeasureCode::kCrashDumpTimeout;
        }
        return result;
    }

}  // namespace duckdetector::zygisk::init_tracer

#endif
