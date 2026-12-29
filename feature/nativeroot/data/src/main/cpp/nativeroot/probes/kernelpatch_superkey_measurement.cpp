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

#include "nativeroot/probes/kernelpatch_superkey_measurement.h"

#include "common/seccomp_child.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

namespace duckdetector::nativeroot {

    namespace superkey_measurement {

#if defined(__aarch64__)

        // KernelPatch reuses the arm64 truncate slot as its supercall entry.
        constexpr int kSupercallNr = 45;
        // The arm64 truncate entry takes a 64-bit length, and a negative value
        // is the only input the syscall body rejects before it ever derives a
        // user pointer from arg0.
        constexpr long kInvalidLength = -1;

        KernelScope inspect_kernel_scope() {
            KernelScope scope{};
            struct utsname uts{};

            // Use the raw syscall rather than libc so a userspace uname hook
            // cannot silently widen the range in which an absent hit is
            // interpreted as a trustworthy negative.
            if (syscall(__NR_uname, &uts) != 0) {
                return scope;
            }

            scope.release = uts.release;

            int major = 0;
            int minor = 0;
            int patch = 0;
            const int parsed = sscanf(uts.release, "%d.%d.%d", &major, &minor, &patch);
            if (parsed < 2) {
                return scope;
            }

            scope.version_known = true;

            // Keep the negative-verdict scope deliberately conservative.
            // KernelPatch can use a nofault uaccess path on newer kernels, for
            // which reading arg0 does not have to populate the anonymous page's
            // PTE. The PR's validated/intended scope is <= 6.6, so 6.7+ stays
            // unavailable unless a positive residency hit is observed.
            scope.faulting_uaccess_scope =
                    major < 6 || (major == 6 && minor <= 6);
            return scope;
        }

        static inline void *map_fresh_page(const std::size_t page_size) {
            return mmap(
                    nullptr,
                    page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0
            );
        }

        static inline bool is_page_resident(
                void *address,
                const std::size_t length,
                bool &query_failed
        ) {
            unsigned char vec = 0;
            if (syscall(__NR_mincore, address, length, &vec) != 0) {
                query_failed = true;
                return false;
            }
            return (vec & 0x1U) != 0;
        }

        // KernelPatch's supercall handler reads arg0 to compare it against the
        // superkey, and it is the first reader: the read happens ahead of the
        // syscall body. That read faults the page in. A stock kernel rejects a
        // negative length in do_sys_truncate() before it derives a user
        // pointer, so arg0 stays untouched and the page keeps its empty PTE.
        // Nothing is dereferenced on the stock path, which makes this a state
        // check rather than a timing one.
        //
        // This only holds while the handler reaches the read through the normal
        // uaccess path. KernelPatch can switch to a nofault uaccess path on
        // newer kernels; that path may read arg0 without faulting an untouched
        // anonymous page in. A positive residency hit therefore remains strong
        // evidence on any version, but an absent hit is only promoted to a
        // trustworthy negative inside the conservative <= 6.6 scope checked
        // by inspect_kernel_scope().
        void measure_residency(SuperkeyResult &out_result) {
            const long page_size_long = sysconf(_SC_PAGESIZE);
            const std::size_t page_size = page_size_long > 0
                                          ? static_cast<std::size_t>(page_size_long)
                                          : 4096U;

            // Never handed to the syscall, so it has to stay non-resident. If
            // it does not, mincore is not reporting what this check assumes.
            // A missing control is not the same as a passing one, so a failed
            // mapping is recorded rather than skipped.
            void *control = map_fresh_page(page_size);
            if (control == MAP_FAILED) {
                out_result.control_failed = 1;
                return;
            }

            for (int i = 0; i < kAttempts; i++) {
                void *page = map_fresh_page(page_size);
                if (page == MAP_FAILED) {
                    out_result.map_failed++;
                    continue;
                }

                bool query_failed = false;
                if (is_page_resident(page, page_size, query_failed)) {
                    // A fresh anonymous mapping has no PTE yet, so a resident
                    // report here means the measurement basis cannot be
                    // trusted.
                    out_result.pre_resident++;
                    munmap(page, page_size);
                    continue;
                }
                if (query_failed) {
                    out_result.mincore_failed++;
                    munmap(page, page_size);
                    continue;
                }

                syscall(kSupercallNr, page, kInvalidLength);

                query_failed = false;
                const bool resident_after = is_page_resident(page, page_size, query_failed);
                if (query_failed) {
                    // The syscall ran but its effect could not be read back, so
                    // this does not count as a completed measurement.
                    out_result.mincore_failed++;
                } else {
                    out_result.checked++;
                    if (resident_after) {
                        out_result.hit++;
                    }
                }

                munmap(page, page_size);
            }

            bool query_failed = false;
            if (is_page_resident(control, page_size, query_failed)) {
                out_result.control_resident = 1;
            }
            if (query_failed) {
                out_result.mincore_failed++;
            }
            munmap(control, page_size);
        }

        bool run_attempts_in_child(
                SuperkeyResult &out_result,
                bool &blocked_by_seccomp
        ) {
            int pipe_fds[2] = {-1, -1};
            if (pipe(pipe_fds) != 0) return false;

            fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC);
            fcntl(pipe_fds[1], F_SETFD, FD_CLOEXEC);

            const pid_t pid = fork();
            if (pid < 0) {
                close(pipe_fds[0]);
                close(pipe_fds[1]);
                return false;
            }

            if (pid == 0) {
                close(pipe_fds[0]);
                if (!common::install_seccomp_trap_exit()) {
                    _exit(1);
                }

                SuperkeyResult child_result{};
                measure_residency(child_result);

                const ssize_t ignored = write(pipe_fds[1], &child_result, sizeof(child_result));
                (void) ignored;
                close(pipe_fds[1]);
                _exit(0);
            }

            close(pipe_fds[1]);

            int status = 0;
            pid_t waited_pid;
            do {
                waited_pid = waitpid(pid, &status, 0);
            } while (waited_pid < 0 && errno == EINTR);
            if (waited_pid < 0) {
                close(pipe_fds[0]);
                return false;
            }

            if (common::seccomp_trapped(status)) {
                blocked_by_seccomp = true;
                close(pipe_fds[0]);
                return false;
            }

            const ssize_t bytes_read = read(pipe_fds[0], &out_result, sizeof(out_result));
            close(pipe_fds[0]);

            return WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
                   bytes_read == static_cast<ssize_t>(sizeof(out_result));
        }

#else

    KernelScope inspect_kernel_scope() { return KernelScope{}; }
    void measure_residency(SuperkeyResult &) {}
    bool run_attempts_in_child(SuperkeyResult &, bool &) { return false; }

#endif

    } // namespace superkey_measurement

} // namespace duckdetector::nativeroot
