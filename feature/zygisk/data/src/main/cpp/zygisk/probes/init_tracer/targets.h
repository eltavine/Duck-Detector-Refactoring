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

#pragma once

#include <sys/types.h>

namespace duckdetector::zygisk::init_tracer {

    // Disposable helper process used as a controlled calibration target for crash_dump.
    // All helper setup is performed inside short-lived child processes using async-signal-safe
    // syscalls only; the host app process dumpability and thread state are never modified.
    struct TargetHandle {
        pid_t target_pid = -1;
        pid_t owner_pid = -1;
        int stop_write_fd = -1;
        int err_no = 0;

        TargetHandle() = default;
        ~TargetHandle();

        TargetHandle(const TargetHandle &) = delete;
        TargetHandle &operator=(const TargetHandle &) = delete;
        TargetHandle(TargetHandle &&other) noexcept;
        TargetHandle &operator=(TargetHandle &&other) noexcept;

        [[nodiscard]] bool valid() const { return target_pid > 0 && owner_pid > 0; }
        void close_and_reap();
    };

    // Spawns a disposable target with `thread_count` threads and PR_SET_DUMPABLE=0 so
    // non-root crash_dump receives EPERM on every thread, matching PID 1's attach failure path.
    TargetHandle spawn_untraced_target(int thread_count);

    // Spawns a disposable 1-thread target actively ptraced by its own short-lived parent
    // via PTRACE_TRACEME (permitted in same-domain non-dumpable apps per kernel/ptrace.c).
    TargetHandle spawn_traced_target();

}  // namespace duckdetector::zygisk::init_tracer
