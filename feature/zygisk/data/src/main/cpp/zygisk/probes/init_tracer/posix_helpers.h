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

#include <cstddef>
#include <sys/types.h>

namespace duckdetector::zygisk::init_tracer {

    // Async-signal-safe helpers shared by post-fork child processes in the init-tracer probe.
    void safe_close(int &fd);
    void reset_child_signals();
    void sleep_ms(int ms);
    bool format_positive_pid(pid_t pid, char *out, size_t size);
    bool write_all_raw(int fd, const void *buf, size_t len);
    bool read_exact_timeout(int fd, void *buf, size_t len, int timeout_ms);
    void wait_for_stop_fd(int stop_read_fd);
    bool wait_pid_timeout(pid_t pid, int *status, int timeout_ms, pid_t *reaped_pid);
    void reap_with_kill_fallback(pid_t pid, int timeout_ms);
    void drain_remaining_children();

}  // namespace duckdetector::zygisk::init_tracer
