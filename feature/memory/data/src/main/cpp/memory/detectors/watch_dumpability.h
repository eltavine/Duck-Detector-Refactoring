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
#include <atomic>
#include <cerrno>
#include <sys/inotify.h>
#include <sys/prctl.h>

namespace duckdetector::memory {
// NativeTest SetupInotifyWatches temporarily makes the process dumpable.
// ACK fs/proc/base.c task_dump_owner makes non-dumpable mem inodes root-owned;
// fs/notify/inotify/inotify_user.c inotify_find_inode requires MAY_READ.
// Restore the incoming state even on partial setup, and expose failures.
class ScopedWatchDumpability {
public:
    explicit ScopedWatchDumpability(std::atomic<int>& restore_error)
        : restore_error_(restore_error) {}
    ScopedWatchDumpability(const ScopedWatchDumpability&) = delete;
    ScopedWatchDumpability& operator=(const ScopedWatchDumpability&) = delete;
    ~ScopedWatchDumpability() {
        if (changed_ && prctl(PR_SET_DUMPABLE, original_, 0L, 0L, 0L) < 0)
            restore_error_.store(errno, std::memory_order_relaxed);
    }

    int add(int fd, const char* path) {
        int wd = inotify_add_watch(fd, path, IN_ACCESS);
        if (wd >= 0 || errno != EACCES || changed_) return wd;
        const int original = prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L);
        if (original != 0) {
            // Do not alter an unknown or non-restorable dumpability state.
            errno = EACCES;
            return -1;
        }
        if (prctl(PR_SET_DUMPABLE, 1L, 0L, 0L, 0L) < 0) return -1;
        original_ = original;
        changed_ = true;
        return inotify_add_watch(fd, path, IN_ACCESS);
    }

private:
    std::atomic<int>& restore_error_;
    int original_ = 0;
    bool changed_ = false;
};

}
