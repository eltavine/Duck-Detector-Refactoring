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

#define _GNU_SOURCE
#include "ptrace_io.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__LP64__)
#define CRASH_DUMP_NAME "crash_dump64"
#else
#define CRASH_DUMP_NAME "crash_dump32"
#endif

const char *cc_crash_dump_path(int device_api) {
    /* crash_dump moved into the runtime APEX in Android 12 */
    return device_api >= 31 ? "/apex/com.android.runtime/bin/" CRASH_DUMP_NAME
                           : "/system/bin/" CRASH_DUMP_NAME;
}

static void u32_to_dec(char *out, uint32_t value) {
    char tmp[11];
    int n = 0;
    do {
        tmp[n++] = (char) ('0' + value % 10u);
        value /= 10u;
    } while (value > 0u);
    for (int i = 0; i < n; ++i) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
}

struct cc_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

/* Keep the thread IDs so a replacement thread cannot pass as the old one */
int cc_read_tasks(pid_t pid, CcTasks *tasks) {
    memset(tasks, 0, sizeof(*tasks));
    char path[32] = "/proc/";
    u32_to_dec(path + strlen(path), (uint32_t) pid);
    strcat(path, "/task");
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd == -1) {
        return -1;
    }
    _Alignas(struct cc_dirent64) char buf[2048];
    int count = 0;
    for (;;) {
        long n = TEMP_FAILURE_RETRY(syscall(SYS_getdents64, fd, buf, sizeof(buf)));
        if (n < 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0) {
            break;
        }
        for (long offset = 0; offset < n;) {
            struct cc_dirent64 *entry = (struct cc_dirent64 *) (buf + offset);
            if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                if (count == CC_MAX_CALIBRATION_TASKS) {
                    close(fd);
                    errno = EOVERFLOW;
                    return -1;
                }
                pid_t tid = 0;
                for (const char *digit = entry->d_name; *digit; ++digit) {
                    tid = tid * 10 + (*digit - '0');
                }
                int at = count;
                while (at > 0 && tasks->tids[at - 1] > tid) {
                    tasks->tids[at] = tasks->tids[at - 1];
                    --at;
                }
                tasks->tids[at] = tid;
                char status_path[80] = "/proc/";
                u32_to_dec(status_path + strlen(status_path), (uint32_t) pid);
                strcat(status_path, "/task/");
                strcat(status_path, entry->d_name);
                strcat(status_path, "/status");
                int status_fd = open(status_path, O_RDONLY | O_CLOEXEC);
                char status[4096];
                ssize_t length = status_fd < 0 ? -1 : read(status_fd, status, sizeof(status) - 1);
                int saved = errno;
                if (status_fd >= 0) close(status_fd);
                if (length <= 0) {
                    close(fd);
                    errno = length == 0 ? EIO : saved;
                    return -1;
                }
                status[length] = '\0';
                const char *tracer = strstr(status, "\nTracerPid:");
                if (tracer != NULL) {
                    tracer += strlen("\nTracerPid:");
                    while (*tracer == ' ' || *tracer == '\t') ++tracer;
                }
                // A traced calibration thread would change the per-thread cost
                if (tracer == NULL || tracer[0] != '0' || tracer[1] != '\n') {
                    close(fd);
                    errno = EBUSY;
                    return -1;
                }
                ++count;
            }
            offset += entry->d_reclen;
        }
    }
    close(fd);
    tasks->count = count;
    return count;
}

static int64_t read_syscr(void) {
    int fd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
        return -1;
    }
    char buf[4096];
    /* Keep each snapshot to one read so retries cannot change the count */
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    int saved = n == 0 ? EIO : errno;
    close(fd);
    if (n <= 0) {
        errno = saved;
        return -1;
    }
    buf[n] = '\0';
    const char *key = "\nsyscr:";
    const char *cursor = strstr(buf, key);
    if (cursor == NULL) {
        errno = EINVAL;
        return -1;
    }
    cursor += strlen(key);
    while (*cursor == ' ' || *cursor == '\t') {
        ++cursor;
    }
    const char *digits = cursor;
    int64_t value = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        value = value * 10 + (*cursor - '0');
        ++cursor;
    }
    if (cursor == digits) {
        errno = EINVAL;
        return -1;
    }
    return value;
}

static int64_t monotonic_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

pid_t cc_wait_timeout(pid_t pid, int *status, int timeout_ms) {
    int64_t deadline = monotonic_ms() + timeout_ms;
    for (;;) {
        pid_t result = TEMP_FAILURE_RETRY(waitpid(pid, status, WNOHANG));
        if (result != 0) {
            return result;
        }
        int64_t remaining = deadline - monotonic_ms();
        if (remaining <= 0) {
            // The isolated app cannot signal a child in the crash_dump domain
            errno = ETIMEDOUT;
            return -1;
        }
        poll(NULL, 0, remaining < 20 ? (int) remaining : 20);
    }
}

/* Each message is written once and fits within PIPE_BUF */
int cc_read_message(int fd, void *buffer, size_t size, int timeout_ms) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int64_t deadline = monotonic_ms() + timeout_ms;
    int ready;
    for (;;) {
        int64_t remaining = deadline - monotonic_ms();
        if (remaining <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        ready = poll(&pfd, 1, (int) remaining);
        if (ready >= 0 || errno != EINTR) {
            break;
        }
    }
    if (ready <= 0) {
        if (ready == 0) errno = ETIMEDOUT;
        return -1;
    }
    ssize_t n = TEMP_FAILURE_RETRY(read(fd, buffer, size));
    if (n != (ssize_t) size) {
        if (n >= 0) errno = EIO;
        return -1;
    }
    return 0;
}

int cc_run_one(pid_t target, pid_t untraced_pid,
                   pid_t traced_pid, const char *crash_dump, int argc_mode,
                   pid_t parent_ppid, CcRun *run) {
    memset(run, 0, sizeof(*run));
    run->target = (int32_t) target;
    run->crash_pid = -1;
    run->inner_pid = -1;

    int exec_pipe[2];
    if (pipe2(exec_pipe, O_CLOEXEC) != 0) {
        run->stage = CC_STAGE_PIPE;
        run->err = errno;
        return -1;
    }

    pid_t crash_pid = fork();
    if (crash_pid == 0) {
        close(exec_pipe[0]);
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        char tid[12];
        u32_to_dec(tid, (uint32_t) target);
        char ppid[12];
        u32_to_dec(ppid, (uint32_t) parent_ppid);
        char *const argv[] = {
                (char *) crash_dump, tid, tid, (char *) "0",
                argc_mode == 5 ? ppid : NULL, NULL};
        execv(crash_dump, argv);
        int exec_err = errno;
        TEMP_FAILURE_RETRY(write(exec_pipe[1], &exec_err, sizeof(exec_err)));
        _exit(127);
    }
    int saved = errno;
    close(exec_pipe[1]);
    if (crash_pid == -1) {
        close(exec_pipe[0]);
        run->stage = CC_STAGE_FORK_CRASH;
        run->err = saved;
        return -1;
    }
    run->crash_pid = (int32_t) crash_pid;

    int crash_status = 0;
    if (cc_wait_timeout(crash_pid, &crash_status, CC_RUN_TIMEOUT_MS) == -1) {
        int wait_err = errno;
        close(exec_pipe[0]);
        run->stage = CC_STAGE_REAP;
        run->err = wait_err;
        return -1;
    }
    run->crash_status = crash_status;

    int exec_err = 0;
    ssize_t exec_read = TEMP_FAILURE_RETRY(read(exec_pipe[0], &exec_err, sizeof(exec_err)));
    saved = errno;
    close(exec_pipe[0]);
    if (exec_read != 0) {
        run->stage = CC_STAGE_EXEC;
        run->err = exec_read < 0 ? saved : exec_err;
        return -1;
    }

    /*
     * The outer crash_dump is already reaped and its exec pipe is drained
     * Reaping the adopted inner child adds its I/O count to this coordinator
     * The difference also includes one read from the first snapshot
     */
    int64_t before = read_syscr();
    if (before < 0) {
        run->stage = CC_STAGE_SNAPSHOT;
        run->err = errno;
        return -1;
    }

    int inner_status = 0;
    pid_t inner_pid = cc_wait_timeout(-1, &inner_status, CC_INNER_TIMEOUT_MS);
    if (inner_pid == -1) {
        run->stage = CC_STAGE_WAIT_INNER;
        run->err = errno;
        return -1;
    }

    int64_t after = read_syscr();
    if (after < 0) {
        run->stage = CC_STAGE_SNAPSHOT;
        run->err = errno;
        return -1;
    }

    run->inner_pid = (int32_t) inner_pid;
    run->inner_status = inner_status;
    run->delta = after - before;
    if (!WIFEXITED(crash_status) || WEXITSTATUS(crash_status) != 0 ||
        !WIFEXITED(inner_status) || WEXITSTATUS(inner_status) != 1) {
        run->stage = CC_STAGE_REAP;
        run->err = EPROTO;
        return -1;
    }

    if (inner_pid == untraced_pid || inner_pid == traced_pid) {
        /* A baseline died, so the count belongs to the wrong process */
        run->stage = CC_STAGE_WAIT_INNER;
        run->err = ECHILD;
        return -1;
    }
    return 0;
}
