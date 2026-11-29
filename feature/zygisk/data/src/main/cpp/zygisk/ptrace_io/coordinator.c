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

static void close_pipe(int fds[2]) {
    for (int i = 0; i < 2; ++i) {
        if (fds[i] >= 0) close(fds[i]);
        fds[i] = -1;
    }
}

static _Noreturn void baseline_child(int ready_fd, int stop_fd, int report_fd,
                                    int dumpable, pid_t parent_pid) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent_pid) _exit(2);
    if (prctl(PR_SET_DUMPABLE, dumpable, 0, 0, 0) != 0) _exit(2);
    close(report_fd);
    char byte = 'r';
    if (TEMP_FAILURE_RETRY(write(ready_fd, &byte, 1)) != 1) {
        _exit(2);
    }
    close(ready_fd);
    TEMP_FAILURE_RETRY(read(stop_fd, &byte, 1));
    _exit(0);
}

static _Noreturn void coordinator(int report_fd, int device_api, pid_t parent_ppid, pid_t zygote_pid) {
    CcReport report = {0};
    int ready_pipe[2] = {-1, -1};
    int stop_pipe[2] = {-1, -1};
    // Stop the coordinator if its isolated service is cancelled
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent_ppid) _exit(2);
    report.coordinator_pid = (int32_t) getpid();
    report.device_api = device_api;
    // The service checks its groups before forking this child
    report.readproc = CC_READPROC_PRESENT;
    /* Android 17 adds the crashing process's parent pid */
    report.argc_mode = device_api >= 37 ? 5 : 4;
    const char *crash_dump = cc_crash_dump_path(device_api);

    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        report.fatal_stage = CC_STAGE_SUBREAPER;
        report.fatal_err = errno;
        goto done;
    }
    /* Let crash_dump read this tracer's cmdline */
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
        report.fatal_stage = CC_STAGE_DUMPABLE;
        report.fatal_err = errno;
        goto done;
    }

    if (pipe2(ready_pipe, O_CLOEXEC) != 0 || pipe2(stop_pipe, O_CLOEXEC) != 0) {
        report.fatal_stage = CC_STAGE_PIPE;
        report.fatal_err = errno;
        goto done;
    }

    pid_t untraced_pid = fork();
    if (untraced_pid == 0) {
        close(ready_pipe[0]);
        close(stop_pipe[1]);
        baseline_child(ready_pipe[1], stop_pipe[0], report_fd, 0, report.coordinator_pid);
    }
    if (untraced_pid == -1) {
        report.fatal_stage = CC_STAGE_BASELINE;
        report.fatal_err = errno;
        goto done;
    }

    pid_t traced_pid = fork();
    if (traced_pid == 0) {
        close(ready_pipe[0]);
        close(stop_pipe[1]);
        baseline_child(ready_pipe[1], stop_pipe[0], report_fd, 1, report.coordinator_pid);
    }
    if (traced_pid == -1) {
        report.fatal_stage = CC_STAGE_BASELINE;
        report.fatal_err = errno;
        goto done;
    }

    close(ready_pipe[1]);
    ready_pipe[1] = -1;
    close(stop_pipe[0]);
    stop_pipe[0] = -1;

    for (int i = 0; i < 2; ++i) {
        char ready;
        if (cc_read_message(ready_pipe[0], &ready, sizeof(ready), CC_READY_TIMEOUT_MS) != 0) {
            report.fatal_stage = CC_STAGE_BASELINE;
            report.fatal_err = errno;
            goto done;
        }
    }
    close_pipe(ready_pipe);

    if (ptrace(PTRACE_SEIZE, traced_pid, 0, 0) != 0) {
        report.fatal_stage = CC_STAGE_SEIZE;
        report.fatal_err = errno;
        goto done;
    }

    /*
     * crash_dump walks every thread of the target, and each non-pseudothread
     * costs a fixed number of reads before the fatal seize. Calibrate that cost
     * against this service, whose thread IDs we can read directly
     * Its non-dumpable threads, init and zygote all fail PTRACE_SEIZE with EPERM
     * Both runs read attr/current from this coordinator, not from the target
     */
    CcTasks tasks_before;
    report.calibration_threads = cc_read_tasks(parent_ppid, &tasks_before);
    if (report.calibration_threads == -1) {
        report.fatal_stage = CC_STAGE_TASKS;
        report.fatal_err = errno;
        goto done;
    }
    for (int round = 0; round < CC_ROUNDS; ++round) {
        CcRun repeated;
        CcRun *run = round == 0 ? &report.calibration : &repeated;
        if (cc_run_one(parent_ppid, untraced_pid, traced_pid,
                       crash_dump, report.argc_mode, parent_ppid, run) != 0) {
            report.fatal_stage = run->stage;
            report.fatal_err = run->err;
            goto done;
        }
        CcTasks tasks_after;
        if (cc_read_tasks(parent_ppid, &tasks_after) == -1) {
            report.fatal_stage = CC_STAGE_TASKS;
            report.fatal_err = errno;
            goto done;
        }
        if (memcmp(&tasks_before, &tasks_after, sizeof(tasks_before)) != 0 ||
            run->delta != report.calibration.delta) {
            report.fatal_stage = CC_STAGE_TASKS_CHANGED;
            report.fatal_err = EAGAIN;
            goto done;
        }
    }
    report.calibration_confirmed = 1;

    // Finish both controls first, then both rounds for each target
    const pid_t targets[CC_KIND_COUNT] = {untraced_pid, traced_pid, 1, zygote_pid};
    for (int kind = 0; kind < CC_KIND_COUNT; ++kind) {
        for (int round = 0; round < CC_ROUNDS; ++round) {
            int index = kind * CC_ROUNDS + round;
            CcRun *run = &report.runs[index];
            int result = cc_run_one(targets[kind], untraced_pid, traced_pid,
                                    crash_dump, report.argc_mode, parent_ppid, run);
            report.run_count = index + 1;
            if (result != 0) {
                report.fatal_stage = run->stage;
                report.fatal_err = run->err;
                goto done;
            }
        }
    }

done:
    close_pipe(ready_pipe);
    // Release and reap controls before sending the report
    close_pipe(stop_pipe);
    while (cc_wait_timeout(-1, NULL, CC_READY_TIMEOUT_MS) > 0) {}
    if (errno != ECHILD && report.fatal_stage == CC_STAGE_NONE) {
        report.fatal_stage = CC_STAGE_REAP;
        report.fatal_err = errno;
    }
    // Unbind ends the service, then ActivityManager clears its process cgroup
    TEMP_FAILURE_RETRY(write(report_fd, &report, sizeof(report)));
    _exit(0);
}

void cc_collect(int device_api, pid_t zygote_pid, CcReport *report) {
    memset(report, 0, sizeof(*report));
    report->device_api = device_api;
    report->argc_mode = device_api >= 37 ? 5 : 4;
    gid_t gids[32];
    int count = getgroups(32, gids);
    if (count < 0) {
        report->fatal_stage = CC_STAGE_GROUPS;
        report->fatal_err = errno;
        return;
    }
    report->readproc = CC_READPROC_MISSING;
    for (int i = 0; i < count; ++i) {
        if (gids[i] == CC_READPROC_GID) report->readproc = CC_READPROC_PRESENT;
    }
    if (report->readproc == CC_READPROC_MISSING || zygote_pid <= 1) {
        report->fatal_stage = CC_STAGE_ENVIRONMENT;
        report->fatal_err = report->readproc == CC_READPROC_MISSING ? EACCES : ESRCH;
        return;
    }
    // Only the dedicated service changes dumpable; the app process is never calibrated
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        report->fatal_stage = CC_STAGE_DUMPABLE;
        report->fatal_err = errno;
        return;
    }
    int report_pipe[2];
    if (pipe2(report_pipe, O_CLOEXEC) != 0) {
        report->fatal_stage = CC_STAGE_PIPE;
        report->fatal_err = errno;
        return;
    }
    pid_t parent_pid = getpid();
    pid_t coordinator_pid = fork();
    if (coordinator_pid == 0) {
        close(report_pipe[0]);
        coordinator(report_pipe[1], device_api, parent_pid, zygote_pid);
    }
    int saved = errno;
    close(report_pipe[1]);
    if (coordinator_pid == -1) {
        close(report_pipe[0]);
        report->fatal_stage = CC_STAGE_BASELINE;
        report->fatal_err = saved;
        return;
    }
    int received = cc_read_message(report_pipe[0], report, sizeof(*report), CC_REPORT_TIMEOUT_MS);
    saved = errno;
    close(report_pipe[0]);
    if (received != 0) kill(coordinator_pid, SIGKILL);
    if (cc_wait_timeout(coordinator_pid, NULL, CC_READY_TIMEOUT_MS) == -1 && errno != ECHILD) {
        kill(coordinator_pid, SIGKILL);
        cc_wait_timeout(coordinator_pid, NULL, CC_READY_TIMEOUT_MS);
    }
    if (received != 0) {
        memset(report, 0, sizeof(*report));
        report->device_api = device_api;
        report->readproc = CC_READPROC_PRESENT;
        report->fatal_stage = CC_STAGE_REAP;
        report->fatal_err = saved;
    }
}
