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
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CC_ROUNDS 2
#define CC_KIND_COUNT 4
#define CC_MAX_RUNS (CC_ROUNDS * CC_KIND_COUNT)
#define CC_RUN_TIMEOUT_MS 12000
#define CC_READY_TIMEOUT_MS 3000
#define CC_INNER_TIMEOUT_MS 3000
#define CC_REPORT_TIMEOUT_MS 165000
#define CC_MAX_CALIBRATION_TASKS 128
#define CC_READPROC_GID 3009

enum {
    CC_KIND_UNTRACED, CC_KIND_TRACED, CC_KIND_INIT, CC_KIND_ZYGOTE,
};

enum {
    CC_READPROC_UNKNOWN, CC_READPROC_PRESENT, CC_READPROC_MISSING,
};

enum {
    CC_STAGE_NONE = 0,
    CC_STAGE_ENVIRONMENT,
    CC_STAGE_GROUPS,
    CC_STAGE_DUMPABLE,
    CC_STAGE_SUBREAPER,
    CC_STAGE_PIPE,
    CC_STAGE_BASELINE,
    CC_STAGE_SEIZE,
    CC_STAGE_TASKS,
    CC_STAGE_TASKS_CHANGED,
    CC_STAGE_FORK_CRASH,
    CC_STAGE_EXEC,
    CC_STAGE_WAIT_INNER,
    CC_STAGE_SNAPSHOT,
    CC_STAGE_REAP,
};

typedef struct {
    int count;
    pid_t tids[CC_MAX_CALIBRATION_TASKS];
} CcTasks;

typedef struct {
    int32_t target;
    int32_t crash_pid;
    int32_t inner_pid;
    int32_t crash_status;
    int32_t inner_status;
    int64_t delta;
    int32_t stage;
    int32_t err;
} CcRun;

typedef struct {
    int32_t coordinator_pid;
    int32_t run_count;
    int32_t fatal_stage;
    int32_t fatal_err;
    int32_t device_api;
    int32_t argc_mode;
    int32_t readproc;
    int32_t calibration_threads;
    int32_t calibration_confirmed;
    CcRun calibration;
    CcRun runs[CC_MAX_RUNS];
} CcReport;

const char *cc_crash_dump_path(int device_api);
int cc_read_tasks(pid_t pid, CcTasks *tasks);
int cc_read_message(int fd, void *buffer, size_t size, int timeout_ms);
pid_t cc_wait_timeout(pid_t pid, int *status, int timeout_ms);
int cc_run_one(pid_t target, pid_t untraced_pid, pid_t traced_pid,
               const char *crash_dump, int argc_mode, pid_t parent_ppid, CcRun *run);
void cc_collect(int device_api, pid_t zygote_pid, CcReport *report);

#ifdef __cplusplus
}
#endif
