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

#include <jni.h>
#include <android/api-level.h>
#include <string>
#include <cstring>
#include "common/payload_codec.h"
#include "ptrace_io.h"

static const char *stage_text(int stage) {
    switch (stage) {
        case CC_STAGE_ENVIRONMENT:
            return "readproc group or zygote parent unavailable";
        case CC_STAGE_GROUPS:
            return "getgroups";
        case CC_STAGE_DUMPABLE:
            return "PR_SET_DUMPABLE";
        case CC_STAGE_SUBREAPER:
            return "PR_SET_CHILD_SUBREAPER";
        case CC_STAGE_PIPE:
            return "pipe2";
        case CC_STAGE_BASELINE:
            return "baseline child";
        case CC_STAGE_SEIZE:
            return "PTRACE_SEIZE control";
        case CC_STAGE_TASKS:
            return "read untraced calibration threads";
        case CC_STAGE_TASKS_CHANGED:
            return "calibration threads or read count changed";
        case CC_STAGE_FORK_CRASH:
            return "fork crash_dump";
        case CC_STAGE_EXEC:
            return "exec crash_dump";
        case CC_STAGE_WAIT_INNER:
            return "reap inner crash_dump";
        case CC_STAGE_SNAPSHOT:
            return "read /proc/self/io";
        case CC_STAGE_REAP:
            return "waitpid";
        default:
            return "unknown";
    }
}

namespace {
    void append(std::string &out, const std::string &key, const std::string &value) {
        out += key + "=" + duckdetector::common::escape_payload_value(value) + "\n";
    }

    void append_run(std::string &out, const std::string &key, const CcRun &run) {
        // An incomplete sample has no read count, including runs never started
        const bool complete = run.inner_pid > 0 && run.stage == CC_STAGE_NONE;
        append(out, key, std::to_string(complete ? run.delta - 1 : -1));
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_zygisk_data_native_SystemPtraceNativeBridge_nativeCollectSnapshot(
        JNIEnv *env, jobject, jint zygote_pid) {
    static_assert(sizeof(CcReport) <= 4096, "Report must fit within PIPE_BUF");
    CcReport report;
    cc_collect(android_get_device_api_level(), zygote_pid, &report);
    std::string payload;
    append(payload, "API", std::to_string(report.device_api));
    append(payload, "ZYGOTE_PID", std::to_string(zygote_pid));
    append(payload, "READPROC", std::to_string(report.readproc));
    append(payload, "CALIBRATION_THREADS", std::to_string(report.calibration_threads));
    append_run(payload, "CALIBRATION", report.calibration);
    const char *keys[] = {"BASE", "TRACED", "INIT", "ZYGOTE"};
    for (int kind = 0; kind < CC_KIND_COUNT; ++kind) {
        for (int round = 0; round < CC_ROUNDS; ++round) {
            append_run(payload, std::string(keys[kind]) + std::to_string(round),
                       report.runs[kind * CC_ROUNDS + round]);
        }
    }
    append(payload, "CALIBRATION_OK", report.calibration_confirmed ? "1" : "0");
    std::string error;
    if (report.fatal_stage != CC_STAGE_NONE) {
        error = std::string(stage_text(report.fatal_stage)) + ": " +
                strerror(report.fatal_err) + " (errno " + std::to_string(report.fatal_err) + ")";
    }
    append(payload, "ERROR", error);
    return env->NewStringUTF(payload.c_str());
}
