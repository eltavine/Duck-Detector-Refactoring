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

#include "zygisk/probes/init_tracer/runner.h"
#include "zygisk/probes/init_tracer/measure.h"
#include "zygisk/probes/init_tracer/targets.h"

#if defined(__linux__)

#include <cerrno>
#include <fstream>
#include <string>
#include <unistd.h>

namespace duckdetector::zygisk::init_tracer {

    namespace {

        constexpr int kCalibrationThreads = 16;

#if defined(__LP64__)
        constexpr const char *kCrashDumpName = "crash_dump64";
        constexpr const char *kCrashDumpPaths[] = {
                "/apex/com.android.runtime/bin/crash_dump64",
                "/system/bin/crash_dump64",
        };
#else
        constexpr const char *kCrashDumpName = "crash_dump32";
        constexpr const char *kCrashDumpPaths[] = {
                "/apex/com.android.runtime/bin/crash_dump32",
                "/system/bin/crash_dump32",
        };
#endif

        bool proc_has_hidepid_restriction() {
            std::ifstream mountinfo("/proc/self/mountinfo");
            if (!mountinfo.is_open()) {
                return false;
            }
            std::string line;
            while (std::getline(mountinfo, line)) {
                const size_t sep = line.find(" - ");
                if (sep == std::string::npos) {
                    continue;
                }
                if (line.find(" /proc ") == std::string::npos) {
                    continue;
                }
                const std::string tail = line.substr(sep + 3);
                if (tail.rfind("proc ", 0) != 0) {
                    continue;
                }
                if (tail.find("hidepid=invisible") != std::string::npos ||
                    tail.find("hidepid=2") != std::string::npos ||
                    tail.find("hidepid=noaccess") != std::string::npos ||
                    tail.find("hidepid=1") != std::string::npos ||
                    tail.find("hidepid=ptraceable") != std::string::npos ||
                    tail.find("hidepid=4") != std::string::npos) {
                    return true;
                }
            }
            return false;
        }

        InitTracerObservation make_proc_hidden_observation(const char *target_desc) {
            InitTracerObservation obs;
            obs.state = InitTracerState::kPermissionDenied;
            if (proc_has_hidepid_restriction()) {
                obs.detail = std::string("crash_dump could not enumerate ") + target_desc +
                             " (inner_syscr=0); /proc is mounted with hidepid restriction and "
                             "this process does not hold AID_READPROC (gid 3009).";
            } else {
                obs.detail = std::string("crash_dump exited before reading ") + target_desc +
                             " status (inner_syscr=0), indicating procfs task visibility was denied.";
            }
            return obs;
        }

        const char *resolve_crash_dump_path(int *last_errno) {
            for (const char *candidate : kCrashDumpPaths) {
                if (access(candidate, X_OK) == 0) {
                    return candidate;
                }
                if (last_errno != nullptr) {
                    *last_errno = errno;
                }
            }
            return nullptr;
        }

        InitTracerObservation map_measure_failure(
                const char *phase,
                const MeasureResult &res
        ) {
            InitTracerObservation obs;
            switch (res.code) {
                case MeasureCode::kProcIoDenied:
                case MeasureCode::kExecDenied:
                    obs.state = InitTracerState::kPermissionDenied;
                    obs.detail = std::string(phase) +
                                 " was denied by platform or SELinux policy.";
                    return obs;
                case MeasureCode::kProcIoUnavailable:
                case MeasureCode::kSubreaperFailed:
                case MeasureCode::kInnerMissing:
                case MeasureCode::kUnexpectedCrashExit:
                case MeasureCode::kUnexpectedInnerExit:
                    obs.state = InitTracerState::kUnsupported;
                    obs.detail = std::string(phase) +
                                 " did not match the expected AOSP crash_dump lifecycle on this device.";
                    return obs;
                case MeasureCode::kInvalidDelta:
                    obs.state = InitTracerState::kInconclusive;
                    obs.detail = std::string(phase) +
                                 " produced an inconsistent /proc/self/io syscr delta.";
                    return obs;
                default:
                    obs.state = InitTracerState::kUnavailable;
                    obs.detail = std::string(phase) +
                                 " could not complete within the probe budget.";
                    return obs;
            }
        }

    }  // namespace

    InitTracerObservation collect_init_tracer_observation() {
        InitTracerObservation obs;
        int path_errno = 0;
        const char *crash_dump_path = resolve_crash_dump_path(&path_errno);
        if (crash_dump_path == nullptr) {
            obs.state = (path_errno == EACCES || path_errno == EPERM)
                        ? InitTracerState::kPermissionDenied
                        : InitTracerState::kUnsupported;
            obs.detail = "crash_dump helper binary is not executable from this process.";
            return obs;
        }

        // 1. Untraced 1-thread baseline (non-dumpable -> EPERM, TracerPid == 0).
        TargetHandle untraced = spawn_untraced_target(1);
        if (!untraced.valid()) {
            obs.state = InitTracerState::kUnavailable;
            obs.detail = "Could not spawn untraced 1-thread calibration target.";
            return obs;
        }
        const MeasureResult untraced_res =
                measure_target_syscr(crash_dump_path, kCrashDumpName, untraced.target_pid);
        untraced.close_and_reap();
        if (untraced_res.code != MeasureCode::kOk) {
            return map_measure_failure("Untraced baseline measurement", untraced_res);
        }
        if (untraced_res.inner_syscr == 0) {
            return make_proc_hidden_observation("non-dumpable /proc/<pid>/task");
        }

        // 2. Multi-thread calibration target (16 threads, non-dumpable -> EPERM, TracerPid == 0).
        TargetHandle calibration = spawn_untraced_target(kCalibrationThreads);
        if (!calibration.valid()) {
            obs.state = InitTracerState::kUnavailable;
            obs.detail = "Could not spawn multi-thread calibration target.";
            return obs;
        }
        const MeasureResult cal_res =
                measure_target_syscr(crash_dump_path, kCrashDumpName, calibration.target_pid);
        calibration.close_and_reap();
        if (cal_res.code != MeasureCode::kOk) {
            return map_measure_failure("Multi-thread calibration measurement", cal_res);
        }
        if (cal_res.inner_syscr == 0) {
            return make_proc_hidden_observation("calibration /proc/<pid>/task");
        }

        // 3. Two independent rounds of (traced 1-thread control + PID 1).
        TargetHandle traced = spawn_traced_target();
        if (!traced.valid()) {
            obs.state = (traced.err_no == EPERM || traced.err_no == EACCES)
                        ? InitTracerState::kPermissionDenied
                        : InitTracerState::kUnavailable;
            obs.detail = "Could not establish same-domain PTRACE_TRACEME baseline target.";
            return obs;
        }
        const MeasureResult traced_r1 =
                measure_target_syscr(crash_dump_path, kCrashDumpName, traced.target_pid);
        if (traced_r1.code != MeasureCode::kOk) {
            traced.close_and_reap();
            return map_measure_failure("Traced baseline round 1", traced_r1);
        }
        const MeasureResult init_r1 = measure_target_syscr(crash_dump_path, kCrashDumpName, 1);
        if (init_r1.code != MeasureCode::kOk) {
            traced.close_and_reap();
            return map_measure_failure("PID 1 measurement round 1", init_r1);
        }
        if (init_r1.inner_syscr == 0) {
            traced.close_and_reap();
            return make_proc_hidden_observation("/proc/1/task");
        }
        const MeasureResult traced_r2 =
                measure_target_syscr(crash_dump_path, kCrashDumpName, traced.target_pid);
        traced.close_and_reap();
        if (traced_r2.code != MeasureCode::kOk) {
            return map_measure_failure("Traced baseline round 2", traced_r2);
        }
        const MeasureResult init_r2 = measure_target_syscr(crash_dump_path, kCrashDumpName, 1);
        if (init_r2.code != MeasureCode::kOk) {
            return map_measure_failure("PID 1 measurement round 2", init_r2);
        }
        if (init_r2.inner_syscr == 0) {
            return make_proc_hidden_observation("/proc/1/task");
        }

        CalibrationInputs inputs;
        inputs.self_read_overhead = untraced_res.self_read_overhead;
        inputs.untraced_baseline_syscr = untraced_res.inner_syscr;
        inputs.traced_round1_syscr = traced_r1.inner_syscr;
        inputs.traced_round2_syscr = traced_r2.inner_syscr;
        inputs.calibration_threads = kCalibrationThreads;
        inputs.calibration_syscr = cal_res.inner_syscr;
        inputs.init_round1_syscr = init_r1.inner_syscr;
        inputs.init_round2_syscr = init_r2.inner_syscr;
        return solve_init_tracer(inputs);
    }

}  // namespace duckdetector::zygisk::init_tracer

#else

namespace duckdetector::zygisk::init_tracer {

    InitTracerObservation collect_init_tracer_observation() {
        InitTracerObservation obs;
        obs.state = InitTracerState::kUnsupported;
        obs.detail = "PID 1 ptrace side-channel is supported only on Android/Linux.";
        return obs;
    }

}  // namespace duckdetector::zygisk::init_tracer

#endif
