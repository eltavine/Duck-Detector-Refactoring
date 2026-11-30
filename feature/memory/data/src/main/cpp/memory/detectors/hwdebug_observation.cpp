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

#include "memory/detectors/hwdebug_observation.h"
#include "common/disposable_child.h"
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstddef>
#include <span>
#include <utility>
#include <cstring>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__aarch64__)
#include <asm/ptrace.h>
#include <elf.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#endif

namespace duckdetector::memory {
namespace {
std::vector<Finding> report(const char* label, std::string detail, FindingSeverity severity, FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {{"LINKER", "HWDEBUG", label, std::move(detail), severity, false, {}, coverage}};
}
#if defined(__aarch64__)
struct Sample {
    int error = 0;
    int break_count = 0;
    int watch_count = 0;
    int active = 0;
    int configured = 0;
    int set_break_error = 0;
    int set_watch_error = 0;
    int active_set_attempted = 0;
};

// Only examine the regsets of our disposable child. Do not attach to the app,
// another process, or change hardware registers. Kernel UAPI exposes 16 slots.
int inspect_regset(pid_t pid, int type, int& count, Sample& result) {
    user_hwdebug_state state{};
    iovec vec{&state, sizeof(state)};
    if (ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void*>(static_cast<uintptr_t>(type)), &vec) < 0) return errno;
    constexpr size_t head = offsetof(user_hwdebug_state, dbg_regs);
    const unsigned slots = state.dbg_info & 0xffu;
    if (vec.iov_len < head || slots > 16 || vec.iov_len < head + slots * sizeof(state.dbg_regs[0])) return EPROTO;
    count = static_cast<int>(slots);
    for (unsigned i = 0; i < slots; ++i) {
        const auto& reg = state.dbg_regs[i];
        result.active += (reg.ctrl & 1u) != 0;
        result.configured += reg.addr != 0 || reg.ctrl != 0;
    }
    return 0;
}

// NativeTest set_hw_breakpoint() actively tests whether the disposable
// traced child accepts disabled HW breakpoint/watchpoint register slots.
// The parent process and its registers are never modified.
int test_setregset(pid_t pid, int type, Sample& result) {
    user_hwdebug_state state{};
    iovec vec{&state, sizeof(state)};
    if (ptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void*>(static_cast<uintptr_t>(type)), &vec) < 0)
        return errno;
    constexpr size_t head = offsetof(user_hwdebug_state, dbg_regs);
    const unsigned slots = state.dbg_info & 0xffu;
    const unsigned count = type == NT_ARM_HW_BREAK ? 6u : 4u;
    if (slots < count || slots > 16 || vec.iov_len < head + slots * sizeof(state.dbg_regs[0]))
        return EPROTO;
    for (unsigned i = 0; i < count; ++i) {
        state.dbg_regs[i].addr = UINT64_C(0x400000) + i * 8;
        // arch_hw_breakpoint_ctrl: len=1, type=0/1, privilege=2, enabled=0
        state.dbg_regs[i].ctrl = (1u << 19) |
            (static_cast<uint32_t>(type == NT_ARM_HW_WATCH) << 27) | (2u << 29);
    }
    vec.iov_len = head + count * sizeof(state.dbg_regs[0]);
    ++result.active_set_attempted;
    if (ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void*>(static_cast<uintptr_t>(type)), &vec) < 0)
        return errno;
    return 0;
}

int collect(int fd) {
    Sample result{};
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child == 0) {
        // The supervisor's run deadline also covers an unexpectedly stopped child.
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent) _exit(2);
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) < 0) _exit(3);
        kill(getpid(), SIGSTOP);
        _exit(0);
    }
    if (child < 0) result.error = errno;
    else {
        int status{};
        pid_t waited;
        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        if (waited != child) result.error = errno ? errno : ECHILD;
        else if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) result.error = EACCES;
        else {
            result.error = inspect_regset(child, NT_ARM_HW_BREAK, result.break_count, result);
            if (!result.error) result.error = inspect_regset(child, NT_ARM_HW_WATCH, result.watch_count, result);
            if (!result.error) {
                result.set_break_error = test_setregset(child, NT_ARM_HW_BREAK, result);
                result.set_watch_error = test_setregset(child, NT_ARM_HW_WATCH, result);
            }
        }
        if (waited != child || WIFSTOPPED(status)) {
            kill(child, SIGKILL);
            do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
            if (waited != child && !result.error) result.error = errno ? errno : ECHILD;
        }
    }
    return write(fd, &result, sizeof(result)) == static_cast<ssize_t>(sizeof(result)) ? 0 : 1;
}
#endif
} // namespace

std::vector<Finding> inspect_child_hwdebug(HardwareDebugVerification* status) {
    if (status) *status = HardwareDebugVerification::kUnavailable;
#if defined(__aarch64__)
    Sample sample{};
    auto bytes = std::span(reinterpret_cast<unsigned char*>(&sample), sizeof(sample));
    const auto end = common::run_disposable_child(bytes, {std::chrono::milliseconds(500), std::chrono::milliseconds(250)}, [](int fd) { return collect(fd); });
    if (end.end != common::ChildEnd::kExited || end.exit_status || end.report_length != sizeof(sample) || sample.error) {
        return report("Child hardware debug unavailable", "ARM64 child regset observation did not complete; errno=" + std::to_string(sample.error) +
            ", child state=" + std::to_string(static_cast<int>(end.end)), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    if (sample.break_count == 0 && sample.watch_count == 0) return report("Child hardware debug unavailable", "No ARM64 debug resources reported.", FindingSeverity::kLow, FindingCoverage::kIncomplete);
    const bool original_positive = sample.configured || sample.set_break_error == ENOSPC ||
        sample.set_watch_error == ENOSPC;
    const std::string detail = "Breakpoints=" + std::to_string(sample.break_count) + "; watchpoints=" + std::to_string(sample.watch_count) +
        "; enabled=" + std::to_string(sample.active) + "; configured=" + std::to_string(sample.configured) +
        "; active SETREGSET attempts=" + std::to_string(sample.active_set_attempted) +
        "; break errno=" + std::to_string(sample.set_break_error) +
        "; watch errno=" + std::to_string(sample.set_watch_error) +
        ". All writes target a disposable traced child only.";
    if (original_positive) {
        if (status) *status = HardwareDebugVerification::kAnomaly;
        return report("NativeTest hardware breakpoint anomaly", detail, FindingSeverity::kHigh);
    }
    if (sample.set_break_error || sample.set_watch_error || sample.active_set_attempted != 2) {
        return report("Child hardware SETREGSET unavailable", detail, FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    if (status) *status = HardwareDebugVerification::kMatched;
    return report("Child hardware breakpoint active checks passed", detail, FindingSeverity::kLow);
#else
    if (status) *status = HardwareDebugVerification::kNotApplicable;
    return report("Child hardware debug unsupported ABI", "ARM64 hardware debug regsets are not applicable to this ABI.", FindingSeverity::kLow, FindingCoverage::kNotApplicable);
#endif
}
} // namespace duckdetector::memory
