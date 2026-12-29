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
#include "memory/detectors/hwdebug_result.h"
#include "memory/common/native_copy.h"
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
std::vector<Finding> report(const char* label, std::string detail, copy::CopyText labelCopy, copy::CopyText detailCopy,
                            FindingSeverity severity, FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {Finding{.section = "LINKER", .category = "HWDEBUG", .label = label,
                    .detail = std::move(detail), .severity = severity, .coverage = coverage,
                    .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)}};
}
#if defined(__aarch64__)
using hwdebug::Sample;


// Only examine the regsets of our disposable child. Do not attach to the app,
// another process, or change its hardware registers. Kernel UAPI exposes 16 slots.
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
int test_setregset(pid_t pid, int type, Sample& result, int& post_error) {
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
        // ACK arch/arm64/include/asm/hw_breakpoint.h encode_ctrl_reg:
        // len[12:5], type[4:3], privilege[2:1], enabled[0].
        state.dbg_regs[i].ctrl = hwdebug::disabled_control(type == NT_ARM_HW_WATCH);
    }
    vec.iov_len = head + count * sizeof(state.dbg_regs[0]);
    ++result.active_set_attempted;
    const int set_error = ptrace(PTRACE_SETREGSET, pid,
        reinterpret_cast<void*>(static_cast<uintptr_t>(type)), &vec) < 0 ? errno : 0;
    // NativeTest reads back the regset after SETREGSET. Nonzero values after
    // our own writes are not evidence of pre-existing breakpoints.
    Sample post{};
    int post_count = 0;
    post_error = inspect_regset(pid, type, post_count, post);
    result.post_configured += post.configured;
    return set_error;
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
            result.get_break_error = inspect_regset(child, NT_ARM_HW_BREAK, result.break_count, result);
            result.get_watch_error = inspect_regset(child, NT_ARM_HW_WATCH, result.watch_count, result);
            // Independent arms: a denied or unsupported regset does not skip the other.
            if (!result.get_break_error)
                result.set_break_error = test_setregset(child, NT_ARM_HW_BREAK, result, result.post_break_error);
            if (!result.get_watch_error)
                result.set_watch_error = test_setregset(child, NT_ARM_HW_WATCH, result, result.post_watch_error);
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
    const auto outcome = hwdebug::classify(sample, end.report_length == sizeof(sample),
        end.end == common::ChildEnd::kExited && end.exit_status == 0);
    if (outcome == hwdebug::Outcome::kUnavailable) {
        return report("Child hardware debug unavailable", "ARM64 child regset observation did not complete; errno=" + std::to_string(sample.error) +
            ", child state=" + std::to_string(static_cast<int>(end.end)),
            copy::HwdebugChildUnavailable(),
            copy::HwdebugDetailObservationUnavailable(std::to_string(sample.error), std::to_string(static_cast<int>(end.end))),
            FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    const std::string detail = "Breakpoints=" + std::to_string(sample.break_count) + "; watchpoints=" + std::to_string(sample.watch_count) +
        "; enabled=" + std::to_string(sample.active) + "; configured=" + std::to_string(sample.configured) +
        "; active SETREGSET attempts=" + std::to_string(sample.active_set_attempted) +
        "; break errno=" + std::to_string(sample.set_break_error) +
        "; watch errno=" + std::to_string(sample.set_watch_error) +
        "; initial GET errno=" + std::to_string(sample.get_break_error) + "/" + std::to_string(sample.get_watch_error) +
        "; post GET errno=" + std::to_string(sample.post_break_error) + "/" + std::to_string(sample.post_watch_error) +
        "; post configured=" + std::to_string(sample.post_configured) +
        "; child errno=" + std::to_string(sample.error) +
        ". All writes target a disposable traced child only.";
    const auto statsCopy = [&sample] {
        return copy::HwdebugDetailStats(
            std::to_string(sample.break_count), std::to_string(sample.watch_count),
            std::to_string(sample.active), std::to_string(sample.configured),
            std::to_string(sample.active_set_attempted), std::to_string(sample.set_break_error),
            std::to_string(sample.set_watch_error), std::to_string(sample.get_break_error),
            std::to_string(sample.get_watch_error), std::to_string(sample.post_break_error),
            std::to_string(sample.post_watch_error), std::to_string(sample.post_configured),
            std::to_string(sample.error));
    };
    if (outcome == hwdebug::Outcome::kAnomaly) {
        if (status) *status = HardwareDebugVerification::kAnomaly;
        return report("NativeTest hardware breakpoint anomaly", detail,
            copy::HwdebugNativetestAnomaly(), statsCopy(), FindingSeverity::kHigh);
    }
    if (outcome == hwdebug::Outcome::kInitialUnavailable) {
        return report("Child hardware debug unavailable", detail,
            copy::HwdebugChildUnavailable(), statsCopy(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    if (outcome == hwdebug::Outcome::kNotApplicable) {
        if (status) *status = HardwareDebugVerification::kNotApplicable;
        return report("Child hardware debug unsupported regsets", detail,
            copy::HwdebugUnsupportedRegsets(), statsCopy(), FindingSeverity::kLow, FindingCoverage::kNotApplicable);
    }
    if (outcome == hwdebug::Outcome::kSetUnavailable) {
        return report("Child hardware SETREGSET unavailable", detail,
            copy::HwdebugSetregsetUnavailable(), statsCopy(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    if (status) *status = HardwareDebugVerification::kMatched;
    return report("Child hardware breakpoint active checks passed", detail,
        copy::HwdebugActiveChecksPassed(), statsCopy(), FindingSeverity::kLow);
#else
    if (status) *status = HardwareDebugVerification::kNotApplicable;
    return report("Child hardware debug unsupported ABI", "ARM64 hardware debug regsets are not applicable to this ABI.",
        copy::HwdebugUnsupportedAbi(), copy::HwdebugDetailUnsupportedAbi(),
        FindingSeverity::kLow, FindingCoverage::kNotApplicable);
#endif
}
} // namespace duckdetector::memory
