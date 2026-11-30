#include "nativeroot/probes/statx_timing_probe.h"
#include "nativeroot/probes/legacy_timing_thresholds.h"
#include "common/seccomp_child.h"
#include <android/api-level.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <csignal>
#include <fcntl.h>
#include <linux/stat.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utility>

namespace duckdetector::nativeroot {
namespace {

#if defined(__NR_statx) && defined(__NR_newfstatat)
constexpr int kPairs = legacy_timing::kSyscallGroups;
constexpr char kMissingPath[] = "/NTR";

#if !defined(__aarch64__)
std::uint64_t monotonic_ns() {
    timespec value{};
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return static_cast<std::uint64_t>(value.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(value.tv_nsec);
}

#endif  // !__aarch64__
#if defined(__aarch64__)
// Match NativeTest DoKSUTimeCheck's raw ARM64 workload: ten consecutive
// svc instructions on /NTR enclosed by CNTVCT_EL0 reads, no wall-clock calls
// inside the scored batch. Keep its original syscall numbers and flags.
uint64_t original_arm64_batch(bool use_statx) {
    struct statx stx{};
    struct stat st{};
    register uint64_t x0 asm("x0") = static_cast<uint64_t>(-100);  // AT_FDCWD
    register uint64_t x1 asm("x1") = reinterpret_cast<uint64_t>(kMissingPath);
    register uint64_t x2 asm("x2") = use_statx ? AT_NO_AUTOMOUNT :
                                   reinterpret_cast<uint64_t>(&st);
    register uint64_t x3 asm("x3") = use_statx ? STATX_BASIC_STATS : 0;
    register uint64_t x4 asm("x4") = reinterpret_cast<uint64_t>(&stx);
    register uint64_t x8 asm("x8") = use_statx ? 291u : 79u;
    uint64_t begin, end;
    asm volatile(
        "mrs %0, cntvct_el0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mov x0, #-100\n\tsvc #0\n\t"
        "mrs %1, cntvct_el0\n\t"
        : "=&r"(begin), "=&r"(end), "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "cc");
    return end > begin ? end - begin : 0;
}
#endif

struct TimingSample {
    std::array<uint64_t, kPairs> statx_ns{};
    std::array<uint64_t, kPairs> fstatat_ns{};
    int first_error = 0;
    int second_error = 0;
    int valid = 0;
};

// Same grouping, path and syscall arguments as NativeTest; use monotonic
// elapsed time rather than the ARM64-specific counter. Every call must return
// ENOENT. A threshold hit is reviewable latency evidence, not a KSU identity.
TimingSample sample_child() {
    TimingSample result{};
    struct statx stx{};
    struct stat st{};
    // An unexpected syscall return code is a coverage failure, not a
    // latency positive. Perform checks outside the original timed ten-svc
    // group, preserving the measured sequence itself.
    auto supported = [&](bool use_statx) {
        errno = 0;
        const long rv = use_statx
            ? syscall(__NR_statx, AT_FDCWD, kMissingPath, AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &stx)
            : syscall(__NR_newfstatat, AT_FDCWD, kMissingPath, &st, 0);
        return std::pair<bool, int>{rv == -1 && errno == ENOENT, errno};
    };
    auto batch = [&](bool use_statx) {
#if defined(__aarch64__)
        const uint64_t ticks = original_arm64_batch(use_statx);
        return std::pair<uint64_t, int>{ticks, ticks ? ENOENT : EIO};
#else
        int err = ENOENT;
        const auto start = monotonic_ns();
        for (int i = 0; i < legacy_timing::kCallsPerGroup; ++i) {
            const long rv = use_statx
                ? syscall(__NR_statx, AT_FDCWD, kMissingPath, AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &stx)
                : syscall(__NR_newfstatat, AT_FDCWD, kMissingPath, &st, 0);
            err = rv < 0 ? errno : 0;
            if (err != ENOENT) break;
        }
        const auto end = monotonic_ns();
        return std::pair<uint64_t, int>{start && end > start ? end - start : 0, err};
#endif
    };
    const auto probe_a = supported(true);
    const auto probe_b = supported(false);
    if (!probe_a.first || !probe_b.first) {
        result.first_error = probe_a.second;
        result.second_error = probe_b.second;
        return result;
    }
    const auto warmup_a = batch(true);
    const auto warmup_b = batch(false);
    if (warmup_a.second != ENOENT || warmup_b.second != ENOENT ||
        !warmup_a.first || !warmup_b.first) {
        result.first_error = warmup_a.second;
        result.second_error = warmup_b.second;
        return result;
    }
    for (int i = 0; i < kPairs; ++i) {
        const auto first = batch((i & 1) != 0);
        const auto second = batch((i & 1) == 0);
        if (first.second != ENOENT || second.second != ENOENT || !first.first || !second.first) {
            result.first_error = first.second;
            result.second_error = second.second;
            return result;
        }
        result.statx_ns[i] = (i & 1) ? first.first : second.first;
        result.fstatat_ns[i] = (i & 1) ? second.first : first.first;
    }
    result.valid = 1;
    return result;
}

bool collect_sample(TimingSample &out, int &failure) {
    int fds[2]{-1, -1};
    if (pipe2(fds, O_CLOEXEC) != 0) { failure = errno; return false; }
    const pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        if (!common::install_seccomp_trap_exit()) _exit(3);
        const auto result = sample_child();
        const bool success = write(fds[1], &result, sizeof(result)) ==
                             static_cast<ssize_t>(sizeof(result));
        close(fds[1]);
        _exit(success ? 0 : 4);
    }
    close(fds[1]);
    if (pid < 0) { failure = errno; close(fds[0]); return false; }
    pollfd pfd{fds[0], POLLIN, 0};
    int poll_result;
    do { poll_result = poll(&pfd, 1, 350); } while (poll_result < 0 && errno == EINTR);
    if (poll_result != 1 || !(pfd.revents & POLLIN)) {
        failure = poll_result == 0 ? ETIMEDOUT : (errno ? errno : EIO);
        (void) kill(pid, SIGKILL);
        close(fds[0]);
        (void) waitpid(pid, nullptr, 0);
        return false;
    }
    const auto n = read(fds[0], &out, sizeof(out));
    close(fds[0]);
    int status{};
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 || n != static_cast<ssize_t>(sizeof(out))) {
        failure = common::seccomp_trapped(status) ? EPERM : EPROTO;
        return false;
    }
    return true;
}
#endif

} // namespace

ProbeResult run_statx_fstatat_timing_observation() {
    ProbeResult result;
#if defined(__NR_statx) && defined(__NR_newfstatat)
    if (android_get_device_api_level() < 30) {
        result.findings.push_back(Finding{
                .group = "SYSCALL", .label = "statx/fstatat latency unavailable",
                .value = "Unsupported Android", .detail = "Requires Android 11 or later.",
                .severity = Severity::kInfo});
        return result;
    }
    TimingSample sample{};
    int failure{};
    if (!collect_sample(sample, failure)) {
        result.findings.push_back(Finding{
                .group = "SYSCALL", .label = "statx/fstatat latency unavailable",
                .value = "Unavailable",
                .detail = "Child probe was refused, interrupted or timed out (errno=" +
                          std::to_string(failure) + "). No root inference.",
                .severity = Severity::kInfo});
        return result;
    }
    if (!sample.valid) {
        result.findings.push_back(Finding{
                .group = "SYSCALL", .label = "statx/fstatat latency unavailable",
                .value = "Inconclusive",
                .detail = "Invalid control or clock sample; errors=" +
                          std::to_string(sample.first_error) + "/" +
                          std::to_string(sample.second_error) + ". No root inference.",
                .severity = Severity::kInfo});
        return result;
    }
    double ratio = 0;
    const auto threshold = legacy_timing::delayed_syscall(sample.statx_ns, sample.fstatat_ns, ratio);
    if (threshold == legacy_timing::Threshold::kUnavailable) {
        result.findings.push_back({"SYSCALL", "statx/fstatat latency unavailable",
            "Inconclusive", "Invalid median ratio.", Severity::kInfo});
        return result;
    }
    const bool elevated = threshold == legacy_timing::Threshold::kMet;
    char description[256]{};
    std::snprintf(description, sizeof(description),
                  "%d interleaved groups of %d calls; fstatat/statx median ratio=%.4f; "
#if defined(__aarch64__)
                  "NativeTest ARM64 CNTVCT 10-svc workload; "
#else
                  "non-ARM64 monotonic fallback (not strict workload parity); "
#endif
                  "NativeTest cutoff >= %.1f. Timing alone cannot identify KernelSU.",
                  kPairs, legacy_timing::kCallsPerGroup, ratio, legacy_timing::kDelayedSyscallRatio);
    result.findings.push_back(Finding{
            .group = "SYSCALL", .label = "statx/fstatat timing observation",
            .value = elevated ? "Elevated ratio" : "Below threshold", .detail = description,
            // The ARM64 path reproduces the original 10-SVC CNTVCT workload.
            // The fallback uses a different clock and is not NativeTest parity.
#if defined(__aarch64__)
            .severity = elevated ? Severity::kDanger : Severity::kInfo});
#else
            .severity = elevated ? Severity::kWarning : Severity::kInfo});
#endif

#else
    result.findings.push_back(Finding{
            .group = "SYSCALL", .label = "statx/fstatat latency unavailable",
            .value = "Unsupported ABI", .detail = "Both syscall numbers are required.",
            .severity = Severity::kInfo});
#endif
    return result;
}
} // namespace duckdetector::nativeroot
