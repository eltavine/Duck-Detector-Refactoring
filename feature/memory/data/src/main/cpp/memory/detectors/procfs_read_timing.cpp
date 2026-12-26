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

#include "memory/detectors/procfs_read_timing.h"
#include "memory/common/page_access.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <future>
#include <iomanip>
#include <sched.h>
#include <sstream>
#include <time.h>
#include <utility>

namespace duckdetector::memory {
namespace {
Finding observation(const char* label, std::string detail,
                    FindingSeverity severity = FindingSeverity::kLow,
                    FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {"MAPS", "PROCFS_READ_TIMING", label, std::move(detail), severity, false, {}, coverage};
}

#if defined(__aarch64__)
constexpr size_t kBatch = 64;
constexpr size_t kWarmupPairs = 48;
constexpr size_t kPairs = 192;
constexpr int64_t kBudgetNs = 250'000'000;
// Empirical arm64 cutoff, not an Android timing guarantee (see EVIDENCE.md).
// This compares the in-state paired median, not a privileged ON/OFF net increment.
constexpr double kThresholdNs = 800.0;

Finding unavailable(const char* stage, int error) {
    return observation("Procfs read timing unavailable",
        std::string(stage) + "; errno=" + std::to_string(error),
        FindingSeverity::kLow, FindingCoverage::kIncomplete);
}

bool now_ns(int64_t& value) {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return false;
    value = static_cast<int64_t>(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
    return true;
}

bool measure(int fd, int64_t& elapsed) {
    char byte{};
    int64_t start{}, end{};
    if (!now_ns(start)) return false;
    // ACK seq_read_iter returns before seq locking or VMA iteration for count=0.
    // Keep return-value checks in both arms; retries would change the timed work.
    for (size_t i = 0; i < kBatch; ++i) {
        const auto count = read(fd, &byte, 0);
        if (count != 0) {
            if (count > 0) errno = EIO;
            return false;
        }
    }
    if (!now_ns(end)) return false;
    if (end <= start) { errno = EIO; return false; }
    elapsed = end - start;
    return true;
}

Finding collect() {
    // The worker exits after collection, so affinity never changes a caller or pool thread.
    cpu_set_t allowed{}, chosen{}, actual{};
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
        return unavailable("Read worker CPU affinity", errno);
    int cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed)) ++cpu;
    if (cpu == CPU_SETSIZE) return unavailable("No allowed CPU", ENODEV);
    CPU_SET(cpu, &chosen);
    if (sched_setaffinity(0, sizeof(chosen), &chosen) != 0)
        return unavailable("Pin sampling worker", errno);
    if (sched_getaffinity(0, sizeof(actual), &actual) != 0)
        return unavailable("Verify worker CPU affinity", errno);
    if (!CPU_EQUAL(&chosen, &actual)) return unavailable("Worker CPU affinity changed", EAGAIN);

    ScopedFd maps(open("/proc/self/maps", O_RDONLY | O_CLOEXEC));
    if (!maps.valid()) return unavailable("Open self maps", errno);
    ScopedFd status(open("/proc/self/status", O_RDONLY | O_CLOEXEC));
    if (!status.valid()) return unavailable("Open self status control", errno);

    int64_t started{}, current{};
    if (!now_ns(started)) return unavailable("Read sampling clock", errno);
    std::array<double, kPairs> differences{};
    for (size_t pair = 0; pair < kWarmupPairs + kPairs; ++pair) {
        if (!now_ns(current)) return unavailable("Read sampling clock", errno);
        if (current < started || current - started >= kBudgetNs)
            return unavailable("Sampling time budget exceeded", ETIMEDOUT);
        const int before = sched_getcpu();
        if (before < 0) return unavailable("Read sampling CPU", errno);
        int64_t maps_ns{}, status_ns{};
        const bool ok = pair % 2 == 0
            ? measure(maps.get(), maps_ns) && measure(status.get(), status_ns)
            : measure(status.get(), status_ns) && measure(maps.get(), maps_ns);
        if (!ok) return unavailable("Zero-length read or clock failed", errno);
        const int after = sched_getcpu();
        if (after < 0) return unavailable("Read sampling CPU", errno);
        if (before != cpu || after != cpu)
            return unavailable("Sampling CPU changed", EAGAIN);
        if (pair >= kWarmupPairs)
            differences[pair - kWarmupPairs] = static_cast<double>(maps_ns - status_ns) / kBatch;
    }
    if (!now_ns(current)) return unavailable("Read sampling clock", errno);
    if (current < started || current - started >= kBudgetNs)
        return unavailable("Sampling time budget exceeded", ETIMEDOUT);
    if (sched_getaffinity(0, sizeof(actual), &actual) != 0)
        return unavailable("Verify final worker CPU affinity", errno);
    if (!CPU_EQUAL(&chosen, &actual)) return unavailable("Worker CPU affinity changed", EAGAIN);

    std::sort(differences.begin(), differences.end());
    const auto quantile = [&](double fraction) {
        const double index = (kPairs - 1) * fraction;
        const auto lower = static_cast<size_t>(index);
        const auto upper = std::min(lower + 1, kPairs - 1);
        return differences[lower] + (differences[upper] - differences[lower]) * (index - lower);
    };
    const double median = quantile(0.5);
    std::ostringstream detail;
    detail << std::fixed << std::setprecision(2)
           << "Paired zero-length maps/status read: median=" << median
           << " ns/read, p10=" << quantile(0.1) << ", p90=" << quantile(0.9)
           << "; empirical threshold=" << kThresholdNs << " ns/read; "
           << kPairs << " AB/BA pairs, " << kBatch << " reads/batch, CPU=" << cpu
           << ", UID=" << getuid() << ", sampling=" << (current - started) / 1'000'000.0
           << " ms. " << (median >= kThresholdNs ? "Above" : "Below")
           << " the empirical cutoff; timing alone does not identify a hiding module.";
    return observation(median >= kThresholdNs ? "Procfs read timing elevated" : "Procfs read timing observed",
                       detail.str(), median >= kThresholdNs ? FindingSeverity::kMedium : FindingSeverity::kLow);
}
#endif
} // namespace

std::vector<Finding> inspect_procfs_read_timing() {
#if defined(__aarch64__)
    try {
        // get() joins collection before any result is consumed or the scan returns.
        return {std::async(std::launch::async, collect).get()};
    } catch (const std::exception& error) {
        return {observation("Procfs read timing unavailable", error.what(),
                            FindingSeverity::kLow, FindingCoverage::kIncomplete)};
    }
#else
    return {observation("Procfs read timing unsupported", "The empirical timing profile covers arm64.",
                        FindingSeverity::kLow, FindingCoverage::kNotApplicable)};
#endif
}
} // namespace duckdetector::memory
