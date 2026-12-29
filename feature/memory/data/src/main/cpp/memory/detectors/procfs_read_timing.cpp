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
#include "memory/common/native_copy.h"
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
Finding observation(const char* label, std::string detail, FindingSeverity severity,
                    copy::CopyText labelCopy, copy::CopyText detailCopy,
                    FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {.section = "MAPS", .category = "PROCFS_READ_TIMING", .label = label,
            .detail = std::move(detail), .severity = severity, .coverage = coverage,
            .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)};
}

#if defined(__aarch64__)
constexpr size_t kBatch = 64;
constexpr size_t kWarmupPairs = 48;
constexpr size_t kPairs = 192;
constexpr int64_t kBudgetNs = 250'000'000;
// Empirical arm64 cutoff, not an Android timing guarantee (see EVIDENCE.md).
// This compares the in-state paired median, not a privileged ON/OFF net increment.
constexpr double kThresholdNs = 800.0;

enum class Stage {
    kReadWorkerCpuAffinity,
    kNoAllowedCpu,
    kPinSamplingWorker,
    kVerifyWorkerCpuAffinity,
    kWorkerCpuAffinityChanged,
    kOpenSelfMaps,
    kOpenSelfStatusControl,
    kReadSamplingClock,
    kSamplingTimeBudgetExceeded,
    kReadSamplingCpu,
    kZeroLengthReadOrClockFailed,
    kSamplingCpuChanged,
    kVerifyFinalWorkerCpuAffinity,
};

const char* stage_text(Stage stage) {
    switch (stage) {
        case Stage::kReadWorkerCpuAffinity: return "Read worker CPU affinity";
        case Stage::kNoAllowedCpu: return "No allowed CPU";
        case Stage::kPinSamplingWorker: return "Pin sampling worker";
        case Stage::kVerifyWorkerCpuAffinity: return "Verify worker CPU affinity";
        case Stage::kWorkerCpuAffinityChanged: return "Worker CPU affinity changed";
        case Stage::kOpenSelfMaps: return "Open self maps";
        case Stage::kOpenSelfStatusControl: return "Open self status control";
        case Stage::kReadSamplingClock: return "Read sampling clock";
        case Stage::kSamplingTimeBudgetExceeded: return "Sampling time budget exceeded";
        case Stage::kReadSamplingCpu: return "Read sampling CPU";
        case Stage::kZeroLengthReadOrClockFailed: return "Zero-length read or clock failed";
        case Stage::kSamplingCpuChanged: return "Sampling CPU changed";
        case Stage::kVerifyFinalWorkerCpuAffinity: return "Verify final worker CPU affinity";
    }
    return "";
}

copy::CopyText stage_copy(Stage stage) {
    switch (stage) {
        case Stage::kReadWorkerCpuAffinity: return copy::ProcfsStageReadWorkerCpuAffinity();
        case Stage::kNoAllowedCpu: return copy::ProcfsStageNoAllowedCpu();
        case Stage::kPinSamplingWorker: return copy::ProcfsStagePinSamplingWorker();
        case Stage::kVerifyWorkerCpuAffinity: return copy::ProcfsStageVerifyWorkerCpuAffinity();
        case Stage::kWorkerCpuAffinityChanged: return copy::ProcfsStageWorkerCpuAffinityChanged();
        case Stage::kOpenSelfMaps: return copy::ProcfsStageOpenSelfMaps();
        case Stage::kOpenSelfStatusControl: return copy::ProcfsStageOpenSelfStatusControl();
        case Stage::kReadSamplingClock: return copy::ProcfsStageReadSamplingClock();
        case Stage::kSamplingTimeBudgetExceeded: return copy::ProcfsStageSamplingTimeBudgetExceeded();
        case Stage::kReadSamplingCpu: return copy::ProcfsStageReadSamplingCpu();
        case Stage::kZeroLengthReadOrClockFailed: return copy::ProcfsStageZeroLengthReadOrClockFailed();
        case Stage::kSamplingCpuChanged: return copy::ProcfsStageSamplingCpuChanged();
        case Stage::kVerifyFinalWorkerCpuAffinity: return copy::ProcfsStageVerifyFinalWorkerCpuAffinity();
    }
    return {};
}

Finding unavailable(Stage stage, int error) {
    return observation("Procfs read timing unavailable",
        std::string(stage_text(stage)) + "; errno=" + std::to_string(error),
        FindingSeverity::kLow, copy::ProcfsTimingUnavailable(),
        copy::ProcfsTimingDetailUnavailable(stage_copy(stage), error),
        FindingCoverage::kIncomplete);
}

std::string fixed_two(double value) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(2) << value;
    return out.str();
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
        return unavailable(Stage::kReadWorkerCpuAffinity, errno);
    int cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed)) ++cpu;
    if (cpu == CPU_SETSIZE) return unavailable(Stage::kNoAllowedCpu, ENODEV);
    CPU_SET(cpu, &chosen);
    if (sched_setaffinity(0, sizeof(chosen), &chosen) != 0)
        return unavailable(Stage::kPinSamplingWorker, errno);
    if (sched_getaffinity(0, sizeof(actual), &actual) != 0)
        return unavailable(Stage::kVerifyWorkerCpuAffinity, errno);
    if (!CPU_EQUAL(&chosen, &actual)) return unavailable(Stage::kWorkerCpuAffinityChanged, EAGAIN);

    ScopedFd maps(open("/proc/self/maps", O_RDONLY | O_CLOEXEC));
    if (!maps.valid()) return unavailable(Stage::kOpenSelfMaps, errno);
    ScopedFd status(open("/proc/self/status", O_RDONLY | O_CLOEXEC));
    if (!status.valid()) return unavailable(Stage::kOpenSelfStatusControl, errno);

    int64_t started{}, current{};
    if (!now_ns(started)) return unavailable(Stage::kReadSamplingClock, errno);
    std::array<double, kPairs> differences{};
    for (size_t pair = 0; pair < kWarmupPairs + kPairs; ++pair) {
        if (!now_ns(current)) return unavailable(Stage::kReadSamplingClock, errno);
        if (current < started || current - started >= kBudgetNs)
            return unavailable(Stage::kSamplingTimeBudgetExceeded, ETIMEDOUT);
        const int before = sched_getcpu();
        if (before < 0) return unavailable(Stage::kReadSamplingCpu, errno);
        int64_t maps_ns{}, status_ns{};
        const bool ok = pair % 2 == 0
            ? measure(maps.get(), maps_ns) && measure(status.get(), status_ns)
            : measure(status.get(), status_ns) && measure(maps.get(), maps_ns);
        if (!ok) return unavailable(Stage::kZeroLengthReadOrClockFailed, errno);
        const int after = sched_getcpu();
        if (after < 0) return unavailable(Stage::kReadSamplingCpu, errno);
        if (before != cpu || after != cpu)
            return unavailable(Stage::kSamplingCpuChanged, EAGAIN);
        if (pair >= kWarmupPairs)
            differences[pair - kWarmupPairs] = static_cast<double>(maps_ns - status_ns) / kBatch;
    }
    if (!now_ns(current)) return unavailable(Stage::kReadSamplingClock, errno);
    if (current < started || current - started >= kBudgetNs)
        return unavailable(Stage::kSamplingTimeBudgetExceeded, ETIMEDOUT);
    if (sched_getaffinity(0, sizeof(actual), &actual) != 0)
        return unavailable(Stage::kVerifyFinalWorkerCpuAffinity, errno);
    if (!CPU_EQUAL(&chosen, &actual)) return unavailable(Stage::kWorkerCpuAffinityChanged, EAGAIN);

    std::sort(differences.begin(), differences.end());
    const auto quantile = [&](double fraction) {
        const double index = (kPairs - 1) * fraction;
        const auto lower = static_cast<size_t>(index);
        const auto upper = std::min(lower + 1, kPairs - 1);
        return differences[lower] + (differences[upper] - differences[lower]) * (index - lower);
    };
    const double median = quantile(0.5);
    const bool above = median >= kThresholdNs;
    const auto uid = getuid();
    const std::string median_text = fixed_two(median);
    const std::string p10_text = fixed_two(quantile(0.1));
    const std::string p90_text = fixed_two(quantile(0.9));
    const std::string threshold_text = fixed_two(kThresholdNs);
    const std::string sampling_text = fixed_two((current - started) / 1'000'000.0);
    std::ostringstream detail;
    detail << "Paired zero-length maps/status read: median=" << median_text
           << " ns/read, p10=" << p10_text << ", p90=" << p90_text
           << "; empirical threshold=" << threshold_text << " ns/read; "
           << kPairs << " AB/BA pairs, " << kBatch << " reads/batch, CPU=" << cpu
           << ", UID=" << uid << ", sampling=" << sampling_text
           << " ms. " << (above ? "Above" : "Below")
           << " the empirical cutoff; timing alone does not identify a hiding module.";
    return observation(above ? "Procfs read timing elevated" : "Procfs read timing observed",
                       detail.str(), above ? FindingSeverity::kMedium : FindingSeverity::kLow,
                       above ? copy::ProcfsTimingElevated() : copy::ProcfsTimingObserved(),
                       copy::ProcfsTimingDetailMeasurement(
                               median_text, p10_text, p90_text, threshold_text,
                               kPairs, kBatch, cpu, uid, sampling_text,
                               above ? copy::ProcfsTimingAbove() : copy::ProcfsTimingBelow()));
}
#endif
} // namespace

std::vector<Finding> inspect_procfs_read_timing() {
#if defined(__aarch64__)
    try {
        // get() joins collection before any result is consumed or the scan returns.
        return {std::async(std::launch::async, collect).get()};
    } catch (const std::exception& error) {
        // Keep the runtime's diagnostic text in the canonical detail; the localized presentation
        // uses a fixed explanation because error.what() has no translatable contract.
        return {observation("Procfs read timing unavailable", error.what(),
                            FindingSeverity::kLow, copy::ProcfsTimingUnavailable(),
                            copy::ProcfsTimingDetailWorkerFailed(), FindingCoverage::kIncomplete)};
    }
#else
    return {observation("Procfs read timing unsupported", "The empirical timing profile covers arm64.",
                        FindingSeverity::kLow, copy::ProcfsTimingUnsupported(),
                        copy::ProcfsTimingDetailUnsupported(), FindingCoverage::kNotApplicable)};
#endif
}
} // namespace duckdetector::memory
