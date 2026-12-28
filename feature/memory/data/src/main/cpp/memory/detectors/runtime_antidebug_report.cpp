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

#include "memory/detectors/runtime_antidebug_monitor.h"
#include "memory/common/native_copy.h"
#include "memory/detectors/runtime_antidebug_state.h"

#include <string>
#include <utility>
#include <vector>

namespace duckdetector::memory {
namespace {

Finding observation(const char* label, std::string detail, FindingSeverity severity,
                    copy::CopyText labelCopy, copy::CopyText detailCopy,
                    FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {.section = "RUNTIME", .category = "ANTIDEBUG_MONITOR", .label = label,
            .detail = std::move(detail), .severity = severity, .coverage = coverage,
            .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)};
}
}  // namespace

std::vector<Finding> inspect_runtime_antidebug_monitor() {
    const auto m = collect_runtime_antidebug_state();
    const bool initialized = m.initialized;
    if (!m.armed) {
        return {observation("Continuous AntiDebug unavailable",
            "Monitor worker could not be started; no negative result inferred.",
            FindingSeverity::kLow, copy::AntidebugMonitorUnavailable(),
            copy::AntidebugDetailMonitorUnavailable(), FindingCoverage::kIncomplete)};
    }
    std::vector<Finding> findings{observation("Continuous AntiDebug monitor",
        std::string("Periodic TracerPid (1s), build checksum (1s), backing ELF (5s), disposable-child hardware ") +
        "GET/SETREGSET (1s); inotify armed=" + std::to_string(m.inotify_armed) +
        "; watches added=" + std::to_string(m.watch_count) +
        "; watch invalidations=" + std::to_string(m.invalidated_watches) +
        "; historical thread-watch errors=" + std::to_string(m.historical_watch_errors) +
        "; tracer sample state=" + std::to_string(m.tracer_sample_status) +
        "; self-text state=" + std::to_string(m.executable_status) +
        "; libart-text state=" + std::to_string(m.libart_status) +
        "; build checksum state=" + std::to_string(m.checksum_status) +
        "; child-HW state=" + std::to_string(m.hardware_status) +
        "; initialized this snapshot=" + std::to_string(initialized) +
        "; watch setup dumpable=" + std::to_string(m.setup_dumpable) +
        "; dumpability restore errno=" + std::to_string(m.dumpability_restore_error) +
        ". Watch registration may briefly enable dumpability and restores the incoming state; no parent-process register writes.",
        FindingSeverity::kLow, copy::AntidebugMonitor(),
        copy::AntidebugDetailMonitor(
            std::to_string(m.inotify_armed), std::to_string(m.watch_count),
            std::to_string(m.invalidated_watches), std::to_string(m.historical_watch_errors),
            std::to_string(m.tracer_sample_status), std::to_string(m.executable_status),
            std::to_string(m.libart_status), std::to_string(m.checksum_status),
            std::to_string(m.hardware_status), std::to_string(initialized),
            std::to_string(m.setup_dumpable), std::to_string(m.dumpability_restore_error)))};
    if (!m.inotify_armed || m.unavailable_thread_watches > 0 || m.overflow_events > 0 || m.dumpability_restore_error != 0) {
        findings.push_back(observation("Continuous AntiDebug coverage incomplete",
            "inotify errno=" + std::to_string(m.error) +
            ", thread-watch errors=" + std::to_string(m.unavailable_thread_watches) +
            ", overflow events=" + std::to_string(m.overflow_events) +
            ", dumpability restore errno=" + std::to_string(m.dumpability_restore_error) +
            ". Incomplete coverage never means clean.", FindingSeverity::kMedium,
            copy::AntidebugMonitorCoverageIncomplete(),
            copy::AntidebugDetailMonitorCoverageIncomplete(
                std::to_string(m.error), std::to_string(m.unavailable_thread_watches),
                std::to_string(m.overflow_events), std::to_string(m.dumpability_restore_error)),
            FindingCoverage::kIncomplete));
    }
    if (m.tracer_sample_status <= 0 || m.executable_status == 0 || m.hardware_status == 0) {
        findings.push_back(observation("Continuous AntiDebug samples pending or incomplete",
            "TracerPid, self-text or hardware verification has not completed an applicable sample.",
            FindingSeverity::kLow, copy::AntidebugMonitorSamplesIncomplete(),
            copy::AntidebugDetailMonitorSamplesIncomplete(), FindingCoverage::kIncomplete));
    }
    if (m.executable_status == 2) {
        findings.push_back(observation("Continuous own executable text modified",
            "Periodic verification found executable bytes differing from their stable backing ELF.",
            FindingSeverity::kHigh, copy::AntidebugSelfTextModified(),
            copy::AntidebugDetailSelfTextModified()));
    } else if (m.executable_status < 0) {
        findings.push_back(observation("Continuous self-text unavailable",
            "Periodic executable-text comparison could not be verified.", FindingSeverity::kLow,
            copy::AntidebugSelfTextUnavailable(), copy::AntidebugDetailSelfTextUnavailable(),
            FindingCoverage::kIncomplete));
    }
    if (m.checksum_status == 2) {
        findings.push_back(observation("Continuous build text checksum differs",
            "Executable section bytes differ from the independent build-time CRC32.",
            FindingSeverity::kHigh, copy::AntidebugBuildChecksumDiffers(),
            copy::AntidebugDetailBuildChecksumDiffers()));
    } else if (m.checksum_status != 1) {
        findings.push_back(observation("Continuous build text checksum unavailable",
            "The build-time executable checksum could not be verified.",
            FindingSeverity::kLow, copy::AntidebugBuildChecksumUnavailable(),
            copy::AntidebugDetailBuildChecksumUnavailable(), FindingCoverage::kIncomplete));
    }
    if (m.hardware_status == 2) {
        findings.push_back(observation("Continuous hardware breakpoint anomaly",
            "Disposable child's GETREGSET/SETREGSET checks found original NativeTest-style evidence.",
            FindingSeverity::kHigh, copy::AntidebugHardwareBreakpointAnomaly(),
            copy::AntidebugDetailHardwareBreakpointAnomaly()));
    } else if (m.hardware_status < 0) {
        findings.push_back(observation("Continuous hardware breakpoint unavailable",
            "Applicable periodic disposable-child hardware regset verification did not complete.",
            FindingSeverity::kLow, copy::AntidebugHardwareBreakpointUnavailable(),
            copy::AntidebugDetailHardwareBreakpointUnavailable(), FindingCoverage::kIncomplete));
    }
    if (const auto hits = m.access_count; hits > 0) {
        findings.push_back(observation("Observed proc mem access",
            "Inotify IN_ACCESS events since first scan=" + std::to_string(hits) +
            ". Events have no accessor identity and do not establish unauthorized tracing.",
            FindingSeverity::kHigh, copy::AntidebugObservedProcMemAccess(),
            copy::AntidebugDetailObservedProcMemAccess(std::to_string(hits))));
    }
    if (const auto tracer = m.tracer; tracer > 0) {
        findings.push_back(observation("Continuous thread TracerPid",
            "A task reported nonzero TracerPid=" + std::to_string(tracer) +
            ". Recheck live task status before attributing the tracer.",
            FindingSeverity::kHigh, copy::AntidebugThreadTracerPid(),
            copy::AntidebugDetailThreadTracerPid(std::to_string(tracer))));
    }
    return findings;
}
}  // namespace duckdetector::memory
