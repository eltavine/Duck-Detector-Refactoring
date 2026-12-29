// SPDX-License-Identifier: Apache-2.0
#include "memory/detectors/maps_gap_detector.h"
#include "memory/detectors/maps_gap_probe.h"
#include "memory/common/native_copy.h"
#include "common/disposable_child.h"

#include <cerrno>
#include <memory>
#include <new>
#include <sstream>
#include <unistd.h>

namespace duckdetector::memory {
namespace {

std::string binary_flag(bool value) {
    return value ? "1" : "0";
}

std::string hex_value(std::uintptr_t value) {
    std::ostringstream out;
    out << std::hex << value;
    return out.str();
}

std::string discovered_sources(std::uint32_t sources) {
    std::string out;
    if (sources & maps_gap::kFromMmap) out += "mmap ";
    if (sources & maps_gap::kFromMincore) out += "mincore ";
    return out;
}

std::string marker_list(std::uint32_t markers) {
    std::string out;
    for (std::size_t m = 0; m < sizeof(maps_gap::kMarkers) / sizeof(maps_gap::kMarkers[0]); ++m)
        if (markers & (1U << m)) {
            out += maps_gap::kMarkers[m];
            out += ' ';
        }
    return out;
}

Finding support(std::string label, std::string detail, copy::CopyText labelCopy,
                copy::CopyText detailCopy, bool incomplete) {
    return {.section = "MAPS", .category = "MAPS_GAP", .label = std::move(label),
            .detail = std::move(detail), .severity = FindingSeverity::kLow,
            .coverage = incomplete ? FindingCoverage::kIncomplete : FindingCoverage::kUnspecified,
            .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)};
}

int collect(maps_gap::Scratch& scratch, maps_gap::Report& report, int fd) {
    maps_gap::scan(scratch, report);
    const auto* bytes = reinterpret_cast<const unsigned char*>(&report);
    std::size_t sent = 0;
    while (sent < sizeof(report)) {
        const auto n = write(fd, bytes + sent, sizeof(report) - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 1;
        sent += static_cast<std::size_t>(n);
    }
    return 0;
}

}  // namespace

std::vector<Finding> inspect_maps_gaps() {
    // Reserving a large gap in the app can starve another thread's mmap. A forked child has
    // its own VMA tree and no ART allocator threads; only inherited mappings are observed.
    auto scratch = std::unique_ptr<maps_gap::Scratch>(new (std::nothrow) maps_gap::Scratch{});
    if (!scratch) {
        return {support("Maps gap scan unavailable", "Scratch allocation failed",
                        copy::MapsGapScanUnavailable(),
                        copy::MapsGapDetailScratchAllocationFailed(), true)};
    }
    const auto page = sysconf(_SC_PAGESIZE);
    maps_gap::Report report{};
    report.page_size = page > 0 ? static_cast<std::size_t>(page) : 0;
    const auto outcome = common::run_disposable_child(
            {reinterpret_cast<unsigned char*>(&report), sizeof(report)}, {},
            [&](int fd) { return collect(*scratch, report, fd); });
    if (outcome.end != common::ChildEnd::kExited || outcome.exit_status != 0 ||
        outcome.report_length != sizeof(report) || report.count > maps_gap::kMaxCandidates) {
        return {support("Maps gap scan unavailable",
                "Child state=" + std::to_string(static_cast<int>(outcome.end)) +
                "; signal=" + std::to_string(outcome.signal) + "; errno=" +
                std::to_string(outcome.error) + "; report bytes=" +
                std::to_string(outcome.report_length), copy::MapsGapScanUnavailable(),
                copy::MapsGapDetailChildFailed(static_cast<int>(outcome.end), outcome.signal,
                                               outcome.error, outcome.report_length), true)};
    }
    const std::string start_hex = hex_value(report.bounds.start);
    const std::string end_hex = hex_value(report.bounds.end);
    std::ostringstream detail;
    detail << "Inherited address space [0x" << start_hex << ", 0x" << end_hex
           << "); page=" << report.page_size
           << "; NOREPLACE calibration=" << report.calibrated
           << "; mincore calibration=" << report.mincore_calibrated
           << "; gaps=" << report.gaps << "; probe calls=" << report.calls
           << "; NOREPLACE calls=" << report.noreplace_calls
           << "; mincore discovery pages=" << report.mincore_pages
           << "; mincore edge-only gaps=" << report.edge_only_gaps
           << "; mmap/mincore limited=" << report.mmap_limited << '/' << report.mincore_limited
           << "; confirmed=" << report.count << "; rejected=" << report.rejected
           << "; limited=" << report.limited << "; errno=" << report.error
           << "; cleanup errno=" << report.cleanup_error
           << "; elapsed us=" << report.elapsed_ns / 1000
           << ". Below 64 KiB, above the last visible mapping and MADV_DONTFORK regions are not scanned.";
    const bool incomplete = !report.calibrated || !report.mincore_calibrated || !report.maps_valid || report.error ||
                            report.cleanup_error || report.limited;
    const auto label = incomplete ? "Maps gap scan incomplete" : "Maps gap scan observed";
    const auto labelCopy = incomplete ? copy::MapsGapScanIncomplete() : copy::MapsGapScanObserved();
    std::vector<Finding> findings{support(label, detail.str(), labelCopy,
            copy::MapsGapDetailScan(start_hex, end_hex, report.page_size,
                    binary_flag(report.calibrated), binary_flag(report.mincore_calibrated),
                    report.gaps, report.calls, report.noreplace_calls, report.mincore_pages,
                    report.edge_only_gaps, binary_flag(report.mmap_limited),
                    binary_flag(report.mincore_limited), report.count, report.rejected,
                    binary_flag(report.limited), report.error, report.cleanup_error,
                    report.elapsed_ns / 1000), incomplete)};
    for (std::size_t i = 0; i < report.count && !report.cleanup_error; ++i) {
        const auto& candidate = report.candidates[i];
        // verify() retained only ranges absent from three maps reads and repeatedly mapped.
        // Both calibrated VMA probes must corroborate the omission before it becomes High.
        const bool confirmed = report.calibrated && report.mincore_calibrated &&
                               candidate.noreplace_confirmed;
        const std::string mapping_start_hex = hex_value(candidate.range.start);
        const std::string mapping_end_hex = hex_value(candidate.range.end);
        const std::string discovered = discovered_sources(candidate.sources);
        const std::string markers = marker_list(candidate.markers);
        std::ostringstream evidence;
        evidence << "Inherited mapping 0x" << mapping_start_hex << "-0x"
                 << mapping_end_hex << " absent from three maps snapshots; "
                 << "discovered by=" << discovered
                 << "; full-range mincore rechecked; NOREPLACE recheck=" << candidate.noreplace_confirmed
                 << "; process_vm_readv(self)="
                 << candidate.bytes_read << "/" << candidate.requested << " bytes"
                 << "; range bytes=" << candidate.range.end - candidate.range.start
                 << "; read errno=" << candidate.read_error << "; ELF header=" << candidate.elf_header
                 << "; entry strings=" << markers
                 << ". VMA visibility mismatch; execution permission and library identity are unverified.";
        findings.push_back({.section = "MAPS", .category = "MAPS_GAP",
                .label = "Mapping absent from proc maps", .detail = evidence.str(),
                .severity = confirmed ? FindingSeverity::kHigh : FindingSeverity::kMedium,
                .coverage = FindingCoverage::kUnspecified,
                .label_copy = copy::MapsGapMappingAbsent(),
                .detail_copy = copy::MapsGapDetailCandidate(
                        mapping_start_hex, mapping_end_hex, discovered,
                        binary_flag(candidate.noreplace_confirmed), candidate.bytes_read,
                        candidate.requested, candidate.range.end - candidate.range.start,
                        candidate.read_error, binary_flag(candidate.elf_header), markers)});
    }
    return findings;
}

}  // namespace duckdetector::memory
