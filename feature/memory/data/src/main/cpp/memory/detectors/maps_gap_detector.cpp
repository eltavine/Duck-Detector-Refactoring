// SPDX-License-Identifier: Apache-2.0
#include "memory/detectors/maps_gap_detector.h"
#include "memory/detectors/maps_gap_probe.h"
#include "common/disposable_child.h"

#include <cerrno>
#include <memory>
#include <new>
#include <sstream>
#include <unistd.h>

namespace duckdetector::memory {
namespace {

Finding support(const char* label, std::string detail, bool incomplete) {
    return {"MAPS", "MAPS_GAP", label, std::move(detail), FindingSeverity::kLow, false, {},
            incomplete ? FindingCoverage::kIncomplete : FindingCoverage::kUnspecified};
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
    if (!scratch) return {support("Maps gap scan unavailable", "Scratch allocation failed", true)};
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
                std::to_string(outcome.report_length), true)};
    }
    std::ostringstream detail;
    detail << "Inherited address space [0x" << std::hex << report.bounds.start << ", 0x"
           << report.bounds.end << std::dec << "); page=" << report.page_size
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
    std::vector<Finding> findings{support(incomplete ? "Maps gap scan incomplete" :
            "Maps gap scan observed", detail.str(), incomplete)};
    for (std::size_t i = 0; i < report.count && !report.cleanup_error; ++i) {
        const auto& candidate = report.candidates[i];
        // verify() retained only ranges absent from three maps reads and repeatedly mapped.
        // Both calibrated VMA probes must corroborate the omission before it becomes High.
        const bool confirmed = report.calibrated && report.mincore_calibrated &&
                               candidate.noreplace_confirmed;
        std::ostringstream evidence;
        evidence << "Inherited mapping 0x" << std::hex << candidate.range.start << "-0x"
                 << candidate.range.end << std::dec << " absent from three maps snapshots; "
                 << "discovered by=" << ((candidate.sources & maps_gap::kFromMmap) ? "mmap " : "")
                 << ((candidate.sources & maps_gap::kFromMincore) ? "mincore " : "")
                 << "; full-range mincore rechecked; NOREPLACE recheck=" << candidate.noreplace_confirmed
                 << "; process_vm_readv(self)="
                 << candidate.bytes_read << "/" << candidate.requested << " bytes"
                 << "; range bytes=" << candidate.range.end - candidate.range.start
                 << "; read errno=" << candidate.read_error << "; ELF header=" << candidate.elf_header
                 << "; entry strings=";
        for (std::size_t m = 0; m < sizeof(maps_gap::kMarkers) / sizeof(maps_gap::kMarkers[0]); ++m)
            if (candidate.markers & (1U << m)) evidence << maps_gap::kMarkers[m] << ' ';
        evidence << ". VMA visibility mismatch; execution permission and library identity are unverified.";
        findings.push_back({"MAPS", "MAPS_GAP", "Mapping absent from proc maps", evidence.str(),
                            confirmed ? FindingSeverity::kHigh : FindingSeverity::kMedium});
    }
    return findings;
}

}  // namespace duckdetector::memory
