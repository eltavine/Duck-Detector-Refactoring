// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>

namespace duckdetector::memory::maps_gap {

constexpr std::size_t kMaxMaps = 16384;
constexpr std::size_t kMaxCandidates = 64;
constexpr std::size_t kMaxSpanBytes = 16 * 1024 * 1024;
constexpr std::size_t kContentPerSpan = 4 * 1024 * 1024;
constexpr std::uint32_t kFromMmap = 1, kFromMincore = 2;
constexpr const char* kMarkers[] = {
        "zygisk_module_entry", "zygisk_companion_entry", "zn_module",
        "zn_companion_module", "zygisk_entry",
};

struct Range { std::uintptr_t start = 0, end = 0; };

struct Candidate {
    Range range;
    std::size_t requested = 0, bytes_read = 0;
    int read_error = 0;
    std::uint32_t markers = 0;
    std::uint32_t sources = 0;
    bool elf_header = false, noreplace_confirmed = false;
};

struct Report {
    std::size_t page_size = 0, calls = 0, gaps = 0, count = 0, rejected = 0;
    std::size_t noreplace_calls = 0, mincore_pages = 0, edge_only_gaps = 0;
    Range bounds;
    std::uint64_t elapsed_ns = 0;
    int error = 0, cleanup_error = 0;
    bool calibrated = false, maps_valid = false, limited = false;
    bool mincore_calibrated = false, mmap_limited = false, mincore_limited = false;
    Candidate candidates[kMaxCandidates]{};
};

// Allocate before fork. Child collection performs no heap allocation or stdio operations.
struct Scratch {
    Range before[kMaxMaps], after[kMaxMaps];
    unsigned char residency[kMaxSpanBytes / 4096];
    unsigned char content[65536 + 32];
};

int read_ranges(Range* ranges, std::size_t& count, std::size_t page_size);
void read_content(Candidate& candidate, Scratch& scratch, std::size_t& remaining);
void scan(Scratch& scratch, Report& report);

}  // namespace duckdetector::memory::maps_gap
