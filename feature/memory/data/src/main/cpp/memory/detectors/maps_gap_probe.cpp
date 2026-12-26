// SPDX-License-Identifier: Apache-2.0
#include "memory/detectors/maps_gap_probe.h"

#include <algorithm>
#include <cerrno>
#include <ctime>
#include <limits>
#include <sys/mman.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace duckdetector::memory::maps_gap {
namespace {

constexpr std::size_t kCallBudget = 16384;
constexpr std::size_t kPageBudget = 262144;
constexpr std::size_t kEdgeBytes = 8 * 1024 * 1024;
constexpr std::uint64_t kScanBudgetNs = 200'000'000;
enum class Occupancy { kFree, kOccupied, kUnknown };

std::uint64_t now_ns() {
    timespec time{};
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0) return 0;
    return static_cast<std::uint64_t>(time.tv_sec) * 1'000'000'000 + time.tv_nsec;
}

void record_error(Report& report, int error) {
    if (!report.error) report.error = error;
}

bool release(void* address, std::size_t length, Report& report) {
    if (munmap(address, length) == 0) return true;
    report.cleanup_error = errno;
    record_error(report, errno);
    return false;
}

Occupancy reserve(Range range, Report& report) {
    ++report.calls;
    ++report.noreplace_calls;
    const auto length = range.end - range.start;
    // ACK do_mmap checks find_vma_intersection before changing the address space.
    // Do not add MAP_FIXED: on older kernels an unknown NOREPLACE flag is just a hint.
    void* address = mmap(reinterpret_cast<void*>(range.start), length, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (address == MAP_FAILED) {
        if (errno == EEXIST) return Occupancy::kOccupied;
        record_error(report, errno);
        return Occupancy::kUnknown;
    }
    const bool exact = reinterpret_cast<std::uintptr_t>(address) == range.start;
    if (!exact) record_error(report, ENOTSUP);
    const bool released = release(address, length, report);
    return exact && released ? Occupancy::kFree : Occupancy::kUnknown;
}

bool mapped(Range range, Scratch& scratch, Report& report) {
    ++report.calls;
    // Success establishes VMA coverage, not residency, readability or VM_EXEC.
    return mincore(reinterpret_cast<void*>(range.start), range.end - range.start,
                   scratch.residency) == 0;
}

void calibrate(Scratch& scratch, Report& report) {
    void* owned = mmap(nullptr, report.page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (owned == MAP_FAILED) { record_error(report, errno); return; }
    const auto start = reinterpret_cast<std::uintptr_t>(owned);
    const Range range{start, start + report.page_size};
    const bool present = mapped(range, scratch, report);
    if (!present) record_error(report, errno);
    const bool collision = reserve(range, report) == Occupancy::kOccupied;
    if (!collision) record_error(report, ENOTSUP);
    if (!release(owned, report.page_size, report)) return;
    const bool missing = !mapped(range, scratch, report) && errno == ENOMEM;
    if (!missing) record_error(report, ENOTSUP);
    report.mincore_calibrated = present && missing;
    // An ignored/denied NOREPLACE flag must not disable the mincore discovery path.
    const bool free = reserve(range, report) == Occupancy::kFree;
    report.calibrated = collision && free;
}

void append(Range range, std::uint32_t source, Report& report) {
    // Both locators share one ordered, non-overlapping candidate inventory.
    std::size_t i = 0;
    while (range.start < range.end) {
        if (i < report.count && report.candidates[i].range.end <= range.start) { ++i; continue; }
        if (i < report.count && report.candidates[i].range.start <= range.start) {
            report.candidates[i].sources |= source;
            range.start = std::min(range.end, report.candidates[i++].range.end);
            continue;
        }
        const auto end = i < report.count ? std::min(range.end, report.candidates[i].range.start) : range.end;
        if (i && report.candidates[i - 1].range.end == range.start &&
            end - report.candidates[i - 1].range.start <= kMaxSpanBytes) {
            report.candidates[i - 1].range.end = end;
            report.candidates[i - 1].sources |= source;
        } else {
            if (report.count == kMaxCandidates) { report.limited = true; return; }
            for (auto j = report.count; j > i; --j) report.candidates[j] = report.candidates[j - 1];
            report.candidates[i] = {};
            report.candidates[i].range = {range.start, end};
            report.candidates[i++].sources = source;
            ++report.count;
        }
        range.start = end;
    }
}

void search(Range range, Scratch& scratch, Report& report, std::uint64_t deadline) {
    if (report.limited || report.mmap_limited || report.cleanup_error) return;
    if (report.noreplace_calls >= kCallBudget || now_ns() >= deadline) {
        report.mmap_limited = true;
        return;
    }
    const auto length = range.end - range.start;
    // Bionic's 32-bit mmap wrapper rejects a length above PTRDIFF_MAX.
    if (length <= static_cast<std::size_t>(std::numeric_limits<std::ptrdiff_t>::max())) {
        if (reserve(range, report) != Occupancy::kOccupied) return;
        if (length <= kMaxSpanBytes) {
            if (mapped(range, scratch, report)) { append(range, kFromMmap, report); return; }
            if (errno != ENOMEM) { record_error(report, errno); return; }
        }
        if (length == report.page_size) { ++report.rejected; return; }
    }
    const auto middle = range.start + (length / report.page_size / 2) * report.page_size;
    search({range.start, middle}, scratch, report, deadline);
    search({middle, range.end}, scratch, report, deadline);
}

void search_pages(Range gap, Scratch& scratch, Report& report, std::uint64_t deadline) {
    Range windows[2]{gap, {}};
    std::size_t count = 1;
    if (gap.end - gap.start > 2 * kEdgeBytes) {
        windows[0].end = gap.start + kEdgeBytes;
        windows[1] = {gap.end - kEdgeBytes, gap.end};
        count = 2;
        ++report.edge_only_gaps;
    }
    for (std::size_t i = 0; i < count; ++i) {
        for (auto address = windows[i].start; address < windows[i].end; address += report.page_size) {
            if (report.limited || report.mincore_limited || report.cleanup_error) return;
            if (report.mincore_pages >= kPageBudget || now_ns() >= deadline) {
                report.mincore_limited = true;
                return;
            }
            ++report.mincore_pages;
            const Range page{address, address + report.page_size};
            if (mapped(page, scratch, report)) append(page, kFromMincore, report);
            else if (errno != ENOMEM) { record_error(report, errno); report.mincore_limited = true; return; }
        }
    }
}

bool overlaps(Range range, const Range* maps, std::size_t count) {
    const auto* next = std::lower_bound(maps, maps + count, range.start,
            [](const Range& entry, std::uintptr_t address) { return entry.end <= address; });
    return next != maps + count && next->start < range.end;
}

void verify(Scratch& scratch, Report& report) {
    std::size_t count = 0;
    const int error = read_ranges(scratch.after, count, report.page_size);
    if (error) { record_error(report, error); report.count = 0; return; }
    std::size_t kept = 0, content_budget = 16 * 1024 * 1024;
    for (std::size_t i = 0; i < report.count && !report.cleanup_error; ++i) {
        auto candidate = report.candidates[i];
        if (overlaps(candidate.range, scratch.after, count)) { ++report.rejected; continue; }
        if (!mapped(candidate.range, scratch, report)) {
            if (errno != ENOMEM) record_error(report, errno);
            ++report.rejected;
            continue;
        }
        if (report.calibrated) {
            const auto state = reserve(candidate.range, report);
            candidate.noreplace_confirmed = state == Occupancy::kOccupied;
            if (state == Occupancy::kFree ||
                (state == Occupancy::kUnknown && !(candidate.sources & kFromMincore))) {
                ++report.rejected;
                continue;
            }
        }
        read_content(candidate, scratch, content_budget);
        report.candidates[kept++] = candidate;
    }
    report.count = kept;
    // A third snapshot brackets content reads as well. No allocations occur between snapshots.
    const int final_error = read_ranges(scratch.after, count, report.page_size);
    if (final_error) { record_error(report, final_error); report.count = 0; return; }
    kept = 0;
    for (std::size_t i = 0; i < report.count; ++i) {
        const auto& candidate = report.candidates[i];
        if (overlaps(candidate.range, scratch.after, count)) { ++report.rejected; continue; }
        if (!mapped(candidate.range, scratch, report)) {
            if (errno != ENOMEM) record_error(report, errno);
            ++report.rejected;
            continue;
        }
        report.candidates[kept++] = candidate;
    }
    report.count = kept;
}

}  // namespace

void scan(Scratch& scratch, Report& report) {
    const auto started = now_ns();
    const auto page = report.page_size;
    if (!started || page < 4096 || page > 65536 || (page & (page - 1)) != 0) {
        record_error(report, EINVAL);
        return;
    }
    calibrate(scratch, report);
    if ((!report.calibrated && !report.mincore_calibrated) || report.cleanup_error) return;
    std::size_t count = 0;
    const int error = read_ranges(scratch.before, count, page);
    if (error) { record_error(report, error); return; }
    report.maps_valid = true;
    // Infer the upper bound from visible mappings, not a hard-coded 47/48-bit VA assumption.
    // Exclude the x86_64 kernel-provided high-half vsyscall page.
    std::size_t usable = count;
#if UINTPTR_MAX > UINT32_MAX
    while (usable && scratch.before[usable - 1].start > UINTPTR_MAX / 2) --usable;
#endif
    report.bounds = {65536, usable ? scratch.before[usable - 1].end : 65536};
    auto cursor = report.bounds.start;
    const auto mincore_deadline = now_ns() + kScanBudgetNs;
    for (std::size_t i = 0; i < usable; ++i) {
        const auto& entry = scratch.before[i];
        if (entry.start > cursor) {
            ++report.gaps;
            if (report.mincore_calibrated)
                search_pages({cursor, entry.start}, scratch, report, mincore_deadline);
        }
        cursor = std::max(cursor, entry.end);
    }
    cursor = report.bounds.start;
    const auto mmap_deadline = now_ns() + kScanBudgetNs;
    for (std::size_t i = 0; report.calibrated && i < usable && !report.limited &&
                            !report.mmap_limited && !report.cleanup_error; ++i) {
        const auto& entry = scratch.before[i];
        if (entry.start > cursor) {
            search({cursor, entry.start}, scratch, report, mmap_deadline);
        }
        cursor = std::max(cursor, entry.end);
    }
    if (!report.cleanup_error) verify(scratch, report);
    report.limited |= report.mmap_limited || report.mincore_limited;
    report.elapsed_ns = now_ns() - started;
}

}  // namespace duckdetector::memory::maps_gap
