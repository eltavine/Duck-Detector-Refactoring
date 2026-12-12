// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/atexit/table.h"

#include <cassert>
#include <unistd.h>

using namespace duckdetector::zygisk;
using namespace duckdetector::zygisk::atexit;

namespace {
    MapEntry map(uintptr_t start, const std::string &path, const std::string &permissions = "r-xp") {
        MapEntry out;
        out.start = start;
        out.end = start + 0x1000;
        out.perms = permissions;
        out.inode = (!path.empty() && path.front() == '/') ? 100U : 0U;
        out.path = path;
        return out;
    }

    const std::vector<MapEntry> maps{
        map(0x1000, "/apex/com.android.art/lib64/libart.so"),
        map(0x3000, "/system/lib64/libadbconnection.so"),
        map(0x5000, "/apex/com.android.art/lib64/libperfetto_hprof.so"),
        map(0x7000, "/memfd:module (deleted)"),
        map(0x9000, "/data/app/~~random/token/base.apk!lib/arm64-v8a/libapp.so"),
        map(0xb000, "[anon:dalvik-jit-code-cache]"),
    };

    Entry art() { return {0x1010, 0, 0x1020}; }
    Entry app() { return {0x9010, 0, 0x9020}; }

    std::vector<Entry> gap(size_t count) {
        std::vector<Entry> entries(16, art());
        entries.insert(entries.end(), count, Entry{});
        entries.push_back({0x3010, 0, 0x3020});
        entries.push_back(app());
        return entries;
    }
}

int main() {
    char path[] = "/tmp/duck-atexit-maps-XXXXXX";
    const int fd = mkstemp(path);
    assert(fd >= 0);
    constexpr char row[] = "1000-2000 r-xp 1000 fe:abcde 4294967297 /apex/libc.so\n";
    assert(write(fd, row, sizeof(row) - 1) == static_cast<ssize_t>(sizeof(row) - 1));
    close(fd);
    const auto parsed = read_proc_maps(path);
    unlink(path);
    assert(parsed.size() == 1 && parsed[0].inode == UINT64_C(4294967297));
    assert(parsed[0].device_major == 0xfe && parsed[0].device_minor == 0xabcde);

    auto clean = gap(0);
    auto result = interpret_table(clean, maps);
    assert(result.bounded && result.anchored_gaps == 0 && result.anonymous_callbacks == 0);

    result = interpret_table(gap(3), maps);
    assert(result.null_entries == 3 && result.anchored_gaps == 1);
    assert(result.traces.size() == 1 && result.traces[0].severity == SignalSeverity::kWarning);
    assert(interpret_table(gap(2), maps).anchored_gaps == 0);

    assert(interpret_table(gap(26), maps).anchored_gaps == 1);
    const auto dense = interpret_table(gap(27), maps);
    assert(dense.bounded && dense.dense_clearing && dense.anchored_gaps == 0 && dense.traces.empty());
    assert(!interpret_table(gap(26), maps).dense_clearing);

    auto short_art = gap(3);
    short_art.erase(short_art.begin());
    assert(interpret_table(short_art, maps).anchored_gaps == 0);

    auto after_app = std::vector<Entry>{app(), art(), {}, {}, {}, art()};
    assert(interpret_table(after_app, maps).anchored_gaps == 0);

    auto no_boundary = gap(3);
    no_boundary.pop_back();
    assert(!interpret_table(no_boundary, maps).bounded);
    assert(interpret_table(no_boundary, maps).anchored_gaps == 0);

    auto missing = gap(3);
    missing[16] = {0xf010, 0, 0xf020};
    result = interpret_table(missing, maps);
    assert(result.anchored_gaps == 0 && result.unresolved_callbacks == 1);

    auto leading = std::vector<Entry>{{}, {}, {}, art(), app()};
    assert(interpret_table(leading, maps).anchored_gaps == 0);

    auto callbacks = std::vector<Entry>{{0x7010, 0, 0x7020}, app()};
    result = interpret_table(callbacks, maps);
    assert(result.anonymous_callbacks == 1 && result.traces[0].severity == SignalSeverity::kWarning);
    callbacks = {app(), {0x7010, 0, 0x7020}};
    assert(interpret_table(callbacks, maps).anonymous_callbacks == 0);
    callbacks = {{0x1010, 0x7010, 0x1020}, app()};
    assert(interpret_table(callbacks, maps).anonymous_callbacks == 0);
    callbacks = {{0xb010, 0, 0xb020}, app()};
    assert(interpret_table(callbacks, maps).anonymous_callbacks == 0);

    auto perfetto_gap = std::vector<Entry>{art(), {}, {}, {}, {0x1010, 0, 0x5020}, {0x1010, 0, 0x5020}, app()};
    assert(interpret_table(perfetto_gap, maps).anchored_gaps == 1);
    assert(interpret_table({}, maps).traces.empty());
    assert(std::string(state_name(TableState::kPermissionDenied)) == "PERMISSION_DENIED");

    auto drift_maps = maps;
    drift_maps.push_back(map(0x20000, "[anon:atexit handlers]", "r--p"));

    Table drift_table;
    drift_table.state = TableState::kCollected;
    drift_table.pointer = 0x20000;
    drift_table.capacity = 4096 / sizeof(Entry);
    drift_table.page_size = 4096;
    drift_table.entries = clean;
    drift_table.total_appends = clean.size();
    drift_table.extracted_entries = 0;

    auto clean_evidence = interpret_table(drift_table.entries, drift_maps);
    assert(apply_metadata_drift(drift_table, drift_maps, clean_evidence));
    assert(!clean_evidence.metadata_drift && clean_evidence.traces.empty());

    // BreWheel/TreatWheel scrub: cleared tail slots removed via memmove, size_ and total_appends_
    // rewound, but extracted_count_ left at the pre-scrub count (including extracted > size).
    drift_table.extracted_entries = drift_table.entries.size() + 3;
    assert(verify_tampered_table_layout(drift_table, drift_maps));
    auto drift_evidence = interpret_table(drift_table.entries, drift_maps);
    assert(apply_metadata_drift(drift_table, drift_maps, drift_evidence));
    assert(drift_evidence.metadata_drift && drift_evidence.traces.size() == 1);
    assert(drift_evidence.traces[0].label == "Exit-handler metadata drift");
    assert(drift_evidence.traces[0].severity == SignalSeverity::kWarning);

    // Fail-closed: writable or unrelated VMA at pointer must reject as kInvalid, not positive.
    auto writable_maps = maps;
    writable_maps.push_back(map(0x20000, "[anon:atexit handlers]", "rw-p"));
    assert(!verify_tampered_table_layout(drift_table, writable_maps));

    auto wrong_vma_maps = maps;
    wrong_vma_maps.push_back(map(0x20000, "[anon:libc_malloc]", "r--p"));
    assert(!verify_tampered_table_layout(drift_table, wrong_vma_maps));

    // Fail-closed: missing application boundary or unresolved callback must reject metadata drift.
    auto unbounded_table = drift_table;
    unbounded_table.entries = no_boundary;
    unbounded_table.total_appends = no_boundary.size();
    auto unbounded_evidence = interpret_table(unbounded_table.entries, drift_maps);
    assert(!apply_metadata_drift(unbounded_table, drift_maps, unbounded_evidence));
    assert(!unbounded_evidence.metadata_drift);

    auto unresolved_table = drift_table;
    unresolved_table.entries = missing;
    unresolved_table.total_appends = missing.size();
    assert(!verify_tampered_table_layout(unresolved_table, drift_maps));

    // Unnamed anonymous executable mapping (inode=0, empty path, e.g. anonymous mremap/mmap hiding).
    auto unnamed_anon_maps = maps;
    unnamed_anon_maps.push_back(map(0x13000, "", "r-xp"));
    callbacks = {{0x13010, 0, 0x13020}, app()};
    result = interpret_table(callbacks, unnamed_anon_maps);
    assert(result.anonymous_callbacks == 1 && result.traces.size() == 1);
    assert(result.traces[0].label == "Anonymous exit-handler callback");
    assert(result.traces[0].detail.find("[unnamed anonymous mapping]") != std::string::npos);

    // Stably unmapped pre-boundary callback (absent from both before and after maps) in verified VMA.
    Table unmapped_table = drift_table;
    unmapped_table.entries = missing;
    unmapped_table.total_appends = missing.size();
    unmapped_table.extracted_entries = 2;
    auto unmapped_ev = interpret_table(unmapped_table.entries, drift_maps);
    assert(unmapped_ev.unresolved_callbacks == 1 && unmapped_ev.unmapped_callbacks == 0);
    apply_unmapped_callbacks(unmapped_table, drift_maps, drift_maps, drift_maps, unmapped_ev);
    assert(unmapped_ev.unmapped_callbacks == 1 && unmapped_ev.unresolved_callbacks == 0);
    assert(unmapped_ev.traces.size() == 1 && unmapped_ev.traces[0].label == "Unmapped exit-handler callback");
    assert(unmapped_ev.traces[0].severity == SignalSeverity::kWarning);

    // Concurrent dlclose between before_maps and after_maps must stay unresolved (partial), not positive.
    auto before_with_temp = drift_maps;
    before_with_temp.push_back(map(0xf000, "/system/lib64/libtemp.so", "r-xp"));
    auto race_ev = interpret_table(unmapped_table.entries, drift_maps);
    apply_unmapped_callbacks(unmapped_table, before_with_temp, drift_maps, drift_maps, race_ev);
    assert(race_ev.unmapped_callbacks == 0 && race_ev.unresolved_callbacks == 1 && race_ev.traces.empty());

    // Non-executable VA reuse or corrupt low pointer (< page_size) or bad VMA fails closed.
    auto rw_reuse_maps = drift_maps;
    rw_reuse_maps.push_back(map(0xf000, "[anon:libc_malloc]", "rw-p"));
    auto reuse_ev = interpret_table(unmapped_table.entries, rw_reuse_maps);
    apply_unmapped_callbacks(unmapped_table, rw_reuse_maps, rw_reuse_maps, rw_reuse_maps, reuse_ev);
    assert(reuse_ev.unmapped_callbacks == 0 && reuse_ev.unresolved_callbacks == 1);

    auto low_ptr_table = unmapped_table;
    low_ptr_table.entries[16] = {0x120, 0, 0x130};
    auto low_ev = interpret_table(low_ptr_table.entries, drift_maps);
    apply_unmapped_callbacks(low_ptr_table, drift_maps, drift_maps, drift_maps, low_ev);
    assert(low_ev.unmapped_callbacks == 0 && low_ev.unresolved_callbacks == 1);

    auto bad_vma_ev = interpret_table(unmapped_table.entries, writable_maps);
    apply_unmapped_callbacks(unmapped_table, writable_maps, writable_maps, writable_maps, bad_vma_ev);
    assert(bad_vma_ev.unmapped_callbacks == 0 && bad_vma_ev.unresolved_callbacks == 1);

    // Post-boundary unmapped callbacks are outside the zygote window and ignored.
    Table post_app_table = drift_table;
    post_app_table.entries = {art(), app(), {0xf010, 0, 0xf020}};
    post_app_table.total_appends = post_app_table.entries.size();
    auto post_app_ev = interpret_table(post_app_table.entries, drift_maps);
    apply_unmapped_callbacks(post_app_table, drift_maps, drift_maps, drift_maps, post_app_ev);
    assert(post_app_ev.unmapped_callbacks == 0 && post_app_ev.unresolved_callbacks == 0);

    // JIT-only ([anon:dalvik-jit-code-cache], inode=0) live callbacks must NOT satisfy
    // file-backed calibration for unmapped-callback promotion or metadata-drift verification.
    Table jit_only_table = drift_table;
    jit_only_table.entries = {{0xf010, 0, 0xf020}, {0xb010, 0, 0x9020}};
    jit_only_table.total_appends = jit_only_table.entries.size();
    jit_only_table.extracted_entries = 0;
    auto jit_unmapped_ev = interpret_table(jit_only_table.entries, drift_maps);
    apply_unmapped_callbacks(jit_only_table, drift_maps, drift_maps, drift_maps, jit_unmapped_ev);
    assert(jit_unmapped_ev.unmapped_callbacks == 0 && jit_unmapped_ev.unresolved_callbacks == 1);

    Table jit_drift_table = drift_table;
    jit_drift_table.entries = {{0xb010, 0, 0xb020}, {0xb010, 0, 0x9020}};
    jit_drift_table.total_appends = jit_drift_table.entries.size();
    jit_drift_table.extracted_entries = 1;
    assert(!verify_tampered_table_layout(jit_drift_table, drift_maps));
}
