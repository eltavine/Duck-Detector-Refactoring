// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/pthread_key/key_table.h"

#include <cassert>

using namespace duckdetector::zygisk;
using namespace duckdetector::zygisk::pthread_key;

namespace {
    MapEntry map(
            const uintptr_t start,
            const std::string &path,
            const std::string &perms = "r-xp",
            const uint64_t inode = 100
    ) {
        MapEntry out;
        out.start = start;
        out.end = start + 0x2000;
        out.perms = perms;
        out.inode = inode;
        out.path = path;
        return out;
    }

    const std::vector<MapEntry> base_maps{
            map(0x10000, "/apex/com.android.runtime/lib64/bionic/libc.so", "r-xp", 11),
            map(0x20000, "/apex/com.android.art/lib64/libart.so", "r-xp", 12),
            map(0x30000, "/system/lib64/libmedia.so", "r-xp", 13),
            map(0x40000, "[anon:dalvik-jit-code-cache]", "r-xp", 0),
            map(0x50000, "[anon:libc_malloc]", "rw-p", 0),
            map(0x60000, "/memfd:injected (deleted)", "r-xp", 99),
            map(0x70000, "", "r-xp", 0),
            map(0x80000, "/data/adb/modules/demo/zygisk/arm64-v8a.so", "r-xp", 101),
            map(0x90000, "/data/local/tmp/mod.so (deleted)", "r-xp", 102),
    };

    KeyArray baseline_slots() {
        KeyArray slots{};
        // Active Bionic _res_key and ART Thread::pthread_key_self_.
        slots[0] = {1, 0x10100};
        slots[1] = {1, 0x20200};
        // Benign deleted key whose owner library is still loaded.
        slots[2] = {2, 0x30300};
        // Benign deleted key that never had a destructor.
        slots[3] = {4, 0};
        return slots;
    }
}  // namespace

int main() {
    // 1. Clean baseline: active keys + benign deleted key in loaded libmedia.so -> 0 hits.
    {
        const auto slots = baseline_slots();
        const auto ev = interpret_key_table(slots, slots, 4096, base_maps, base_maps);
        assert(ev.layout_valid);
        assert(ev.active_keys == 2);
        assert(ev.deleted_keys == 2);
        assert(ev.verified_live_destructors == 2);
        assert(ev.stale_unmapped_destructors == 0);
        assert(ev.dangling_active_destructors == 0);
        assert(ev.anonymous_destructors == 0);
        assert(ev.unstable_slots == 0);
        assert(ev.traces.empty());
    }

    // 2. Stale deleted key pointing to unmapped memory (BreZygisk CSOLoader / unloaded module).
    {
        auto slots = baseline_slots();
        slots[4] = {2, 0x700000100};
        const auto ev = interpret_key_table(slots, slots, 4096, base_maps, base_maps);
        assert(ev.layout_valid);
        assert(ev.deleted_keys == 3);
        assert(ev.stale_unmapped_destructors == 1);
        assert(ev.dangling_active_destructors == 0);
        assert(ev.traces.size() == 1);
        assert(ev.traces[0].label == "Stale pthread_key destructor");
        assert(ev.traces[0].severity == SignalSeverity::kWarning);
    }

    // 3. Stale deleted key whose unmapped VA was reused as rw-p heap memory.
    {
        auto slots = baseline_slots();
        slots[4] = {6, 0x50100};
        const auto ev = interpret_key_table(slots, slots, 4096, base_maps, base_maps);
        assert(ev.layout_valid);
        assert(ev.stale_unmapped_destructors == 1);
        assert(ev.traces.size() == 1);
        assert(ev.traces[0].label == "Stale pthread_key destructor");
    }

    // 4. Dangling active key pointing outside any mapping (unmapped without pthread_key_delete).
    {
        auto slots = baseline_slots();
        slots[5] = {3, 0x700000200};
        const auto ev = interpret_key_table(slots, slots, 4096, base_maps, base_maps);
        assert(ev.layout_valid);
        assert(ev.active_keys == 3);
        assert(ev.dangling_active_destructors == 1);
        assert(ev.traces.size() == 1);
        assert(ev.traces[0].label == "Dangling active pthread_key destructor");
        assert(ev.traces[0].severity == SignalSeverity::kWarning);
    }

    // 5. Suspicious executable owners: memfd, unnamed anon r-xp, restricted path, deleted .so.
    //    Named [anon:dalvik-jit-code-cache] must remain excluded.
    {
        auto slots = baseline_slots();
        slots[4] = {1, 0x60100};  // /memfd:injected (deleted)
        slots[5] = {2, 0x70100};  // unnamed anon r-xp (inode=0, path="")
        slots[6] = {1, 0x80100};  // /data/adb/...
        slots[7] = {2, 0x90100};  // /data/local/tmp/mod.so (deleted)
        slots[8] = {1, 0x40100};  // [anon:dalvik-jit-code-cache] -> NOT flagged
        const auto ev = interpret_key_table(slots, slots, 4096, base_maps, base_maps);
        assert(ev.layout_valid);
        assert(ev.anonymous_destructors == 4);
        assert(ev.traces.size() == 4);
        assert(ev.traces[1].detail.find("[unnamed anonymous mapping]") != std::string::npos);
    }

    // 6. Concurrent lock-free slot mutation (snap1 != snap2) -> unstable_slots, 0 false hits.
    {
        auto snap1 = baseline_slots();
        auto snap2 = baseline_slots();
        snap1[4] = {1, 0x700000100};
        snap2[4] = {2, 0x700000100};
        const auto ev = interpret_key_table(snap1, snap2, 4096, base_maps, base_maps);
        assert(ev.layout_valid);
        assert(ev.unstable_slots == 1);
        assert(ev.stale_unmapped_destructors == 0);
        assert(ev.dangling_active_destructors == 0);
        assert(ev.traces.empty());
    }

    // 7. Concurrent dlclose between before_maps and after_maps -> unstable_slots, 0 false hits.
    {
        auto slots = baseline_slots();
        slots[4] = {2, 0xa0100};
        auto before = base_maps;
        before.push_back(map(0xa0000, "/system/lib64/libtransient.so", "r-xp", 14));
        const auto ev = interpret_key_table(slots, slots, 4096, before, base_maps);
        assert(ev.layout_valid);
        assert(ev.unstable_slots == 1);
        assert(ev.stale_unmapped_destructors == 0);
        assert(ev.traces.empty());
    }

    // 8. Fail-closed structural validation checks.
    {
        // seq == 0 with non-null destructor is impossible in unmodified Bionic.
        auto bad_zero = baseline_slots();
        bad_zero[10] = {0, 0x10100};
        assert(!interpret_key_table(bad_zero, bad_zero, 4096, base_maps, base_maps).layout_valid);

        // Swapped {destructor, seq} yields huge pointer-like seq.
        auto swapped = baseline_slots();
        swapped[10] = {0x700000000ULL, 1};
        assert(!interpret_key_table(swapped, swapped, 4096, base_maps, base_maps).layout_valid);

        // Low zero-page destructor pointer fails closed.
        auto low_ptr = baseline_slots();
        low_ptr[10] = {2, 0x40};
        assert(!interpret_key_table(low_ptr, low_ptr, 4096, base_maps, base_maps).layout_valid);

        // Zero verified live file-backed destructors fails closed (cannot trust layout).
        KeyArray no_live{};
        no_live[0] = {2, 0x700000100};
        assert(!interpret_key_table(no_live, no_live, 4096, base_maps, base_maps).layout_valid);

        // Named anonymous JIT cache ([anon:dalvik-jit-code-cache], inode=0) is excluded from
        // warnings, and must NOT satisfy file-backed calibration on its own.
        KeyArray jit_only{};
        jit_only[0] = {1, 0x40100};
        jit_only[1] = {2, 0x700000100};
        const auto jit_ev = interpret_key_table(jit_only, jit_only, 4096, base_maps, base_maps);
        assert(!jit_ev.layout_valid);
        assert(jit_ev.stale_unmapped_destructors == 0);
        assert(jit_ev.traces.empty());

        // Invalid page size or empty maps fails closed.
        const auto good = baseline_slots();
        assert(!interpret_key_table(good, good, 0, base_maps, base_maps).layout_valid);
        assert(!interpret_key_table(good, good, 3000, base_maps, base_maps).layout_valid);
        assert(!interpret_key_table(good, good, 4096, {}, base_maps).layout_valid);
    }
}
