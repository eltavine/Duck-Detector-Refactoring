// SPDX-License-Identifier: Apache-2.0
#include "memory/common/maps_reader.h"
#include "memory/detectors/relro_stash_detector.h"

#include <link.h>

#include <cassert>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int dl_iterate_phdr(int (*)(dl_phdr_info *, size_t, void *), void *) {
    return 0;
}

namespace {

    using duckdetector::memory::FindingSeverity;
    using duckdetector::memory::LoadedRelroObject;
    using duckdetector::memory::MapEntry;
    using duckdetector::memory::analyze_relro_vma_stashes;

    MapEntry make_map(
            std::uintptr_t start,
            std::uintptr_t end,
            bool readable,
            bool writable,
            bool executable,
            std::uint64_t offset,
            std::uint64_t inode,
            const std::string &path,
            unsigned int dev_major = 0xfdU,
            unsigned int dev_minor = 0x01U
    ) {
        MapEntry entry;
        entry.start = start;
        entry.end = end;
        entry.readable = readable;
        entry.writable = writable;
        entry.executable = executable;
        entry.private_mapping = true;
        entry.offset = offset;
        entry.dev_major = dev_major;
        entry.dev_minor = dev_minor;
        entry.inode = inode;
        entry.path = path;
        return entry;
    }

    LoadedRelroObject sample_art_object(std::uintptr_t base = 0x7000000000ULL) {
        LoadedRelroObject obj;
        obj.name = "/apex/com.android.art/lib64/libart.so";
        obj.load_ranges = {
                {base, base + 0x10000U},
                {base + 0x10000U, base + 0x510000U},
                {base + 0x510000U, base + 0x530000U},
        };
        obj.exec_probe_address = base + 0x10000U;
        obj.has_exec_segment = true;
        obj.relro_start = base + 0x510000U;
        obj.relro_end = base + 0x524000U;
        obj.relro_file_offset = 0x50c000ULL;
        obj.load_file_offset_start = 0x50c000ULL;
        obj.load_file_offset_end = 0x528000ULL;
        obj.has_relro = true;
        return obj;
    }

}  // namespace

int main() {
    constexpr std::uintptr_t kBase = 0x7000000000ULL;
    constexpr std::uint64_t kArtInode = 424242ULL;
    const std::string kArtPath = "/apex/com.android.art/lib64/libart.so";
    const auto art = sample_art_object(kBase);

    // 1. Stock library: file-backed PT_GNU_RELRO, no stashed VMA -> clean.
    {
        const std::vector<MapEntry> stock_maps{
                make_map(kBase, kBase + 0x10000U, true, false, false, 0x0, kArtInode, kArtPath),
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x50c000, kArtInode, kArtPath),
                make_map(kBase + 0x524000U, kBase + 0x52c000U, true, true, false, 0x520000, kArtInode, kArtPath),
                make_map(kBase + 0x52c000U, kBase + 0x530000U, true, true, false, 0x0, 0, "[anon:.bss]"),
        };
        assert(analyze_relro_vma_stashes({art}, stock_maps).empty());
    }

    // 2. Bionic ARM MTE memtag_globals / 16 KiB app-compat: anonymous RELRO in-place, NO stashed VMA -> clean.
    {
        const std::vector<MapEntry> mte_maps{
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x0, 0, ""),
        };
        assert(analyze_relro_vma_stashes({art}, mte_maps).empty());
    }

    // 3. Bionic ARM MTE + concurrent libunwindstack whole-file read-only mmap(offset=0, st_size) -> clean.
    {
        const std::vector<MapEntry> mte_plus_unwind_maps{
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x0, 0, ""),
                make_map(0x7100000000ULL, 0x7100800000ULL, true, false, false, 0x0, kArtInode, kArtPath),
        };
        assert(analyze_relro_vma_stashes({art}, mte_plus_unwind_maps).empty());
    }

    // 4. WebView ANDROID_DLEXT_USE_RELRO (ashmem/memfd inode != 0) -> clean.
    {
        const std::vector<MapEntry> webview_relro_maps{
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x0, 9999ULL, "/memfd:RELRO:libwebview.so"),
        };
        assert(analyze_relro_vma_stashes({art}, webview_relro_maps).empty());
    }

    // 5. Multi-namespace duplicate load: second instance is inside dl_iterate_phdr load_ranges -> clean.
    {
        const auto art2 = sample_art_object(0x7200000000ULL);
        const std::vector<MapEntry> dual_ns_maps{
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x0, 0, ""),
                make_map(0x7200010000ULL, 0x7200510000ULL, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(0x7200510000ULL, 0x7200524000ULL, true, false, false, 0x50c000, kArtInode, kArtPath),
        };
        assert(analyze_relro_vma_stashes({art, art2}, dual_ns_maps).empty());
    }

    // 6. BreZygisk PLTI active PLT hook: unnamed r--p anonymous replacement in PT_GNU_RELRO +
    // displaced r--p file-backed VMA stashed below [stack] -> detected (HIGH / GOT_PLT).
    {
        constexpr std::uintptr_t kStashBase = 0x7ffd000000ULL;
        const std::vector<MapEntry> plti_maps{
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x0, 0, ""),
                make_map(kStashBase, kStashBase + 0x14000U, true, false, false, 0x50c000, kArtInode, kArtPath),
        };
        const auto findings = analyze_relro_vma_stashes({art}, plti_maps);
        assert(findings.size() == 1);
        assert(findings[0].section == "HOOK");
        assert(findings[0].category == "GOT_PLT");
        assert(findings[0].label == "Remapped RELRO with stashed backing VMA");
        assert(findings[0].severity == FindingSeverity::kHigh);
        assert(findings[0].backing_path == kArtPath);
    }

    // 7. LSPlt active PLT hook: displaced backup VMA protected PROT_NONE (---p) -> also detected.
    {
        constexpr std::uintptr_t kStashBase = 0x7ffd000000ULL;
        const std::vector<MapEntry> lsplt_maps{
                make_map(kBase + 0x10000U, kBase + 0x510000U, true, false, true, 0x10000, kArtInode, kArtPath),
                make_map(kBase + 0x510000U, kBase + 0x524000U, true, false, false, 0x0, 0, ""),
                make_map(kStashBase, kStashBase + 0x14000U, false, false, false, 0x50c000, kArtInode, kArtPath),
        };
        const auto findings = analyze_relro_vma_stashes({art}, lsplt_maps);
        assert(findings.size() == 1);
        assert(findings[0].label == "Remapped RELRO with stashed backing VMA");
    }

    return 0;
}
