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

#include "memory/detectors/legacy_allocator_observation.h"
#include "memory/detectors/legacy_unload_order.h"
#include "memory/detectors/legacy_linker_abi.h"
#include "memory/common/page_access.h"
#include "memory/common/maps_reader.h"
#include "memory/common/native_copy.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <limits>
#include <link.h>
#include <set>
#include <string_view>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <utility>

namespace duckdetector::memory {
namespace {
std::vector<Finding> note(const char* label, std::string detail, copy::CopyText labelCopy, copy::CopyText detailCopy,
                          FindingSeverity severity = FindingSeverity::kLow, FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {Finding{.section = "LINKER", .category = "SOINFO_ALLOCATOR", .label = label,
                    .detail = std::move(detail), .severity = severity, .coverage = coverage,
                    .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)}};
}
#if defined(__LP64__)
constexpr size_t kMaxImage = 16 * 1024 * 1024;
constexpr size_t kMaxObjects = 1024;
constexpr size_t kMaxAllocation = 6 * 65536;
constexpr size_t kPageHeader = 16;
struct Allocator { uintptr_t block_size, page_list, free_list, allocated; };
struct SoinfoPrefix { uintptr_t phdr, phnum, base, size, dynamic, next; };
struct Symbols { uintptr_t allocator{}, head{}, main{}, linker{}, vdso{}; bool old_head{}; };

bool range(size_t off, size_t size, size_t total) { return off <= total && size <= total - off; }
template<class T> bool get(const std::vector<uint8_t>& bytes, size_t off, T& out) {
    if (!range(off, sizeof(out), bytes.size())) return false;
    std::memcpy(&out, bytes.data() + off, sizeof(out));
    return true;
}

const MapEntry* containing(const std::vector<MapEntry>& maps, uintptr_t addr, size_t len) {
    for (const auto& m : maps) if (m.readable && addr >= m.start && addr < m.end && len <= m.end - addr) return &m;
    return nullptr;
}
template<class T> bool read(PipeMemoryReader& reader, const std::vector<MapEntry>& maps, uintptr_t addr, T& value) {
    return containing(maps, addr, sizeof(value)) && reader.read(addr, sizeof(value), reinterpret_cast<uint8_t*>(&value));
}
bool same_file(const MapEntry& a, const MapEntry& b) {
    return a.inode && a.inode == b.inode && a.dev_major == b.dev_major && a.dev_minor == b.dev_minor;
}

bool resolve(const std::vector<MapEntry>& maps, Symbols& out) {
    const auto base = static_cast<uintptr_t>(getauxval(AT_BASE));
    const auto* map = containing(maps, base, sizeof(Elf64_Ehdr));
    if (!map || !map->path.ends_with("/linker64") || !map->inode || map->offset != 0 || map->start != base) return false;
    ScopedFd fd(open(map->path.c_str(), O_RDONLY | O_CLOEXEC));
    struct stat st{};
    if (!fd.valid() || fstat(fd.get(), &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > kMaxImage ||
        static_cast<uint64_t>(st.st_ino) != map->inode || major(st.st_dev) != map->dev_major || minor(st.st_dev) != map->dev_minor) return false;
    std::vector<uint8_t> bytes(static_cast<size_t>(st.st_size));
    size_t done = 0;
    while (done < bytes.size()) {
        const auto n = TEMP_FAILURE_RETRY(pread64(fd.get(), bytes.data() + done, bytes.size() - done, static_cast<off64_t>(done)));
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    Elf64_Ehdr eh{};
    if (!get(bytes, 0, eh) || std::memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_type != ET_DYN || eh.e_shentsize != sizeof(Elf64_Shdr) ||
        eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 256 || eh.e_shnum == 0 ||
        !range(eh.e_shoff, static_cast<size_t>(eh.e_shnum) * sizeof(Elf64_Shdr), bytes.size()) ||
        !range(eh.e_phoff, static_cast<size_t>(eh.e_phnum) * sizeof(Elf64_Phdr), bytes.size())) return false;
#if defined(__aarch64__)
    if (eh.e_machine != EM_AARCH64) return false;
#elif defined(__x86_64__)
    if (eh.e_machine != EM_X86_64) return false;
#else
    return false;
#endif
    uintptr_t bias = 0;
    bool have_bias = false;
    for (size_t i = 0; i < eh.e_phnum; ++i) {
        Elf64_Phdr ph{}; get(bytes, eh.e_phoff + i * sizeof(ph), ph);
        if (ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz >= sizeof(eh) && ph.p_vaddr <= base) {
            bias = base - ph.p_vaddr; have_bias = true; break;
        }
    }
    if (!have_bias) return false;
    auto assign = [&](uintptr_t& slot, const Elf64_Sym& sym, size_t size) {
        if (sym.st_size != size || sym.st_value > std::numeric_limits<uintptr_t>::max() - bias) return false;
        const auto addr = bias + sym.st_value;
        const auto* region = containing(maps, addr, size);
        // A linker data symbol may reside in a named zero-fill BSS mapping.
        if (!region || (!same_file(*map, *region) && region->path != "[anon:.bss]")) return false;
        if (slot && slot != addr) return false;
        slot = addr; return true;
    };
    for (size_t i = 0; i < eh.e_shnum; ++i) {
        Elf64_Shdr table{}, strings{}; get(bytes, eh.e_shoff + i * sizeof(table), table);
        if (table.sh_type != SHT_SYMTAB) continue;
        if (table.sh_entsize != sizeof(Elf64_Sym) || table.sh_size % sizeof(Elf64_Sym) || table.sh_link >= eh.e_shnum ||
            !range(table.sh_offset, table.sh_size, bytes.size()) ||
            !get(bytes, eh.e_shoff + table.sh_link * sizeof(strings), strings) || strings.sh_type != SHT_STRTAB ||
            !range(strings.sh_offset, strings.sh_size, bytes.size())) return false;
        for (size_t pos = 0; pos < table.sh_size; pos += sizeof(Elf64_Sym)) {
            Elf64_Sym sym{}; get(bytes, table.sh_offset + pos, sym);
            if (ELF64_ST_TYPE(sym.st_info) != STT_OBJECT || sym.st_shndx == SHN_UNDEF || sym.st_shndx >= eh.e_shnum || sym.st_name >= strings.sh_size) continue;
            const auto* start = reinterpret_cast<const char*>(bytes.data() + strings.sh_offset + sym.st_name);
            const auto* end = static_cast<const char*>(std::memchr(start, 0, strings.sh_size - sym.st_name));
            if (!end) return false;
            std::string_view name(start, end - start);
            switch (classify_private_linker_symbol(name)) {
                case LinkerPrivateSymbol::kAllocator:
                    if (!assign(out.allocator, sym, sizeof(Allocator))) return false;
                    break;
                case LinkerPrivateSymbol::kOldList:
                case LinkerPrivateSymbol::kListHead:
                    if (!assign(out.head, sym, sizeof(uintptr_t))) return false;
                    out.old_head = classify_private_linker_symbol(name) == LinkerPrivateSymbol::kOldList;
                    break;
                case LinkerPrivateSymbol::kMain:
                    if (!assign(out.main, sym, sizeof(uintptr_t))) return false;
                    break;
                case LinkerPrivateSymbol::kLinker:
                    if (!assign(out.linker, sym, sizeof(uintptr_t))) return false;
                    break;
                case LinkerPrivateSymbol::kVdso:
                    if (!assign(out.vdso, sym, sizeof(uintptr_t))) return false;
                    break;
                case LinkerPrivateSymbol::kUnknown:
                    break;
            }
        }
    }
    return out.allocator && out.head && out.main && out.linker && out.vdso;
}

struct Node { uintptr_t address; SoinfoPrefix prefix; };
struct Scan {
    const std::vector<MapEntry>& maps;
    const Symbols& symbols;
    PipeMemoryReader reader;
    std::vector<Node> nodes;
    std::vector<uintptr_t> pages;
    std::vector<std::pair<uintptr_t, size_t>> public_phdrs;
    std::vector<std::string> names;
    Allocator allocator{};
    uintptr_t main{}, linker{}, vdso{};
    bool started{}, valid{};
    Scan(const std::vector<MapEntry>& m, const Symbols& s) : maps(m), symbols(s) {}
};

bool collect_private(Scan& s) {
    uintptr_t head{};
    if (!read(s.reader, s.maps, s.symbols.allocator, s.allocator) ||
        !read(s.reader, s.maps, s.symbols.head, head) || !read(s.reader, s.maps, s.symbols.main, s.main) ||
        !read(s.reader, s.maps, s.symbols.linker, s.linker) || !read(s.reader, s.maps, s.symbols.vdso, s.vdso) ||
        !head || !s.main || !s.linker || s.allocator.block_size < sizeof(SoinfoPrefix) ||
        s.allocator.block_size > 65536 || s.allocator.block_size % alignof(uintptr_t) ||
        !s.allocator.allocated || s.allocator.allocated > kMaxObjects) return false;
    std::set<uintptr_t> seen;
    for (auto page = s.allocator.page_list; page;) {
        if (s.pages.size() == kMaxObjects || !seen.insert(page).second) return false;
        const auto* m = containing(s.maps, page, sizeof(uintptr_t));
        if (!m || m->inode || m->path != "[anon:linker_alloc]" || page % static_cast<uintptr_t>(getpagesize())) return false;
        s.pages.push_back(page);
        uintptr_t next{};
        if (!read(s.reader, s.maps, page, next)) return false;
        page = next;
    }
    if (s.pages.empty()) return false;
    std::reverse(s.pages.begin(), s.pages.end());
    seen.clear();
    for (auto node = head; node;) {
        if (s.nodes.size() == kMaxObjects || !seen.insert(node).second || node % alignof(uintptr_t)) return false;
        SoinfoPrefix prefix{};
        if (!read(s.reader, s.maps, node, prefix)) return false;
        s.nodes.push_back({node, prefix});
        node = prefix.next;
    }
    return seen.contains(s.main) && seen.contains(s.linker);
}
int collect(dl_phdr_info* info, size_t, void* raw) {
    auto& scan = *static_cast<Scan*>(raw);
    if (!scan.started) { scan.started = true; scan.valid = collect_private(scan); }
    if (!scan.valid || !info || scan.public_phdrs.size() == kMaxObjects) { scan.valid = false; return 1; }
    scan.public_phdrs.emplace_back(reinterpret_cast<uintptr_t>(info->dlpi_phdr), info->dlpi_phnum);
    scan.names.emplace_back(info->dlpi_name ? info->dlpi_name : "");
    return 0;
}
#endif
} // namespace

std::vector<Finding> inspect_legacy_allocator(const std::vector<MapEntry>& maps) {
#if defined(__LP64__)
    Symbols symbols{};
    if (!resolve(maps, symbols)) return note("Soinfo allocator unavailable", "Exact linker symbol table or mapped ELF identity unavailable.",
        copy::AllocatorUnavailable(), copy::AllocatorDetailSymbolsIdentityUnavailable(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    Scan scan{maps, symbols};
    if (!scan.reader.available() || dl_iterate_phdr(collect, &scan) || !scan.valid || scan.nodes.size() != scan.public_phdrs.size()) {
        return note("Soinfo allocator unavailable", "Private list or allocator layout could not be validated against the public loader view.",
            copy::AllocatorUnavailable(), copy::AllocatorDetailLayoutUnavailable(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    // Validate the private ABI prefix against the full public sequence before interpreting slots.
    for (size_t i = 0; i < scan.nodes.size(); ++i) {
        const auto& n = scan.nodes[i];
        if (std::pair<uintptr_t, size_t>{n.prefix.phdr, n.prefix.phnum} != scan.public_phdrs[i]) {
            return note("Soinfo allocator unavailable", "Private soinfo prefix did not match dl_iterate_phdr.",
                copy::AllocatorUnavailable(), copy::AllocatorDetailPrefixMismatch(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
        }
    }
    // NativeTest FindUnload starts from solist->next(), not from solist.
    // Match its expected page+16+slot*block_size addresses exactly, and
    // only elevate its verified sFoundInjection bit4 branch to HIGH.
    std::vector<UnloadOrderEntry> original_list;
    for (size_t i = 1; i < scan.nodes.size(); ++i) {
        original_list.push_back({scan.nodes[i].address, scan.names[i]});
    }
    const auto original = compare_nativetest_unload_order(
        scan.pages, scan.allocator.block_size, original_list);

    size_t allocated = 0, gaps = 0, prev_page = 0, prev_slot = 0;
    bool previous = false, early = true, android = false, soundpool = false;
    for (size_t i = 0; i < scan.nodes.size(); ++i) {
        const auto addr = scan.nodes[i].address;
        if (addr == scan.linker) continue; // static linker object, not allocator-owned
        ++allocated;
        size_t page_index = scan.pages.size(), slot = 0;
        for (size_t p = 0; p < scan.pages.size(); ++p) {
            const auto page = scan.pages[p];
            if (addr < page || addr - page < kPageHeader || addr - page >= kMaxAllocation) continue;
            const auto* region = containing(maps, page, sizeof(uintptr_t));
            if (!region || addr >= region->end || scan.allocator.block_size > region->end - addr) continue;
            // Adjacent allocation mappings can merge; take the closest preceding page.
            if (page_index != scan.pages.size() && page < scan.pages[page_index]) continue;
            if ((addr - page - kPageHeader) % scan.allocator.block_size) continue;
            page_index = p; slot = (addr - page - kPageHeader) / scan.allocator.block_size;
        }
        if (page_index == scan.pages.size()) return note("Soinfo allocator unavailable",
            "Object not on a validated allocator slot; layout or mapping changed.",
            copy::AllocatorUnavailable(), copy::AllocatorDetailSlotUnvalidated(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
        if (early) {
            if ((!previous && (page_index != 0 || slot != 0)) ||
                (previous && ((page_index == prev_page && slot != prev_slot + 1) ||
                (page_index != prev_page && (page_index != prev_page + 1 || slot != 0))))) ++gaps;
            previous = true; prev_page = page_index; prev_slot = slot;
            android |= std::string_view(scan.names[i]).ends_with("/libandroid.so");
            soundpool |= std::string_view(scan.names[i]).ends_with("/libsoundpool.so");
            early = !(android && soundpool);
        }
    }
    if (allocated != scan.allocator.allocated) return note("Soinfo allocator unavailable",
        "Allocator object count did not match the validated live list.",
        copy::AllocatorUnavailable(), copy::AllocatorDetailCountMismatch(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    if (original.verdict == UnloadOrderVerdict::kMismatch) {
        // This is the branch that sets NativeTest sFoundInjection |= 4;
        // the older Duck gap heuristic is *not* used as equivalent evidence.
        return note("NativeTest FindUnload abnormal soinfo address",
            "Verified original order mismatch at index=" + std::to_string(original.index) +
            "; expected=" + std::to_string(original.expected) +
            ", actual=" + std::to_string(original.actual) +
            ". Original NativeTest sFoundInjection bit4 condition.",
            copy::AllocatorFindunloadAbnormal(),
            copy::AllocatorDetailAbnormalAddress(std::to_string(original.index), std::to_string(original.expected), std::to_string(original.actual)),
            FindingSeverity::kHigh);
    }
    if (early) return note("Soinfo allocator partial coverage",
        "Both NativeTest early-library boundaries were not loaded; no early-order conclusion.",
        copy::AllocatorPartialCoverage(), copy::AllocatorDetailPartialCoverage(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    if (original.verdict == UnloadOrderVerdict::kUnavailable ||
        original.verdict == UnloadOrderVerdict::kPartial) {
        return note("NativeTest FindUnload unavailable",
            "Exact first-page identity or early-sentinel coverage not verified; " +
            std::to_string(gaps) + " Duck-specific order gap(s) are diagnostic only.",
            copy::AllocatorFindunloadUnavailable(), copy::AllocatorDetailFindunloadUnavailable(std::to_string(gaps)),
            FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    return note(gaps ? "Soinfo allocator order gaps" : "Soinfo allocator order observed",
        "Validated " + std::to_string(allocated) + " objects, " + std::to_string(scan.pages.size()) + " pages, " +
        "list ABI=" + std::string(symbols.old_head ? "solist" : "solist_head") + ", " +
        std::to_string(gaps) + " early allocation-order gap(s). Normal unload/reuse can also cause gaps; diagnostic only.",
        gaps ? copy::AllocatorOrderGaps() : copy::AllocatorOrderObserved(),
        copy::AllocatorDetailOrder(std::to_string(allocated), std::to_string(scan.pages.size()),
            std::string(symbols.old_head ? "solist" : "solist_head"), std::to_string(gaps)));
#else
    (void)maps;
    return note("Soinfo allocator unsupported ABI", "Private layout validated only for 64-bit Android.",
        copy::AllocatorUnsupportedAbi(), copy::AllocatorDetailUnsupportedAbi(), FindingSeverity::kLow, FindingCoverage::kNotApplicable);
#endif
}
} // namespace duckdetector::memory
