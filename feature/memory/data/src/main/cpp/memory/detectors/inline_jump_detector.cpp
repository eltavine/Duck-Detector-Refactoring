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

#include "memory/detectors/inline_jump_detector.h"

#include "common/pipe_memory_reader.h"
#include "memory/common/maps_reader.h"
#include "memory/common/native_copy.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace duckdetector::memory {
#if defined(__aarch64__)
    namespace {

        constexpr size_t kMaxScannedSegmentBytes = 16U * 1024U * 1024U;
        constexpr size_t kMaxElfFileBytes = 32U * 1024U * 1024U;
        constexpr size_t kMaxSectionHeaders = 1024U;
        constexpr size_t kScanChunkBytes = 4096U;
        constexpr size_t kMaxJumpFindings = 16U;

        struct UntrustedExecRange {
            std::uintptr_t start = 0;
            std::uintptr_t end = 0;
            std::string tag;
        };

        struct CodeScanRange {
            std::uintptr_t start = 0;
            std::uintptr_t end = 0;
        };

        bool is_untrusted_exec_target(const MapEntry &entry, std::string *out_tag) {
            if (!entry.executable || is_benign_art_code_cache_path(entry.path)) return false;
            if (entry.path.empty()) {
                *out_tag = "[anonymous]";
                return true;
            }
            if (is_anonymous_path(entry.path)) {
                *out_tag = entry.path;
                return true;
            }
            const std::string lowered = to_lower_ascii(entry.path);
            if (lowered.rfind("/memfd:", 0) == 0 || lowered.rfind("memfd:", 0) == 0 ||
                lowered.rfind("/dev/ashmem", 0) == 0) {
                *out_tag = entry.path;
                return true;
            }
            return false;
        }

        bool is_scannable_named_code_segment(const MapEntry &entry) {
            if (!entry.readable || !entry.executable || entry.path.empty()) return false;
            if (entry.end <= entry.start || (entry.end - entry.start) > kMaxScannedSegmentBytes) {
                return false;
            }
            if (is_anonymous_path(entry.path) || is_benign_art_code_cache_path(entry.path)) {
                return false;
            }
            const std::string lowered = to_lower_ascii(entry.path);
            if (lowered.find(".vdex") != std::string::npos ||
                lowered.find(".odex") != std::string::npos ||
                lowered.find(".oat") != std::string::npos) {
                return false;
            }
            const std::string base = basename_of(lowered);
            return lowered.find(".so") != std::string::npos ||
                   base == "linker64" || base == "linker";
        }

        bool is_core_system_elf(const MapEntry &entry) {
            if (entry.inode == 0 || !is_system_path(entry.path) ||
                entry.path.find("(deleted)") != std::string::npos) {
                return false;
            }
            const std::string base = basename_of(entry.path);
            return base == "libc.so" || base == "libart.so" ||
                   base == "linker64" || base == "linker";
        }

        bool pread_exact(const int fd, void *dst, const size_t len, const std::uint64_t off) {
            auto *bytes = static_cast<std::uint8_t *>(dst);
            size_t done = 0;
            while (done < len) {
                const ssize_t n = ::pread(
                        fd, bytes + done, len - done, static_cast<off_t>(off + done));
                if (n < 0) {
                    if (errno == EINTR) continue;
                    return false;
                }
                if (n == 0) return false;
                done += static_cast<size_t>(n);
            }
            return true;
        }

        // Resolves SHF_EXECINSTR SHT_PROGBITS sections from the verified on-disk ELF so bare B/BL
        // decoding never scans .rodata or constant pools merged into --no-rosegment PT_LOAD VMAs.
        bool resolve_verified_exec_section_ranges(
                const MapEntry &entry, std::vector<CodeScanRange> *out) {
            out->clear();
            const int fd = static_cast<int>(::syscall(
                    __NR_openat, AT_FDCWD, entry.path.c_str(), O_RDONLY | O_CLOEXEC, 0));
            if (fd < 0) return false;

            struct stat st{};
            const bool stat_ok = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                                 major(st.st_dev) == entry.dev_major &&
                                 minor(st.st_dev) == entry.dev_minor &&
                                 static_cast<std::uint64_t>(st.st_ino) == entry.inode &&
                                 st.st_size > 0 && static_cast<size_t>(st.st_size) <= kMaxElfFileBytes;
            if (!stat_ok) {
                (void) ::syscall(__NR_close, fd);
                return false;
            }
            const auto file_size = static_cast<std::uint64_t>(st.st_size);

            ElfW(Ehdr) ehdr{};
            if (file_size < sizeof(ehdr) || !pread_exact(fd, &ehdr, sizeof(ehdr), 0) ||
                std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
                ehdr.e_shentsize != sizeof(ElfW(Shdr)) ||
                ehdr.e_shnum == 0 || ehdr.e_shnum > kMaxSectionHeaders) {
                (void) ::syscall(__NR_close, fd);
                return false;
            }
            const std::uint64_t shbytes =
                    static_cast<std::uint64_t>(ehdr.e_shnum) * sizeof(ElfW(Shdr));
            if (ehdr.e_shoff > file_size || shbytes > file_size - ehdr.e_shoff) {
                (void) ::syscall(__NR_close, fd);
                return false;
            }

            std::vector<ElfW(Shdr)> shdrs(ehdr.e_shnum);
            const bool read_ok = pread_exact(
                    fd, shdrs.data(), static_cast<size_t>(shbytes), ehdr.e_shoff);
            (void) ::syscall(__NR_close, fd);
            if (!read_ok) return false;

            const std::uint64_t seg_size = static_cast<std::uint64_t>(entry.end - entry.start);
            if (entry.offset > std::numeric_limits<std::uint64_t>::max() - seg_size) return false;
            const std::uint64_t seg_file_start = entry.offset;
            const std::uint64_t seg_file_end = entry.offset + seg_size;

            std::vector<CodeScanRange> raw;
            for (const ElfW(Shdr) &sh: shdrs) {
                if (sh.sh_type != SHT_PROGBITS || (sh.sh_flags & SHF_EXECINSTR) == 0 ||
                    sh.sh_size < 4U) continue;
                if (sh.sh_offset > file_size || sh.sh_size > file_size - sh.sh_offset) continue;
                const std::uint64_t lo = std::max(
                        static_cast<std::uint64_t>(sh.sh_offset), seg_file_start);
                const std::uint64_t hi = std::min(
                        static_cast<std::uint64_t>(sh.sh_offset + sh.sh_size), seg_file_end);
                if (hi <= lo) continue;
                const std::uintptr_t va_start =
                        (entry.start + static_cast<std::uintptr_t>(lo - seg_file_start) + 3U) &
                        ~static_cast<std::uintptr_t>(3U);
                const std::uintptr_t va_end =
                        (entry.start + static_cast<std::uintptr_t>(hi - seg_file_start)) &
                        ~static_cast<std::uintptr_t>(3U);
                if (va_end > va_start) raw.push_back({va_start, va_end});
            }
            if (raw.empty()) return false;

            std::sort(raw.begin(), raw.end(), [](const CodeScanRange &a, const CodeScanRange &b) {
                return a.start < b.start;
            });
            for (const CodeScanRange &r: raw) {
                if (!out->empty() && r.start <= out->back().end) {
                    out->back().end = std::max(out->back().end, r.end);
                } else {
                    out->push_back(r);
                }
            }
            return !out->empty();
        }

        const UntrustedExecRange *find_untrusted_target(
                const std::vector<UntrustedExecRange> &ranges, const std::uintptr_t address) {
            for (const UntrustedExecRange &range: ranges) {
                if (address >= range.start && address < range.end) return &range;
            }
            return nullptr;
        }

        std::int64_t sign_extend(const std::uint64_t value, const unsigned int bits) {
            const unsigned int shift = 64U - bits;
            return static_cast<std::int64_t>(value << shift) >> shift;
        }

        bool decode_arm64_branch_target(
                common::PipeMemoryReader &reader, const std::uintptr_t pc,
                const std::uint32_t insn, const bool allow_direct_branch,
                const bool has_prev1, const std::uint32_t prev1,
                const bool has_prev2, const std::uint32_t prev2,
                std::uintptr_t *out_target, const char **out_pattern) {
            if (allow_direct_branch && (insn & 0x7C000000U) == 0x14000000U) {
                const std::int64_t rel = sign_extend(insn & 0x03FFFFFFU, 26) << 2;
                *out_target = static_cast<std::uintptr_t>(static_cast<std::int64_t>(pc) + rel);
                *out_pattern = ((insn >> 31U) != 0) ? "BL" : "B";
                return true;
            }

            std::uint32_t reg = 0;
            if (insn == 0xD61F0200U) reg = 16U;
            else if (insn == 0xD61F0220U) reg = 17U;
            else return false;
            if (!has_prev1) return false;

            if ((prev1 & 0xFF00001FU) == (0x58000000U | reg)) {
                const std::int64_t rel = sign_extend((prev1 >> 5U) & 0x7FFFFU, 19) << 2;
                const auto lit_addr = static_cast<std::uintptr_t>(
                        static_cast<std::int64_t>(pc - 4U) + rel);
                std::uint64_t raw_target = 0;
                if (!reader.read(lit_addr, sizeof(raw_target),
                                 reinterpret_cast<std::uint8_t *>(&raw_target))) return false;
                *out_target = static_cast<std::uintptr_t>(raw_target & 0x00FFFFFFFFFFFFFFULL);
                *out_pattern = "LDR+BR";
                return true;
            }

            auto try_adr = [&](const std::uint32_t cand, const std::uintptr_t cand_pc) -> bool {
                if ((cand & 0x9F00001FU) != (0x10000000U | reg)) return false;
                const std::uint64_t immlo = (cand >> 29U) & 0x3U;
                const std::uint64_t immhi = (cand >> 5U) & 0x7FFFFU;
                const std::int64_t rel = sign_extend((immhi << 2U) | immlo, 21);
                *out_target = static_cast<std::uintptr_t>(static_cast<std::int64_t>(cand_pc) + rel);
                *out_pattern = "ADR+BR";
                return true;
            };
            if (try_adr(prev1, pc - 4U) || (has_prev2 && try_adr(prev2, pc - 8U))) return true;

            if (has_prev2 && (prev2 & 0x9F00001FU) == (0x90000000U | reg)) {
                const std::uint64_t immlo = (prev2 >> 29U) & 0x3U;
                const std::uint64_t immhi = (prev2 >> 5U) & 0x7FFFFU;
                const std::int64_t page_rel = sign_extend((immhi << 2U) | immlo, 21) << 12;
                const auto page_base = static_cast<std::uintptr_t>(
                        static_cast<std::int64_t>((pc - 8U) & ~static_cast<std::uintptr_t>(0xFFFU)) +
                        page_rel);
                if ((prev1 & 0xFF8003FFU) == (0x91000000U | (reg << 5U) | reg)) {
                    std::uint64_t imm12 = (prev1 >> 10U) & 0xFFFU;
                    if (((prev1 >> 22U) & 0x3U) == 1U) imm12 <<= 12U;
                    *out_target = page_base + static_cast<std::uintptr_t>(imm12);
                    *out_pattern = "ADRP+ADD+BR";
                    return true;
                }
            }
            return false;
        }

        std::string hex_no_prefix(const std::uintptr_t value) {
            std::ostringstream output;
            output << std::hex << value;
            return output.str();
        }

    }  // namespace
#endif

    void detect_cross_segment_inline_jumps(
            const std::vector<MapEntry> &maps, CodeIntegritySignals *signals) {
        if (signals == nullptr) return;
#if !defined(__aarch64__)
        (void) maps;
        signals->jump_scan_supported = false;
        signals->jump_scan_available = false;
        return;
#else
        signals->jump_scan_supported = true;
        common::PipeMemoryReader reader;
        if (!reader.available()) {
            signals->jump_scan_available = false;
            return;
        }
        signals->jump_scan_available = true;

        std::vector<UntrustedExecRange> untrusted_ranges;
        for (const MapEntry &entry: maps) {
            std::string tag;
            if (is_untrusted_exec_target(entry, &tag)) {
                untrusted_ranges.push_back({entry.start, entry.end, std::move(tag)});
            }
        }
        if (untrusted_ranges.empty()) return;

        std::vector<std::uint8_t> chunk(kScanChunkBytes);
        std::set<std::uintptr_t> seen_sites;
        int jump_hits = 0;

        for (const MapEntry &entry: maps) {
            if (static_cast<size_t>(jump_hits) >= kMaxJumpFindings) break;
            if (!is_scannable_named_code_segment(entry)) continue;

            std::vector<CodeScanRange> scan_ranges;
            bool allow_direct_branch = false;
            if (is_core_system_elf(entry) &&
                resolve_verified_exec_section_ranges(entry, &scan_ranges)) {
                allow_direct_branch = true;
            } else {
                scan_ranges.push_back({entry.start, entry.end});
            }

            const std::string source_name = basename_of(entry.path);
            for (const CodeScanRange &range: scan_ranges) {
                if (static_cast<size_t>(jump_hits) >= kMaxJumpFindings) break;
                const size_t range_size = static_cast<size_t>(range.end - range.start);
                bool has_prev1 = false, has_prev2 = false;
                std::uint32_t prev1 = 0, prev2 = 0;

                for (size_t off = 0;
                     off < range_size && static_cast<size_t>(jump_hits) < kMaxJumpFindings;
                     off += kScanChunkBytes) {
                    const size_t step =
                            std::min(kScanChunkBytes, range_size - off) & ~static_cast<size_t>(3U);
                    if (step < 4U) break;
                    if (!reader.read(range.start + off, step, chunk.data())) {
                        has_prev1 = false;
                        has_prev2 = false;
                        continue;
                    }

                    const auto *insns = reinterpret_cast<const std::uint32_t *>(chunk.data());
                    const size_t count = step / 4U;
                    for (size_t idx = 0; idx < count; ++idx) {
                        const std::uint32_t insn = insns[idx];
                        const std::uintptr_t pc = range.start + off + idx * 4U;
                        std::uintptr_t target = 0;
                        const char *pattern = nullptr;
                        if (decode_arm64_branch_target(
                                reader, pc, insn, allow_direct_branch,
                                has_prev1, prev1, has_prev2, prev2, &target, &pattern)) {
                            const UntrustedExecRange *hit =
                                    find_untrusted_target(untrusted_ranges, target);
                            if (hit != nullptr && seen_sites.insert(pc).second) {
                                ++jump_hits;
                                signals->cross_segment_jump = true;
                                std::ostringstream detail;
                                detail << source_name << "+0x" << std::hex << (pc - entry.start)
                                       << " (" << pattern << ") -> 0x" << target
                                       << " in " << hit->tag;
                                signals->findings.push_back(Finding{
                                        .section = "INTEGRITY",
                                        .category = "INLINE_JUMP",
                                        .label = "Cross-segment jump to untrusted exec memory",
                                        .detail = detail.str(),
                                        .severity = FindingSeverity::kHigh,
                                        .label_copy = copy::InlineJumpCrossSegmentUntrusted(),
                                        .detail_copy = copy::InlineJumpDetailTarget(
                                                source_name, hex_no_prefix(pc - entry.start), pattern,
                                                hex_no_prefix(target), hit->tag),
                                });
                                if (static_cast<size_t>(jump_hits) >= kMaxJumpFindings) break;
                            }
                        }
                        prev2 = prev1;
                        has_prev2 = has_prev1;
                        prev1 = insn;
                        has_prev1 = true;
                    }
                }
            }
        }
        signals->cross_segment_jump_count = jump_hits;
#endif
    }

}  // namespace duckdetector::memory
