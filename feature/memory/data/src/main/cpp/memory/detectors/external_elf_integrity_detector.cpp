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

#include "memory/detectors/external_elf_integrity_detector.h"

#include "common/pipe_memory_reader.h"
#include "memory/common/maps_reader.h"
#include "memory/detectors/external_process_crc.h"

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
#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace duckdetector::memory {
    namespace {

        constexpr size_t kMaxElfFileBytes = 32U * 1024U * 1024U;

        struct SegmentTarget {
            std::string path;
            std::string label;
            std::uintptr_t mem_start = 0;
            size_t length = 0;
            std::uint32_t disk_crc = 0;
            std::uint32_t inproc_crc = 0;
            bool inproc_ok = false;
        };

        size_t page_size_bytes() {
            const long raw = ::sysconf(_SC_PAGESIZE);
            return raw > 0 ? static_cast<size_t>(raw) : 4096U;
        }

        bool is_target_library(const MapEntry &entry) {
            if (!entry.readable || !entry.executable || entry.writable || entry.inode == 0) {
                return false;
            }
            if (!is_system_path(entry.path) || entry.path.find("(deleted)") != std::string::npos) {
                return false;
            }
            const std::string base = basename_of(entry.path);
            return base == "libc.so" || base == "libart.so" || base == "linker64" || base == "linker";
        }

        bool read_verified_elf(const MapEntry &entry, std::vector<std::uint8_t> *out) {
            const int fd = static_cast<int>(::syscall(
                    __NR_openat, AT_FDCWD, entry.path.c_str(), O_RDONLY | O_CLOEXEC, 0));
            if (fd < 0) {
                return false;
            }
            struct stat st{};
            if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                major(st.st_dev) != entry.dev_major ||
                minor(st.st_dev) != entry.dev_minor ||
                static_cast<std::uint64_t>(st.st_ino) != entry.inode ||
                st.st_size <= 0 || static_cast<size_t>(st.st_size) > kMaxElfFileBytes) {
                (void) ::syscall(__NR_close, fd);
                return false;
            }

            out->resize(static_cast<size_t>(st.st_size));
            size_t done = 0;
            while (done < out->size()) {
                const ssize_t n = ::syscall(__NR_read, fd, out->data() + done, out->size() - done);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    (void) ::syscall(__NR_close, fd);
                    return false;
                }
                if (n == 0) break;
                done += static_cast<size_t>(n);
            }
            (void) ::syscall(__NR_close, fd);
            return done == out->size();
        }

        bool compute_pipe_crc(
                common::PipeMemoryReader &reader,
                const std::uintptr_t start,
                const size_t length,
                std::uint32_t *out_crc
        ) {
            std::uint8_t buf[4096];
            std::uint32_t crc = 0;
            size_t done = 0;
            while (done < length) {
                const size_t step = std::min(sizeof(buf), length - done);
                if (!reader.read(start + done, step, buf)) {
                    return false;
                }
                crc = update_crc32_bytes(crc, buf, step);
                done += step;
            }
            *out_crc = crc;
            return true;
        }

        std::string hex_crc(const std::uint32_t crc) {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "0x%08X", crc);
            return std::string(buf);
        }

    }  // namespace

    void detect_external_elf_integrity(
            const std::vector<MapEntry> &maps,
            HookSignals *signals
    ) {
        if (signals == nullptr) return;
        const size_t pg = page_size_bytes();
        common::PipeMemoryReader pipe_reader;
        std::set<std::string> visited_paths;
        std::vector<SegmentTarget> targets;

        for (const MapEntry &entry: maps) {
            if (!is_target_library(entry) || !visited_paths.insert(entry.path).second) {
                continue;
            }
            std::vector<std::uint8_t> elf;
            if (!read_verified_elf(entry, &elf) || elf.size() < sizeof(ElfW(Ehdr))) {
                continue;
            }
            const auto *ehdr = reinterpret_cast<const ElfW(Ehdr) *>(elf.data());
            if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
                ehdr->e_phentsize != sizeof(ElfW(Phdr)) || ehdr->e_phnum == 0) {
                continue;
            }
            const auto phoff = static_cast<size_t>(ehdr->e_phoff);
            const size_t phbytes = static_cast<size_t>(ehdr->e_phnum) * sizeof(ElfW(Phdr));
            if (phoff > elf.size() || phbytes > elf.size() - phoff) continue;

            const auto *phdrs = reinterpret_cast<const ElfW(Phdr) *>(elf.data() + phoff);
            for (const MapEntry &seg: maps) {
                if (seg.path != entry.path || !is_target_library(seg)) continue;
                for (size_t i = 0; i < ehdr->e_phnum; ++i) {
                    const ElfW(Phdr) &ph = phdrs[i];
                    if (ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0 ||
                        (ph.p_flags & PF_W) != 0 || ph.p_filesz == 0) {
                        continue;
                    }
                    const std::uint64_t ph_page =
                            static_cast<std::uint64_t>(ph.p_offset) & ~(static_cast<std::uint64_t>(pg) - 1U);
                    if (seg.offset != ph_page) continue;
                    const auto lead = static_cast<size_t>(ph.p_offset - ph_page);
                    if (seg.end <= seg.start + lead) continue;
                    const std::uintptr_t mem_start = seg.start + lead;
                    const size_t len = std::min(
                            static_cast<size_t>(seg.end - mem_start),
                            static_cast<size_t>(ph.p_filesz));
                    if (len == 0 || ph.p_offset > elf.size() || len > elf.size() - ph.p_offset) {
                        continue;
                    }

                    SegmentTarget target{
                            .path = seg.path,
                            .label = basename_of(seg.path),
                            .mem_start = mem_start,
                            .length = len,
                            .disk_crc = update_crc32_bytes(0, elf.data() + ph.p_offset, len),
                    };
                    if (pipe_reader.available()) {
                        target.inproc_ok = compute_pipe_crc(
                                pipe_reader, mem_start, len, &target.inproc_crc);
                    }
                    targets.push_back(std::move(target));
                    break;
                }
            }
        }

        signals->elf_text_checked_count = static_cast<int>(targets.size());
        if (targets.empty()) return;

        std::vector<ExternalCrcSpec> specs;
        specs.reserve(targets.size());
        for (const SegmentTarget &t: targets) {
            specs.push_back(ExternalCrcSpec{t.mem_start, t.length});
        }

        ExternalCrcResponse ext{};
        const bool ext_readable = verify_crc_from_child_process(specs, &ext) && ext.read_errno == 0;
        if (ext_readable) {
            for (std::uint32_t i = 0; i < ext.count && i < kMaxExternalTargets; ++i) {
                if (ext.ok[i] != 0) {
                    signals->external_view_available = true;
                    break;
                }
            }
        }

        for (size_t i = 0; i < targets.size(); ++i) {
            const SegmentTarget &t = targets[i];
            const bool inproc_diff = t.inproc_ok && (t.inproc_crc != t.disk_crc);
            const bool ext_ok = ext_readable && i < ext.count && ext.ok[i] != 0;
            const bool ext_diff = ext_ok && (ext.crcs[i] != t.disk_crc);

            if (ext_diff) {
                signals->external_view_modified = true;
                signals->elf_text_modified = true;
                signals->inline_hook = true;
                std::ostringstream detail;
                detail << t.path << " executable PT_LOAD (" << t.length << " bytes @ 0x"
                       << std::hex << t.mem_start << std::dec << ") external process_vm_readv CRC "
                       << hex_crc(ext.crcs[i]) << " != disk CRC " << hex_crc(t.disk_crc);
                if (!inproc_diff && t.inproc_ok) {
                    detail << " (in-process read matched disk)";
                }
                signals->findings.push_back(Finding{
                        .section = "HOOK",
                        .category = "ELF_EXTERNAL_VIEW",
                        .label = "External process_vm_readv CRC mismatch (" + t.label + ")",
                        .detail = detail.str(),
                        .severity = FindingSeverity::kCritical,
                });
            } else if (inproc_diff) {
                signals->elf_text_modified = true;
                signals->inline_hook = true;
                std::ostringstream detail;
                detail << t.path << " executable PT_LOAD (" << t.length << " bytes @ 0x"
                       << std::hex << t.mem_start << std::dec << ") memory CRC "
                       << hex_crc(t.inproc_crc) << " != disk CRC " << hex_crc(t.disk_crc);
                signals->findings.push_back(Finding{
                        .section = "HOOK",
                        .category = "ELF_INTEGRITY",
                        .label = "Executable segment CRC mismatch (" + t.label + ")",
                        .detail = detail.str(),
                        .severity = FindingSeverity::kHigh,
                });
            }
        }
    }

}  // namespace duckdetector::memory
