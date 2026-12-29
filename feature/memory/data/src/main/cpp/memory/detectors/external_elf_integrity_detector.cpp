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
#include "memory/common/native_copy.h"
#include "memory/detectors/external_process_crc.h"

#include <dlfcn.h>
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
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace duckdetector::memory {
    namespace {

        constexpr size_t kMaxElfFileBytes = 32U * 1024U * 1024U;

        struct SegmentTarget {
            size_t segment_id = 0;
            std::string path;
            std::string label;
            std::uintptr_t mem_start = 0;
            size_t length = 0;
            std::uint32_t disk_crc = 0;
            std::uint32_t inproc_crc = 0;
            bool inproc_ok = false;
        };

        std::string resolve_own_shared_library_path() {
            Dl_info self{};
            if (::dladdr(reinterpret_cast<void *>(&detect_external_elf_integrity), &self) == 0 ||
                self.dli_fname == nullptr) {
                return {};
            }
            std::string path(self.dli_fname);
            if (path.ends_with(".so")) {
                return path;
            }
            return {};
        }

        bool is_target_library_mapping(
                const MapEntry &entry,
                const bool require_system_path,
                const std::string &own_so_path
        ) {
            if (!entry.executable || entry.writable || entry.inode == 0) {
                return false;
            }
            if (entry.path.find("(deleted)") != std::string::npos) {
                return false;
            }
            const bool is_own_so = !own_so_path.empty() && entry.path == own_so_path;
            if (is_own_so) {
                return true;
            }
            if (require_system_path && !is_system_path(entry.path)) {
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

        std::string hex_value(const std::uintptr_t value) {
            std::ostringstream out;
            out << std::hex << value;
            return out.str();
        }

    }  // namespace

    void detect_external_elf_integrity(
            const std::vector<MapEntry> &maps,
            CodeIntegritySignals *signals,
            const bool require_system_path
    ) {
        if (signals == nullptr) return;
        common::PipeMemoryReader pipe_reader;
        const std::string own_so_path = resolve_own_shared_library_path();
        std::set<std::string> visited_paths;
        std::vector<SegmentTarget> targets;
        std::vector<bool> seg_has_slice;
        std::vector<bool> seg_incomplete;
        int unverified_segments = 0;

        for (const MapEntry &entry: maps) {
            if (!is_target_library_mapping(entry, require_system_path, own_so_path) ||
                !visited_paths.insert(entry.path).second) {
                continue;
            }
            if (!entry.readable) {
                ++unverified_segments;
                continue;
            }
            std::vector<std::uint8_t> elf;
            if (!read_verified_elf(entry, &elf) || elf.size() < sizeof(ElfW(Ehdr))) {
                ++unverified_segments;
                continue;
            }
            const auto *ehdr = reinterpret_cast<const ElfW(Ehdr) *>(elf.data());
            if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
                ehdr->e_phentsize != sizeof(ElfW(Phdr)) || ehdr->e_phnum == 0) {
                ++unverified_segments;
                continue;
            }
            const auto phoff = static_cast<size_t>(ehdr->e_phoff);
            const size_t phbytes = static_cast<size_t>(ehdr->e_phnum) * sizeof(ElfW(Phdr));
            if (phoff > elf.size() || phbytes > elf.size() - phoff) {
                ++unverified_segments;
                continue;
            }

            const auto *phdrs = reinterpret_cast<const ElfW(Phdr) *>(elf.data() + phoff);
            bool found_exec_phdr = false;
            for (size_t i = 0; i < ehdr->e_phnum; ++i) {
                const ElfW(Phdr) &ph = phdrs[i];
                if (ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0 ||
                    (ph.p_flags & PF_W) != 0 || ph.p_filesz == 0) {
                    continue;
                }
                found_exec_phdr = true;
                const auto seg_file_start = static_cast<std::uint64_t>(ph.p_offset);
                const auto seg_filesz = static_cast<std::uint64_t>(ph.p_filesz);
                if (seg_file_start > elf.size() || seg_filesz > elf.size() - seg_file_start) {
                    ++unverified_segments;
                    continue;
                }
                const std::uint64_t seg_file_end = seg_file_start + seg_filesz;
                const size_t seg_id = seg_has_slice.size();
                seg_has_slice.push_back(false);
                seg_incomplete.push_back(false);
                std::uint64_t covered_bytes = 0;

                for (const MapEntry &seg: maps) {
                    if (seg.path != entry.path ||
                        seg.dev_major != entry.dev_major ||
                        seg.dev_minor != entry.dev_minor ||
                        seg.inode != entry.inode ||
                        !is_target_library_mapping(seg, require_system_path, own_so_path) ||
                        seg.end <= seg.start) {
                        continue;
                    }
                    const auto vma_len = static_cast<std::uint64_t>(seg.end - seg.start);
                    if (seg.offset > std::numeric_limits<std::uint64_t>::max() - vma_len) {
                        seg_incomplete[seg_id] = true;
                        continue;
                    }
                    const std::uint64_t vma_file_start = seg.offset;
                    const std::uint64_t vma_file_end = seg.offset + vma_len;
                    const std::uint64_t overlap_start = std::max(vma_file_start, seg_file_start);
                    const std::uint64_t overlap_end = std::min(vma_file_end, seg_file_end);
                    if (overlap_start >= overlap_end) continue;
                    if (!seg.readable) {
                        seg_incomplete[seg_id] = true;
                        continue;
                    }

                    const auto vma_delta = static_cast<size_t>(overlap_start - vma_file_start);
                    const auto len = static_cast<size_t>(overlap_end - overlap_start);
                    const std::uintptr_t mem_start = seg.start + vma_delta;

                    SegmentTarget target{
                            .segment_id = seg_id,
                            .path = seg.path,
                            .label = basename_of(seg.path),
                            .mem_start = mem_start,
                            .length = len,
                            .disk_crc = update_crc32_bytes(0, elf.data() + overlap_start, len),
                    };
                    if (pipe_reader.available()) {
                        target.inproc_ok = compute_pipe_crc(
                                pipe_reader, mem_start, len, &target.inproc_crc);
                    }
                    seg_has_slice[seg_id] = true;
                    covered_bytes += static_cast<std::uint64_t>(len);
                    targets.push_back(std::move(target));
                }
                if (covered_bytes < seg_filesz) {
                    seg_incomplete[seg_id] = true;
                }
            }
            if (!found_exec_phdr) {
                ++unverified_segments;
            }
        }

        ExternalCrcResponse ext{};
        bool ext_readable = false;
        if (!targets.empty()) {
            std::vector<ExternalCrcSpec> specs;
            specs.reserve(targets.size());
            for (const SegmentTarget &t: targets) {
                specs.push_back(ExternalCrcSpec{t.mem_start, t.length});
            }
            ext_readable = verify_crc_from_child_process(specs, &ext) && ext.read_errno == 0;
        }

        std::vector<bool> seg_all_ext_ok(seg_has_slice.size(), true);
        for (size_t i = 0; i < targets.size(); ++i) {
            const SegmentTarget &t = targets[i];
            const bool inproc_diff = t.inproc_ok && (t.inproc_crc != t.disk_crc);
            const bool ext_ok = ext_readable && i < ext.count && i < kMaxExternalTargets && ext.ok[i] != 0;
            const bool ext_diff = ext_ok && (ext.crcs[i] != t.disk_crc);
            if (!t.inproc_ok && !ext_ok) {
                seg_incomplete[t.segment_id] = true;
            }
            if (!ext_ok) {
                seg_all_ext_ok[t.segment_id] = false;
            }

            if (ext_diff) {
                signals->external_view_modified = true;
                signals->elf_text_modified = true;
                std::ostringstream detail;
                detail << t.path << " executable PT_LOAD (" << t.length << " bytes @ 0x"
                       << std::hex << t.mem_start << std::dec << ") external process_vm_readv CRC "
                       << hex_crc(ext.crcs[i]) << " != disk CRC " << hex_crc(t.disk_crc);
                if (!inproc_diff && t.inproc_ok) {
                    detail << " (in-process read matched disk)";
                }
                signals->findings.push_back(Finding{
                        .section = "INTEGRITY",
                        .category = "ELF_EXTERNAL_VIEW",
                        .label = "External process_vm_readv CRC mismatch (" + t.label + ")",
                        .detail = detail.str(),
                        .severity = FindingSeverity::kCritical,
                        .label_copy = copy::ExternalElfVmReadvCrcMismatch(t.label),
                        .detail_copy = !inproc_diff && t.inproc_ok
                                ? copy::ExternalElfDetailExternalCrcInprocMatch(
                                          t.path, t.length, hex_value(t.mem_start),
                                          hex_crc(ext.crcs[i]), hex_crc(t.disk_crc))
                                : copy::ExternalElfDetailExternalCrc(
                                          t.path, t.length, hex_value(t.mem_start),
                                          hex_crc(ext.crcs[i]), hex_crc(t.disk_crc)),
                });
            } else if (inproc_diff) {
                signals->elf_text_modified = true;
                std::ostringstream detail;
                detail << t.path << " executable PT_LOAD (" << t.length << " bytes @ 0x"
                       << std::hex << t.mem_start << std::dec << ") memory CRC "
                       << hex_crc(t.inproc_crc) << " != disk CRC " << hex_crc(t.disk_crc);
                signals->findings.push_back(Finding{
                        .section = "INTEGRITY",
                        .category = "ELF_INTEGRITY",
                        .label = "Executable segment CRC mismatch (" + t.label + ")",
                        .detail = detail.str(),
                        .severity = FindingSeverity::kHigh,
                        .label_copy = copy::ExternalElfSegmentCrcMismatch(t.label),
                        .detail_copy = copy::ExternalElfDetailInprocCrc(
                                t.path, t.length, hex_value(t.mem_start),
                                hex_crc(t.inproc_crc), hex_crc(t.disk_crc)),
                });
            }
        }

        int checked_segments = 0;
        int ext_verified_segments = 0;
        for (size_t seg_id = 0; seg_id < seg_has_slice.size(); ++seg_id) {
            if (seg_has_slice[seg_id] && !seg_incomplete[seg_id]) {
                ++checked_segments;
                if (seg_all_ext_ok[seg_id]) {
                    ++ext_verified_segments;
                }
            } else {
                ++unverified_segments;
            }
        }
        signals->elf_text_checked_count = checked_segments;
        signals->elf_text_unverified_count = unverified_segments;
        signals->external_view_available =
                checked_segments > 0 && ext_verified_segments == checked_segments;
    }

}  // namespace duckdetector::memory
