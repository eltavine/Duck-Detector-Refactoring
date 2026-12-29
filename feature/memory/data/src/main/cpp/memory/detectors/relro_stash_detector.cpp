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

#include "memory/detectors/relro_stash_detector.h"

#include "memory/common/maps_reader.h"
#include "memory/common/native_copy.h"

#include <link.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#ifndef PT_GNU_RELRO
#define PT_GNU_RELRO 0x6474e552U
#endif

#ifndef PF_X
#define PF_X 0x1U
#endif

namespace duckdetector::memory {
    namespace {

        struct CollectState {
            std::size_t page_size = 0;
            std::vector<LoadedRelroObject> *objects = nullptr;
        };

        bool page_align_up(
                const std::uintptr_t value,
                const std::size_t page_size,
                std::uintptr_t *out
        ) {
            const std::uintptr_t mask = static_cast<std::uintptr_t>(page_size - 1U);
            if (std::numeric_limits<std::uintptr_t>::max() - value < mask) {
                return false;
            }
            *out = (value + mask) & ~mask;
            return true;
        }

        bool page_align_up_u64(
                const std::uint64_t value,
                const std::size_t page_size,
                std::uint64_t *out
        ) {
            const std::uint64_t mask = static_cast<std::uint64_t>(page_size - 1U);
            if (std::numeric_limits<std::uint64_t>::max() - value < mask) {
                return false;
            }
            *out = (value + mask) & ~mask;
            return true;
        }

        std::uintptr_t page_align_down(const std::uintptr_t value, const std::size_t page_size) {
            const std::uintptr_t mask = static_cast<std::uintptr_t>(page_size - 1U);
            return value & ~mask;
        }

        std::uint64_t page_align_down_u64(const std::uint64_t value, const std::size_t page_size) {
            const std::uint64_t mask = static_cast<std::uint64_t>(page_size - 1U);
            return value & ~mask;
        }

        bool extract_loaded_object(
                const dl_phdr_info &info,
                const std::size_t page_size,
                LoadedRelroObject *out
        ) {
            if (info.dlpi_phdr == nullptr || page_size == 0 || (page_size & (page_size - 1U)) != 0) {
                return false;
            }
            LoadedRelroObject object;
            if (info.dlpi_name != nullptr) {
                object.name = info.dlpi_name;
            }
            const auto bias = static_cast<std::uintptr_t>(info.dlpi_addr);

            const ElfW(Phdr) *relro_phdr = nullptr;
            for (ElfW(Half) index = 0; index < info.dlpi_phnum; ++index) {
                const ElfW(Phdr) &phdr = info.dlpi_phdr[index];
                if (phdr.p_type == PT_GNU_RELRO && phdr.p_memsz > 0 && relro_phdr == nullptr) {
                    relro_phdr = &phdr;
                }
                if (phdr.p_type != PT_LOAD || phdr.p_memsz == 0) {
                    continue;
                }
                const auto vaddr = static_cast<std::uintptr_t>(phdr.p_vaddr);
                const auto memsz = static_cast<std::uintptr_t>(phdr.p_memsz);
                if (std::numeric_limits<std::uintptr_t>::max() - bias < vaddr) {
                    continue;
                }
                const std::uintptr_t seg_start = bias + vaddr;
                if (std::numeric_limits<std::uintptr_t>::max() - seg_start < memsz) {
                    continue;
                }
                std::uintptr_t aligned_end = 0;
                if (!page_align_up(seg_start + memsz, page_size, &aligned_end)) {
                    continue;
                }
                const std::uintptr_t aligned_start = page_align_down(seg_start, page_size);
                if (aligned_end > aligned_start) {
                    object.load_ranges.push_back({aligned_start, aligned_end});
                }
                if ((phdr.p_flags & PF_X) != 0 && !object.has_exec_segment) {
                    object.exec_probe_address = seg_start;
                    object.has_exec_segment = true;
                }
            }

            if (relro_phdr != nullptr && !object.name.empty() && object.name.front() == '/') {
                const auto relro_vaddr = static_cast<std::uintptr_t>(relro_phdr->p_vaddr);
                const auto relro_memsz = static_cast<std::uintptr_t>(relro_phdr->p_memsz);
                if (std::numeric_limits<std::uintptr_t>::max() - bias >= relro_vaddr &&
                    std::numeric_limits<std::uintptr_t>::max() - (bias + relro_vaddr) >= relro_memsz) {
                    for (ElfW(Half) index = 0; index < info.dlpi_phnum; ++index) {
                        const ElfW(Phdr) &load = info.dlpi_phdr[index];
                        if (load.p_type != PT_LOAD || load.p_filesz == 0) {
                            continue;
                        }
                        const auto load_vaddr = static_cast<std::uintptr_t>(load.p_vaddr);
                        const auto load_filesz = static_cast<std::uintptr_t>(load.p_filesz);
                        if (relro_vaddr < load_vaddr || (relro_vaddr - load_vaddr) >= load_filesz) {
                            continue;
                        }
                        if (std::numeric_limits<std::uintptr_t>::max() - bias < load_vaddr) {
                            break;
                        }
                        const std::uintptr_t load_seg_start = bias + load_vaddr;
                        if (std::numeric_limits<std::uintptr_t>::max() - load_seg_start < load_filesz) {
                            break;
                        }
                        std::uintptr_t load_file_va_end = 0;
                        std::uintptr_t raw_relro_end = 0;
                        if (!page_align_up(load_seg_start + load_filesz, page_size, &load_file_va_end) ||
                            !page_align_up(bias + relro_vaddr + relro_memsz, page_size, &raw_relro_end)) {
                            break;
                        }
                        const std::uintptr_t load_va_page_start = page_align_down(load_seg_start, page_size);
                        const auto raw_file_offset = static_cast<std::uint64_t>(load.p_offset);
                        const std::uint64_t load_file_page_start = page_align_down_u64(raw_file_offset, page_size);
                        if ((load_seg_start - load_va_page_start) !=
                            static_cast<std::uintptr_t>(raw_file_offset - load_file_page_start)) {
                            break;
                        }
                        std::uint64_t load_file_page_end = 0;
                        if (std::numeric_limits<std::uint64_t>::max() - raw_file_offset < load_filesz ||
                            !page_align_up_u64(raw_file_offset + load_filesz, page_size, &load_file_page_end) ||
                            load_file_page_start == 0) {
                            break;
                        }
                        const std::uintptr_t relro_start = page_align_down(bias + relro_vaddr, page_size);
                        const std::uintptr_t relro_end = std::min(raw_relro_end, load_file_va_end);
                        if (relro_end > relro_start && relro_start >= load_va_page_start) {
                            object.relro_start = relro_start;
                            object.relro_end = relro_end;
                            object.relro_file_offset = load_file_page_start +
                                static_cast<std::uint64_t>(relro_start - load_va_page_start);
                            object.load_file_offset_start = load_file_page_start;
                            object.load_file_offset_end = load_file_page_end;
                            object.has_relro = true;
                        }
                        break;
                    }
                }
            }

            *out = std::move(object);
            return true;
        }

        bool overlaps_any_load_range(
                const MapEntry &entry,
                const std::vector<RelroAddressRange> &ranges
        ) {
            for (const auto &range : ranges) {
                if (entry.start < range.end && entry.end > range.start) {
                    return true;
                }
            }
            return false;
        }

        bool is_regular_backed_library_path(const std::string &path) {
            return !path.empty() && path.front() == '/' &&
                   path.find(" (deleted)") == std::string::npos &&
                   path.rfind("/memfd:", 0) != 0 &&
                   path.rfind("/dev/", 0) != 0;
        }

        std::string hex_no_prefix(const std::uint64_t value) {
            std::ostringstream output;
            output << std::hex << value;
            return output.str();
        }

    }  // namespace

    std::vector<Finding> analyze_relro_vma_stashes(
            const std::vector<LoadedRelroObject> &objects,
            const std::vector<MapEntry> &maps
    ) {
        std::vector<Finding> findings;
        if (objects.empty() || maps.empty()) {
            return findings;
        }

        std::vector<RelroAddressRange> all_load_ranges;
        for (const auto &object : objects) {
            all_load_ranges.insert(
                    all_load_ranges.end(),
                    object.load_ranges.begin(),
                    object.load_ranges.end()
            );
        }

        std::set<std::string> reported_libraries;
        for (const auto &object : objects) {
            if (!object.has_relro || !object.has_exec_segment ||
                !is_regular_backed_library_path(object.name)) {
                continue;
            }
            const auto exec_map = find_entry_for_address(maps, object.exec_probe_address);
            if (!exec_map.has_value() || !exec_map->executable || exec_map->inode == 0 ||
                !is_regular_backed_library_path(exec_map->path)) {
                continue;
            }

            for (const auto &anon : maps) {
                if (anon.end <= object.relro_start || anon.start >= object.relro_end) {
                    continue;
                }
                if (anon.inode != 0 || !anon.path.empty() ||
                    !anon.readable || anon.writable || anon.executable || !anon.private_mapping) {
                    continue;
                }
                const std::uintptr_t overlap_start = std::max(object.relro_start, anon.start);
                const std::uintptr_t overlap_end = std::min(object.relro_end, anon.end);
                if (overlap_end <= overlap_start) {
                    continue;
                }
                const std::uint64_t displaced_start = object.relro_file_offset +
                    static_cast<std::uint64_t>(overlap_start - object.relro_start);
                const std::uint64_t displaced_end = displaced_start +
                    static_cast<std::uint64_t>(overlap_end - overlap_start);

                for (const auto &stash : maps) {
                    if (stash.end <= stash.start || stash.executable ||
                        stash.inode != exec_map->inode ||
                        stash.dev_major != exec_map->dev_major ||
                        stash.dev_minor != exec_map->dev_minor ||
                        overlaps_any_load_range(stash, all_load_ranges)) {
                        continue;
                    }
                    const auto stash_bytes = static_cast<std::uint64_t>(stash.end - stash.start);
                    if (stash.offset == 0 ||
                        stash.offset < object.load_file_offset_start ||
                        std::numeric_limits<std::uint64_t>::max() - stash.offset < stash_bytes) {
                        continue;
                    }
                    const std::uint64_t stash_offset_end = stash.offset + stash_bytes;
                    if (stash_offset_end > object.load_file_offset_end ||
                        stash.offset >= displaced_end ||
                        stash_offset_end <= displaced_start) {
                        continue;
                    }
                    if (!reported_libraries.insert(object.name).second) {
                        break;
                    }
                    std::ostringstream detail;
                    detail << object.name << " PT_GNU_RELRO at 0x" << std::hex << overlap_start
                           << "-0x" << overlap_end
                           << " is backed by an unnamed anonymous mapping while its displaced file VMA"
                           << " remains stashed at 0x" << stash.start << "-0x" << stash.end
                           << " (file offset 0x" << stash.offset << ")";
                    findings.push_back(Finding{
                            .section = "HOOK",
                            .category = "GOT_PLT",
                            .label = "Remapped RELRO with stashed backing VMA",
                            .detail = detail.str(),
                            .severity = FindingSeverity::kHigh,
                            .backing_path = object.name,
                            .label_copy = copy::RelroRemappedStashedBacking(),
                            .detail_copy = copy::RelroDetailRemappedStashedBacking(
                                    object.name,
                                    hex_no_prefix(overlap_start), hex_no_prefix(overlap_end),
                                    hex_no_prefix(stash.start), hex_no_prefix(stash.end),
                                    hex_no_prefix(stash.offset)),
                    });
                    break;
                }
                if (reported_libraries.contains(object.name)) {
                    break;
                }
            }
        }
        return findings;
    }

    std::vector<Finding> detect_relro_vma_stashes(const std::vector<MapEntry> &maps) {
        if (maps.empty()) {
            return {};
        }
        const long raw_page_size = sysconf(_SC_PAGESIZE);
        if (raw_page_size <= 0) {
            return {};
        }
        const auto page_size = static_cast<std::size_t>(raw_page_size);
        std::vector<LoadedRelroObject> objects;
        CollectState state{
                .page_size = page_size,
                .objects = &objects,
        };
        dl_iterate_phdr(
                [](dl_phdr_info *info, std::size_t, void *data) -> int {
                    auto *collect = static_cast<CollectState *>(data);
                    if (info == nullptr || collect == nullptr || collect->objects == nullptr) {
                        return 0;
                    }
                    LoadedRelroObject object;
                    if (extract_loaded_object(*info, collect->page_size, &object)) {
                        collect->objects->push_back(std::move(object));
                    }
                    return 0;
                },
                &state
        );
        const auto initial = analyze_relro_vma_stashes(objects, maps);
        if (initial.empty()) {
            return {};
        }
        // Revalidate against a post-walk /proc/self/maps snapshot so concurrent dlopen/dlclose
        // transitions cannot produce a transient pair.
        const auto after_maps = read_self_maps();
        if (after_maps.empty()) {
            return {};
        }
        const auto confirmed = analyze_relro_vma_stashes(objects, after_maps);
        std::set<std::string> confirmed_paths;
        for (const auto &finding : confirmed) {
            confirmed_paths.insert(finding.backing_path);
        }
        std::vector<Finding> stable_findings;
        for (const auto &finding : initial) {
            if (confirmed_paths.contains(finding.backing_path)) {
                stable_findings.push_back(finding);
            }
        }
        return stable_findings;
    }

}  // namespace duckdetector::memory
