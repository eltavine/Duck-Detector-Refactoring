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

#include "memory/detectors/self_text_detector.h"
#include "memory/common/native_copy.h"
#include "memory/common/page_access.h"
#include "memory/common/maps_reader.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <string_view>
#include <link.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace duckdetector::memory {
namespace {
constexpr size_t kBudget = 8 * 1024 * 1024;
constexpr size_t kChunk = 4096;
struct Segment { uintptr_t start; uintptr_t end; };
struct OwnImage {
    uintptr_t anchor;
    PipeMemoryReader& reader;
    std::vector<Segment> segments;
    std::string_view system_name{};
    std::string path;
};

int collect_own_segments(dl_phdr_info* info, size_t, void* data) {
    auto& image = *static_cast<OwnImage*>(data);
    if (!info || !info->dlpi_phdr || info->dlpi_phnum > 256) return 0;
    const std::string_view path = info->dlpi_name ? info->dlpi_name : "";
    if (!image.system_name.empty() &&
        (!path.ends_with(image.system_name) || !is_system_path(std::string(path)))) return 0;
    std::vector<Segment> candidate;
    bool owns_anchor = false;
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        ElfW(Phdr) ph{};
        if (!image.reader.read(reinterpret_cast<uintptr_t>(info->dlpi_phdr + i), sizeof(ph),
                               reinterpret_cast<uint8_t*>(&ph))) return 0;
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) || ph.p_filesz == 0 ||
            ph.p_vaddr > std::numeric_limits<uintptr_t>::max() - info->dlpi_addr) continue;
        const auto start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
        if (ph.p_filesz > std::numeric_limits<uintptr_t>::max() - start) continue;
        const auto end = start + ph.p_filesz;
        candidate.push_back({start, end});
        owns_anchor |= image.anchor >= start && image.anchor < end;
    }
    if (candidate.empty() || (image.system_name.empty() && !owns_anchor)) return 0;
    image.path = std::string(path);
    image.segments = std::move(candidate);
    return 1;
}

std::vector<Finding> finding(const char* label, const char* detail, FindingSeverity severity,
                             copy::CopyText label_copy, copy::CopyText detail_copy) {
    Finding result{"MAPS", "SELF_TEXT", label, detail, severity};
    result.label_copy = std::move(label_copy);
    result.detail_copy = std::move(detail_copy);
    return {std::move(result)};
}
std::vector<Finding> unavailable(const char* reason, copy::CopyText reason_copy) {
    auto findings = finding("Own executable text unavailable", reason, FindingSeverity::kLow,
        copy::SelfTextOwnUnavailable(), std::move(reason_copy));
    findings.front().coverage = FindingCoverage::kIncomplete;
    return findings;
}
std::vector<Finding> compare_text(const std::vector<MapEntry>& maps, OwnImage& image,
                                  SelfTextVerification* status = nullptr) {
    if (status) *status = SelfTextVerification::kUnavailable;
    const bool system = !image.system_name.empty();
    auto unavailable = [&](const char* reason, copy::CopyText reason_copy) {
        if (!system) return duckdetector::memory::unavailable(reason, std::move(reason_copy));
        Finding result{"MAPS", "SYSTEM_TEXT", "System executable text unavailable",
            std::string(image.system_name) + ": " + reason, FindingSeverity::kLow,
            false, {}, FindingCoverage::kIncomplete};
        result.label_copy = copy::SelfTextSystemUnavailable();
        result.detail_copy = copy::SelfTextDetailSystemUnavailablePrefix(
            image.system_name, std::move(reason_copy));
        return std::vector<Finding>{std::move(result)};
    };
    auto& reader = image.reader;
    if (!reader.available()) return unavailable("Safe memory reader unavailable.", copy::ReasonSafeMemoryReaderUnavailable());
    dl_iterate_phdr(collect_own_segments, &image);
    if (image.segments.empty()) return unavailable("Executable ELF segments could not be identified.", copy::SelfTextReasonSegmentsUnidentified());
    std::array<uint8_t, kChunk> memory{}, disk{};
    size_t remaining = system ? 24 * 1024 * 1024 : kBudget;
    const size_t budget = remaining;
    for (const auto& segment : image.segments) {
        auto address = segment.start;
        while (address < segment.end) {
            const auto it = std::find_if(maps.begin(), maps.end(), [address](const auto& map) {
                return map.start <= address && address < map.end;
            });
            if (it == maps.end() || !it->readable || !it->executable || it->writable || !it->inode || it->path.empty()) {
                return unavailable("Executable mapping is not a readable file-backed non-writable segment.", copy::SelfTextReasonMappingNotFileBacked());
            }
            const auto& map = *it;
            if (system && map.path != image.path) return unavailable("System ELF mapping path does not match the loaded image.", copy::SelfTextReasonSystemPathMismatch());
            ScopedFd fd(open(map.path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
            struct stat st{};
            if (!fd.valid() || fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) ||
                static_cast<uint64_t>(st.st_ino) != map.inode || major(st.st_dev) != map.dev_major ||
                minor(st.st_dev) != map.dev_minor || st.st_size < 0) {
                return unavailable("Backing path is unavailable or no longer names the mapped file.", copy::SelfTextReasonBackingPathUnavailable());
            }
            const auto end = std::min(segment.end, map.end);
            while (address < end) {
                const size_t count = std::min<size_t>(kChunk, end - address);
                if (count > remaining || map.offset > std::numeric_limits<uint64_t>::max() - (address - map.start)) {
                    return unavailable("Executable text exceeds comparison budget.", copy::SelfTextReasonExceedsBudget());
                }
                const auto offset = map.offset + (address - map.start);
                if (offset > static_cast<uint64_t>(st.st_size) || count > static_cast<uint64_t>(st.st_size) - offset) {
                    return unavailable("Executable text is outside its backing file.", copy::SelfTextReasonOutsideBackingFile());
                }
                if (!reader.read(address, count, memory.data()) ||
                    TEMP_FAILURE_RETRY(pread64(fd.get(), disk.data(), count, static_cast<off64_t>(offset))) != static_cast<ssize_t>(count)) {
                    return unavailable("Executable bytes could not be read completely.", copy::SelfTextReasonBytesIncomplete());
                }
                if (std::memcmp(memory.data(), disk.data(), count) != 0) {
                    struct stat after{};
                    if (fstat(fd.get(), &after) != 0 || after.st_dev != st.st_dev ||
                        after.st_ino != st.st_ino || after.st_size != st.st_size ||
                        after.st_mtim.tv_sec != st.st_mtim.tv_sec || after.st_mtim.tv_nsec != st.st_mtim.tv_nsec ||
                        after.st_ctim.tv_sec != st.st_ctim.tv_sec || after.st_ctim.tv_nsec != st.st_ctim.tv_nsec) {
                        return unavailable("Backing file changed during executable comparison.", copy::SelfTextReasonBackingChanged());
                    }
                    const auto current = find_entry_for_address(read_self_maps(), address);
                    if (!current || current->start != map.start || current->end != map.end ||
                        current->inode != map.inode || current->dev_major != map.dev_major ||
                        current->dev_minor != map.dev_minor || current->offset != map.offset ||
                        current->path != map.path || !current->readable || !current->executable || current->writable) {
                        return unavailable("Mapping changed during executable comparison.", copy::SelfTextReasonMappingChanged());
                    }
                    if (status) *status = SelfTextVerification::kModified;
                    if (system) {
                        Finding result{"MAPS", "SYSTEM_TEXT", "System executable text differs",
                            image.path + ": executable ELF bytes differ from the same mapped backing file; review possible instrumentation or modification.",
                            FindingSeverity::kHigh};
                        result.label_copy = copy::SelfTextSystemDiffers();
                        result.detail_copy = copy::SelfTextDetailSystemDiffers(image.path);
                        return {std::move(result)};
                    }
                    return finding("Own executable text differs", "Own ELF executable bytes differ from the same mapped backing file. NativeTest FindModification positive.", FindingSeverity::kHigh,
                        copy::SelfTextOwnDiffers(), copy::SelfTextDetailOwnDiffers());
                }
                address += count;
                remaining -= count;
            }
            struct stat after{};
            const auto current = find_entry_for_address(read_self_maps(), end - 1);
            if (fstat(fd.get(), &after) != 0 || after.st_dev != st.st_dev ||
                after.st_ino != st.st_ino || after.st_size != st.st_size ||
                after.st_mtim.tv_sec != st.st_mtim.tv_sec || after.st_mtim.tv_nsec != st.st_mtim.tv_nsec ||
                after.st_ctim.tv_sec != st.st_ctim.tv_sec || after.st_ctim.tv_nsec != st.st_ctim.tv_nsec ||
                !current || current->start != map.start || current->end != map.end ||
                current->inode != map.inode || current->dev_major != map.dev_major ||
                current->dev_minor != map.dev_minor || current->offset != map.offset ||
                current->path != map.path || !current->readable || !current->executable || current->writable) {
                return unavailable("File or mapping changed during executable comparison.", copy::SelfTextReasonFileOrMappingChanged());
            }
        }
    }
    if (status) *status = SelfTextVerification::kMatched;
    const std::string detail = (system ? image.path : std::string("Own ELF")) +
        ": compared " + std::to_string(budget - remaining) + " executable bytes against stable mapped backing files.";
    Finding result{"MAPS", system ? "SYSTEM_TEXT" : "SELF_TEXT",
        system ? "System executable text matched" : "Own executable text matched",
        detail, FindingSeverity::kLow};
    result.label_copy = system ? copy::SelfTextSystemMatched() : copy::SelfTextOwnMatched();
    result.detail_copy = copy::SelfTextDetailMatched(
        system ? copy::CopyArg(image.path) : copy::CopyArg(copy::SelfTextOwnElf()),
        std::to_string(budget - remaining));
    return {std::move(result)};
}
} // namespace

std::vector<Finding> inspect_self_text(const std::vector<MapEntry>& maps,
                                       SelfTextVerification* status) {
    PipeMemoryReader reader;
    OwnImage image{reinterpret_cast<uintptr_t>(&inspect_self_text), reader, {}, {}, {}};
    return compare_text(maps, image, status);
}

SelfTextVerification verify_libart_text(const std::vector<MapEntry>& maps) {
    PipeMemoryReader reader;
    OwnImage image{0, reader, {}, "/libart.so", {}};
    SelfTextVerification status = SelfTextVerification::kUnavailable;
    (void)compare_text(maps, image, &status);
    return status;
}

void append_system_text_observations(const std::vector<MapEntry>& maps, SystemCopySignals& copies) {
#if defined(__LP64__)
    PipeMemoryReader reader;
    for (const std::string_view name : {"/libc.so", "/libart.so"}) {
        OwnImage image{0, reader, {}, name, {}};
        auto findings = compare_text(maps, image);
        for (auto& finding : findings) {
            // Both comparisons can identify the same modified image. Keep the
            // upstream stronger evidence and attach corroboration to that row.
            const auto existing = std::find_if(copies.findings.begin(), copies.findings.end(),
                [&](const Finding& prior) {
                    return !image.path.empty() && finding.severity == FindingSeverity::kMedium &&
                        prior.modified_system_copy && prior.backing_path == image.path;
                });
            if (existing != copies.findings.end()) {
                const copy::CopyText prior_detail_copy = existing->detail_copy;
                existing->detail += " Full executable ELF comparison also differs.";
                if (!prior_detail_copy.empty()) {
                    existing->detail_copy = copy::SelfTextDetailWithFullElfDiffers(prior_detail_copy);
                }
            } else {
                copies.findings.push_back(std::move(finding));
            }
        }
    }
#else
    (void)maps;
    (void)copies;
#endif
}
} // namespace duckdetector::memory
