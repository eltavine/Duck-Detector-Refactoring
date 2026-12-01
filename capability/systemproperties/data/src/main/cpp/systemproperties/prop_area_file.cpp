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

#include "systemproperties/prop_area_file.h"

#include <fcntl.h>
#include <dirent.h>
#include <algorithm>
#include <array>
#include <climits>
#include <limits>
#include <set>
#include <sys/mman.h>
#include <cerrno>
#include <vector>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <iomanip>
#include <sstream>
#include <unistd.h>

#include <cstring>
#include <string_view>
#include <utility>

namespace systemproperties {

    namespace {

        constexpr std::string_view kSerialFilename = "properties_serial";

        constexpr std::string_view kPropertyInfoFilename = "property_info";
        // Bionic currently allocates 128 KiB or 1 MiB per area. This is a
        // resource budget, not a layout predicate; exceeding it is incomplete.
        constexpr size_t kMaxSnapshotBytes = 16 * 1024 * 1024;

#ifdef O_NOFOLLOW
        constexpr int kOpenReadFlags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW;
#else
        constexpr int kOpenReadFlags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
#endif

        bool read_exact(int fd, void *buffer, size_t size, off64_t offset) {
            if (offset < 0 || size > static_cast<uint64_t>(std::numeric_limits<off64_t>::max()) -
                    static_cast<uint64_t>(offset)) return false;
            auto *bytes = static_cast<char *>(buffer);
            size_t done = 0;
            while (done < size) {
                const ssize_t n = pread64(fd, bytes + done, size - done, offset + static_cast<off64_t>(done));
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) return false;
                done += static_cast<size_t>(n);
            }
            return true;
        }

        // AOSP Android 10-17, property_info_parser.h:61 (PropertyInfoAreaHeader).
        // system/core/property_service/libpropertyinfoparser/include/property_info_parser/
        // property_info_parser.h:59-68, :154-158 and :171: six uint32_t header fields,
        // with a context count followed by offsets to NUL-terminated context names.
        // Bionic PropertyInfoAreaFile::LoadPath checks the minimum supported version,
        // not current_version. ContextsSerialized uses the catalog's actual count.
        // Read only the header, offsets and bounded pathname candidates: no arbitrary
        // catalog size/count or SELinux label grammar limits are needed.
        std::set<std::string> catalog_contexts(int fd, uint64_t size) {
            constexpr size_t kHeaderSize = 6 * sizeof(uint32_t);
            if (size < kHeaderSize || size > std::numeric_limits<uint32_t>::max() ||
                size > static_cast<uint64_t>(std::numeric_limits<off64_t>::max())) return {};
            std::array<uint32_t, 6> header{};
            if (!read_exact(fd, header.data(), kHeaderSize, 0) || header[1] > 1 || header[2] != size) return {};
            const uint64_t offset = header[3];
            if (offset < kHeaderSize || offset % alignof(uint32_t) != 0 || offset > size - sizeof(uint32_t)) return {};
            uint32_t count = 0;
            if (!read_exact(fd, &count, sizeof(count), static_cast<off64_t>(offset)) ||
                count > (size - offset - sizeof(uint32_t)) / sizeof(uint32_t)) return {};

            std::set<std::string> result;
            std::array<char, PATH_MAX> buffer{};
            for (uint64_t i = 0; i < count; ++i) {
                uint32_t pos = 0;
                const uint64_t entry = offset + (i + 1) * sizeof(uint32_t);
                if (!read_exact(fd, &pos, sizeof(pos), static_cast<off64_t>(entry)) ||
                    pos < kHeaderSize || pos >= size) return {};
                const size_t length = static_cast<size_t>(std::min<uint64_t>(buffer.size(), size - pos));
                if (!read_exact(fd, buffer.data(), length, static_cast<off64_t>(pos))) return {};
                const auto *end = static_cast<const char *>(std::memchr(buffer.data(), 0, length));
                if (!end) {
                    if (length == size - pos) return {};
                    // An overlong pathname cannot be opened; do not discard other contexts.
                    continue;
                }
                std::string name(buffer.data(), static_cast<size_t>(end - buffer.data()));
                // Names are file components, not necessarily canonical SELinux labels.
                // Reject path traversal and reserved files, not unusual label syntax.
                if (name.empty() || name.find('/') != std::string::npos || is_skipped_entry(name.c_str()) ||
                    name.size() + std::strlen(kPropDir) + 1 >= PATH_MAX) continue;
                result.insert(std::move(name));
            }
            return result;
        }

        std::set<std::string> catalog_contexts(const std::string &path) {
            const int fd = open(path.c_str(), kOpenReadFlags);
            if (fd < 0) return {};
            struct stat64 metadata{};
            std::set<std::string> result;
            if (fstat64(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_size >= 0) {
                result = catalog_contexts(fd, static_cast<uint64_t>(metadata.st_size));
            }
            close(fd);
            return result;
        }
    }  // namespace

    bool is_skipped_entry(const char *name) {
        if (name == nullptr) {
            return true;
        }
        return std::strcmp(name, ".") == 0 ||
               std::strcmp(name, "..") == 0 ||
               kSerialFilename == name ||
               kPropertyInfoFilename == name ||
               std::strcmp(name, "appcompat_override") == 0;
    }

    std::vector<std::string> read_catalog_prop_area_contexts(const std::string &path) {
        const auto contexts = catalog_contexts(path);
        return {contexts.begin(), contexts.end()};
    }

    std::vector<std::string> discover_prop_area_contexts(const std::string &directory_path) {
        // AOSP ContextsSerialized::InitializeContextNodes obtains the names from property_info;
        // Initialize creates the directory with 0711 (contexts_serialized.cpp:45 and :109).
        // Directory enumeration is supplemental when the caller can list it.
        auto contexts = catalog_contexts(directory_path + "/property_info");
        if (DIR *directory = opendir(directory_path.c_str())) {
            while (dirent *entry = readdir(directory)) {
                if (is_skipped_entry(entry->d_name) || contexts.contains(entry->d_name)) continue;
                // Bionic's context catalog names files, not directories.
                // A catalog-listed name still survives a directory replacement.
                // Keep symlinks as metadata observations, but not ordinary directories.
                struct stat64 st{};
                if (fstatat64(dirfd(directory), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISDIR(st.st_mode)) continue;
                contexts.emplace(entry->d_name);
            }
            closedir(directory);
        }
        return {contexts.begin(), contexts.end()};
    }

    namespace {
        PropAreaPathStat to_path_stat(const struct stat64 &st) {
            return {.available = true, .regular = S_ISREG(st.st_mode),
                    .mode = static_cast<unsigned>(st.st_mode & 07777),
                    .uid = static_cast<unsigned>(st.st_uid),
                    .gid = static_cast<unsigned>(st.st_gid)};
        }

        PropAreaMetadata read_metadata(const std::string &path) {
            PropAreaMetadata metadata;
            struct stat64 link{}, target{};
            if (lstat64(path.c_str(), &link) == 0) {
                metadata.link = to_path_stat(link);
            }
            if (stat64(path.c_str(), &target) == 0) {
                metadata.target = to_path_stat(target);
            }
            std::array<char, 256> label{};
            const auto length = lgetxattr(path.c_str(), "security.selinux", label.data(), label.size());
            if (length >= 0 && static_cast<size_t>(length) < label.size()) {
                metadata.label = std::string(label.data(), static_cast<size_t>(length));
                if (!metadata.label->empty() && metadata.label->back() == '\0') {
                    metadata.label->pop_back();
                }
            }
            // SystemProperties' original finding requires stable lstat identity and ctime.
            if (metadata.link.regular) {
                struct stat64 after{};
                metadata.link_stable = lstat64(path.c_str(), &after) == 0 &&
                    after.st_ino == link.st_ino && after.st_dev == link.st_dev &&
                    after.st_ctim.tv_sec == link.st_ctim.tv_sec &&
                    after.st_ctim.tv_nsec == link.st_ctim.tv_nsec;
            }
            return metadata;
        }
    }  // namespace

    std::optional<std::string> describe_prop_area_metadata(
            const PropAreaMetadata &metadata,
            const std::string &context,
            PropAreaMetadataView view
    ) {
        const bool stable_link = view == PropAreaMetadataView::kStableRegularLink;
        const auto &st = stable_link ? metadata.link : metadata.target;
        if (!st.available || (stable_link && (!st.regular || !metadata.link_stable))) {
            return std::nullopt;
        }
        const bool permissions_differ = st.mode != 0444 || st.uid != 0 || st.gid != 0;
        // CustomROM used std::string(attr) (first NUL), while SystemProperties
        // compared the xattr's full length after removing one trailing NUL.
        const std::string label = metadata.label
                ? (stable_link ? *metadata.label : std::string(metadata.label->c_str())) : "";
        const bool label_differs = metadata.label.has_value() &&
                (!stable_link || !metadata.label->empty()) && label != context;
        if (!permissions_differ && !label_differs) return std::nullopt;

        std::ostringstream detail;
        if (stable_link) {
            detail << "Property area metadata: ";
            if (st.mode != 0444) detail << "mode differs from 0444; ";
            if (st.uid != 0 || st.gid != 0) detail << "owner/group differs from root; ";
            if (label_differs) detail << "SELinux label differs from area name; ";
        } else {
            if (permissions_differ) {
                detail << "mode=" << std::oct << st.mode << std::dec
                       << " uid=" << st.uid << " gid=" << st.gid;
            }
            if (label_differs) {
                if (permissions_differ) detail << "; ";
                detail << "selinux=" << label << " expected=" << context;
            }
        }
        return detail.str();
    }

    std::string describe_prop_area_holes(const std::string &context,
                                         const std::vector<HoleRun> &holes) {
        std::ostringstream detail;
        detail << "Found hole in prop area: " << context << " (" << holes.size() << " hole(s)) ranges ";
        for (size_t i = 0; i < std::min<size_t>(holes.size(), 3); ++i) {
            if (i) detail << ", ";
            detail << "@0x" << std::hex << std::nouppercase << holes[i].offset
                   << std::dec << '+' << holes[i].length;
        }
        if (holes.size() > 3) detail << ", ...";
        return detail.str();
    }

    PropAreaObservation inspect_prop_area(const std::string &path, bool mark_dirty_backup,
                                         const PropAreaParser::PropertyVisitor &visit_property,
                                         bool scan_layout) {
        PropAreaObservation observation;
        observation.metadata = read_metadata(path);
        if (scan_layout) {
            observation.holes = scan_prop_area_file(path, mark_dirty_backup, visit_property,
                                                     &observation.allocation_overlap);
        }
        if (!observation.holes) observation.readable = access(path.c_str(), R_OK) == 0;
        else observation.readable = true;
        return observation;
    }

    std::optional<std::vector<HoleRun>> scan_prop_area_file(
            const std::string &path,
            bool mark_dirty_backup,
            const PropAreaParser::PropertyVisitor &visit_property,
            bool *allocation_overlap
    ) {
        if (allocation_overlap) *allocation_overlap = false;
        const int fd = open(path.c_str(), kOpenReadFlags);
        if (fd < 0) {
            return std::nullopt;
        }

        struct stat64 stat_buffer {};
        if (fstat64(fd, &stat_buffer) != 0 || !S_ISREG(stat_buffer.st_mode)) {
            close(fd);
            return std::nullopt;
        }

        // AOSP bionic/libc/system_properties/prop_area.cpp, prop_area::map_fd_ro:
        // the reader uses the actual file size, not the writer's PA_SIZE.
        // Unlike Bionic's live mapping, use bounded pread snapshots here to avoid
        // dereferencing an area that changes size or allocation layout during inspection.
        if (stat_buffer.st_size < static_cast<off64_t>(sizeof(DiskPropAreaHeader)) ||
            static_cast<uint64_t>(stat_buffer.st_size) > std::numeric_limits<size_t>::max()) {
            close(fd);
            return std::nullopt;
        }
        const size_t data_size = static_cast<size_t>(stat_buffer.st_size) - sizeof(DiskPropAreaHeader);
        const size_t minimum_bytes_used = sizeof(DiskPropTrieNode) +
                                          (mark_dirty_backup ? kDirtyBackupAreaSize : 0);
        std::vector<uint8_t> bytes, check;
        bool stable = false;
        for (int attempt = 0; attempt < 3 && !stable; ++attempt) {
            DiskPropAreaHeader header{}, after_header{};
            if (!read_exact(fd, &header, sizeof(header), 0) ||
                header.magic != kPropAreaMagic || header.version != kPropAreaVersion ||
                header.bytes_used > data_size || header.bytes_used < minimum_bytes_used) continue;
            // Only allocated bytes participate in the trie scan. The unused file
            // capacity is not a validity limit and need not be copied twice.
            if (header.bytes_used > kMaxSnapshotBytes) break;
            // Native libraries may be compiled without C++ exceptions. The
            // bounded allocation also prevents attacker-sized vector requests.
            bytes.resize(header.bytes_used);
            check.resize(header.bytes_used);
            stable = read_exact(fd, bytes.data(), bytes.size(), sizeof(header)) &&
                     read_exact(fd, check.data(), check.size(), sizeof(header)) &&
                     read_exact(fd, &after_header, sizeof(after_header), 0) &&
                     std::memcmp(&header, &after_header, sizeof(header)) == 0 && bytes == check;
        }
        struct stat64 after{};
        stable = stable && fstat64(fd, &after) == 0 &&
                 after.st_size == stat_buffer.st_size &&
                 after.st_dev == stat_buffer.st_dev && after.st_ino == stat_buffer.st_ino;
        close(fd);
        if (!stable) return std::nullopt;
        std::vector<HoleRun> holes;
        PropAreaParser parser(bytes.data(), bytes.size(), mark_dirty_backup);
        const bool parsed = parser.parse(&holes);
        // NativeTest performs property-item iteration independently of ScanArea.
        // Both passes here consume the same stable byte snapshot, including when
        // layout validation reports Error 810 or another malformed allocation.
        const bool items_complete = !visit_property || parser.visit_properties(visit_property);
        if (allocation_overlap) *allocation_overlap = parser.allocation_overlap();
        return parsed && items_complete ? std::optional<std::vector<HoleRun>>(std::move(holes)) : std::nullopt;
    }

}  // namespace systemproperties
