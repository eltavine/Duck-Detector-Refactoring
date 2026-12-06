// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "zygisk/common/types.h"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace duckdetector::zygisk {

    inline uintptr_t normalize_code_pointer(const uintptr_t address) {
#if defined(__arm__)
        // AAPCS Thumb function pointers set bit 0; clear it before mapping range lookup.
        return address & ~uintptr_t{1};
#else
        return address;
#endif
    }

    inline bool same_map_entry(const MapEntry &a, const MapEntry &b) {
        return a.start == b.start && a.end == b.end && a.perms == b.perms &&
               a.offset == b.offset && a.inode == b.inode &&
               a.device_major == b.device_major && a.device_minor == b.device_minor &&
               a.path == b.path;
    }

    inline std::vector<MapEntry> unchanged_maps(
            const std::vector<MapEntry> &before,
            const std::vector<MapEntry> &after
    ) {
        std::vector<MapEntry> stable;
        for (const auto &map : before) {
            const auto match = std::find_if(after.begin(), after.end(), [&](const MapEntry &other) {
                return same_map_entry(map, other);
            });
            if (match != after.end()) {
                stable.push_back(map);
            }
        }
        return stable;
    }

    inline bool is_anonymous_exec_owner(const MapEntry &map) {
        // Linux /proc/self/maps emits an empty path with inode 0 for unnamed anonymous mappings
        // (for example, anonymous mremap/mmap hiding). Named ART JIT caches such as
        // [anon:dalvik-jit-code-cache] carry a non-empty name and stay excluded.
        return starts_with(map.path, "/memfd:") || starts_with(map.path, "memfd:") ||
               map.path == "[anon:]" || map.path == "/dev/zero (deleted)" ||
               (map.inode == 0 && map.path.empty());
    }

    inline bool is_regular_file_backed_exec_owner(const MapEntry &map) {
        // Calibration anchors must reside in an actual file-backed executable library (non-zero
        // inode and absolute filesystem path), excluding named anonymous VMAs like
        // [anon:dalvik-jit-code-cache], [vdso], memfd, deleted images, and restricted paths.
        if (!map.executable() || map.inode == 0 || !starts_with(map.path, "/") ||
            is_anonymous_exec_owner(map) || is_restricted_runtime_path(map.path)) {
            return false;
        }
        return lowercase_copy(map.path).find("(deleted)") == std::string::npos;
    }

}  // namespace duckdetector::zygisk
