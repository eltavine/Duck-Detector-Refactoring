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

#include "common/self_art_method_integrity_maps.h"

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)

#include <algorithm>
#include <cerrno>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace duckdetector::common {
    namespace {
        constexpr std::size_t kMaxMapsBytes = 8U * 1024U * 1024U;
    }

    std::string read_art_proc_self_maps_syscall() {
        const int fd = static_cast<int>(::syscall(
                __NR_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
        if (fd < 0) return {};
        std::string content;
        char buffer[4096];
        while (content.size() < kMaxMapsBytes) {
            const ssize_t got = ::syscall(__NR_read, fd, buffer, sizeof(buffer));
            if (got < 0) {
                if (errno == EINTR) continue;
                (void) ::syscall(__NR_close, fd);
                return {};
            }
            if (got == 0) break;
            content.append(buffer, static_cast<std::size_t>(got));
        }
        (void) ::syscall(__NR_close, fd);
        return content.size() < kMaxMapsBytes ? content : std::string{};
    }

    AddressClassifier make_art_address_classifier(const std::vector<ArtCodeMapping> &ranges) {
        Dl_info self{};
        dladdr(reinterpret_cast<void *>(&make_art_address_classifier), &self);
        return [&ranges, base = self.dli_fbase](std::uintptr_t address) -> CodeAddressInfo {
            const auto lookup = normalize_code_lookup_address(address);
            const auto it = std::lower_bound(ranges.begin(), ranges.end(), lookup,
                    [](const ArtCodeMapping &r, std::uintptr_t v) { return r.end <= v; });
            if (it == ranges.end() || lookup < it->start) return {};
            Dl_info info{};
            const bool resolved = dladdr(reinterpret_cast<void *>(lookup), &info) != 0;
            // Only accept dli_sname when dladdr resolved the exact entry point address.
            const bool exact = resolved && info.dli_sname && info.dli_saddr &&
                    normalize_code_lookup_address(reinterpret_cast<std::uintptr_t>(info.dli_saddr)) == lookup;
            return classify_mapping_and_symbol(
                    it->path, exact ? info.dli_sname : "", true,
                    resolved && base && info.dli_fbase == base, it->writable,
                    lookup - it->start);
        };
    }
}  // namespace duckdetector::common

#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
