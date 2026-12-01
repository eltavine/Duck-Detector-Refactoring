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
#include "memory/detectors/runtime_tracer_sample.h"
#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <unistd.h>
namespace duckdetector::memory {
TracerSample sample_runtime_tracer() {
    TracerSample result{};
    bool complete = true;
    // NativeTest CheckPtrace checks self as well as the task list; ENOENT
    // on an individual task is an expected exit race, not a clean sample.
    auto sample = [&](const std::string& path, bool allow_disappeared) {
        int status = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (status < 0) {
            if (!allow_disappeared || errno != ENOENT) complete = false;
            return;
        }
        char bytes[8192]{};
        ssize_t length;
        do { length = read(status, bytes, sizeof(bytes) - 1); }
        while (length < 0 && errno == EINTR);
        close(status);
        if (length <= 0) { complete = false; return; }
        std::string_view content(bytes, static_cast<std::size_t>(length));
        constexpr std::string_view key = "\nTracerPid:";
        auto pos = content.find(key);
        if (pos == std::string_view::npos) { complete = false; return; }
        pos += key.size();
        while (pos < content.size() && (content[pos] == ' ' || content[pos] == '\t')) ++pos;
        int value = 0;
        const auto parsed = std::from_chars(bytes + pos, bytes + length, value);
        if (parsed.ec != std::errc{} || value < 0 ||
            parsed.ptr == bytes + length || *parsed.ptr != '\n') {
            complete = false;
            return;
        }
        if (value > 0) result.pid = value;
    };
    sample("/proc/self/status", false);
    DIR* directory = opendir("/proc/self/task");
    if (!directory) {
        return result;
    }
    std::size_t checked = 0;
    for (;;) {
        errno = 0;
        const auto* entry = readdir(directory);
        if (!entry) {
            if (errno != 0) complete = false;
            break;
        }
        if (entry->d_name[0] == '.') continue;
        const std::string tid(entry->d_name);
        if (tid.empty() || tid.find_first_not_of("0123456789") != std::string::npos) continue;
        ++checked;
        sample("/proc/self/task/" + tid + "/status", true);
    }
    closedir(directory);
    result.complete = complete && checked > 0;
    return result;
}

}
