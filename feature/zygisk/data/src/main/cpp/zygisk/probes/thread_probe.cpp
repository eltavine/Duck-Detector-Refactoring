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

#include "zygisk/probes/thread_probe.h"

#include <dirent.h>
#include <charconv>
#include <sstream>

namespace duckdetector::zygisk {

    namespace {

        int parse_tracer_pid() {
            for (const auto &line: split_lines(read_text_file("/proc/self/status"))) {
                if (!starts_with(line, "TracerPid:")) {
                    continue;
                }
                const auto value = trim_copy(line.substr(std::string("TracerPid:").size()));
                int pid = -1;
                const auto parsed = std::from_chars(value.data(), value.data() + value.size(), pid);
                return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && pid >= 0 ? pid : -1;
            }
            return -1;
        }

    }  // namespace

    bool is_suspicious_thread_name(const std::string &name) {
        if (name.empty()) {
            return false;
        }
        const auto lower = lowercase_copy(name);
        return lower.find("zygisk") != std::string::npos ||
               lower.find("magisk") != std::string::npos ||
               lower.find("riru") != std::string::npos ||
               lower.find("xposed") != std::string::npos ||
               // Linux TASK_COMM_LEN is 16 bytes (15 printable chars max in
               // /proc/self/task/*/comm), so a 16-char token can never match.
               lower.find("duckallpass") != std::string::npos;
    }

    ProbeResult collect_thread_probe() {
        ProbeResult result;
        result.numeric_value = parse_tracer_pid();
        if (result.numeric_value > 0) {
            result.traces.push_back({
                                            SignalGroup::kRuntime,
                                            SignalSeverity::kDanger,
                                            "TracerPid",
                                            "TracerPid is non-zero (" +
                                            std::to_string(result.numeric_value) +
                                            "), which means another process is tracing this app process.",
                                    });
            result.strong_hits = 1;
        }

        DIR *directory = opendir("/proc/self/task");
        if (directory == nullptr) {
            result.available = false;
            return result;
        }

        std::vector<std::string> suspicious_names;
        while (const auto *entry = readdir(directory)) {
            if (entry->d_name[0] == '.') {
                continue;
            }
            const std::string path = std::string("/proc/self/task/") + entry->d_name + "/comm";
            const auto name = trim_copy(read_text_file(path));
            if (is_suspicious_thread_name(name)) {
                suspicious_names.push_back(name);
            }
        }
        closedir(directory);

        if (!suspicious_names.empty()) {
            std::ostringstream detail;
            detail << "Suspicious thread names include ";
            for (size_t index = 0; index < suspicious_names.size() && index < 3U; ++index) {
                if (index > 0U) {
                    detail << ", ";
                }
                detail << suspicious_names[index];
            }
            if (suspicious_names.size() > 3U) {
                detail << " and " << (suspicious_names.size() - 3U) << " more";
            }
            detail << '.';
            result.traces.push_back({
                                            SignalGroup::kThreads,
                                            SignalSeverity::kWarning,
                                            "Suspicious thread",
                                            detail.str(),
                                    });
            result.hit_count = static_cast<int>(suspicious_names.size());
            result.heuristic_families.insert(HeuristicFamily::kThreads);
        }

        return result;
    }

}  // namespace duckdetector::zygisk
