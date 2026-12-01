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
#include "memory/detectors/runtime_antidebug_monitor.h"
#include "memory/common/maps_reader.h"
#include "memory/detectors/self_text_detector.h"
#include "memory/detectors/hwdebug_observation.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <set>
#include <string>
#include <string_view>
#include <sys/inotify.h>
#include <thread>
#include <vector>
#include <unistd.h>

namespace duckdetector::memory {
namespace {

constexpr std::size_t kMaxWatchedThreads = 128;
constexpr std::size_t kEventBuffer = 4096;
// Preserve the event after a scan; do not reset when a new check starts.
class RuntimeMonitor {
public:
    RuntimeMonitor() = default;
    RuntimeMonitor(const RuntimeMonitor&) = delete;
    RuntimeMonitor& operator=(const RuntimeMonitor&) = delete;
    ~RuntimeMonitor() {
        stop.store(true, std::memory_order_relaxed);
        if (worker.joinable()) worker.join();
        if (fd >= 0) close(fd);
    }

    void start_once() {
        std::call_once(once, [this] {
            fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
            if (fd < 0) {
                init_error.store(errno, std::memory_order_relaxed);
            } else if (inotify_add_watch(fd, "/proc/self/mem", IN_ACCESS) < 0) {
                init_error.store(errno, std::memory_order_relaxed);
                close(fd);
                fd = -1;
            } else {
                watches.store(1, std::memory_order_relaxed);
            }
            // NativeTest AntiDebug performs the initial checks synchronously.
            // Finish the first monitor sample before publishing its coverage,
            // including when inotify is unavailable.
            refresh_thread_watches();
            sample_tracer();
            sample_executable_text();
            sample_hardware();
            worker = std::thread([this] { loop(); });
        });
    }

    int error() const { return init_error.load(std::memory_order_relaxed); }
    int watch_count() const { return watches.load(std::memory_order_relaxed); }
    int access_count() const { return accesses.load(std::memory_order_relaxed); }
    int tracer() const { return tracer_pid.load(std::memory_order_relaxed); }
    int tracer_sample_status() const { return tracer_status.load(std::memory_order_relaxed); }
    bool armed() const { return worker.joinable(); }
    bool inotify_armed() const { return fd >= 0; }
    int unavailable_thread_watches() const { return watch_errors.load(std::memory_order_relaxed); }
    int historical_watch_errors() const { return watch_error_history.load(std::memory_order_relaxed); }
    int overflow_events() const { return overflows.load(std::memory_order_relaxed); }
    int executable_status() const { return text_status.load(std::memory_order_relaxed); }
    int hardware_status() const { return hw_status.load(std::memory_order_relaxed); }

private:
    void refresh_thread_watches() {
        if (fd < 0) return;
        DIR* directory = opendir("/proc/self/task");
        if (!directory) {
            watch_errors.store(1, std::memory_order_relaxed);
            watch_error_history.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        const auto pid = getpid();
        std::set<std::string> current;
        std::size_t considered = 0;
        int failures = 0;
        bool enumerated = true;
        for (;;) {
            errno = 0;
            const auto* entry = readdir(directory);
            if (!entry) {
                if (errno != 0) { ++failures; enumerated = false; }
                break;
            }
            if (entry->d_name[0] == '.') continue;
            const std::string name(entry->d_name);
            if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
            if (++considered > kMaxWatchedThreads) {
                ++failures;
                enumerated = false;
                break;
            }
            const std::string path = "/proc/" + std::to_string(pid) + "/task/" + name + "/mem";
            current.insert(path);
            if (known.contains(path)) continue;
            if (inotify_add_watch(fd, path.c_str(), IN_ACCESS) >= 0) {
                known.insert(path);
                watches.fetch_add(1, std::memory_order_relaxed);
            } else if (errno != ENOENT) {
                // Threads can disappear between enumeration and watch creation.
                ++failures;
            }
        }
        closedir(directory);
        // Only a complete listing can prove a previously watched thread is gone.
        if (enumerated) {
            for (auto it = known.begin(); it != known.end();) {
                if (!current.contains(*it)) it = known.erase(it);
                else ++it;
            }
        }
        watch_errors.store(failures, std::memory_order_relaxed);
        watch_error_history.fetch_add(failures, std::memory_order_relaxed);
    }

    void sample_tracer() {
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
            const auto result = std::from_chars(bytes + pos, bytes + length, value);
            if (result.ec != std::errc{} || value < 0 ||
                result.ptr == bytes + length || *result.ptr != '\n') {
                complete = false;
                return;
            }
            if (value > 0) tracer_pid.store(value, std::memory_order_relaxed);
        };
        sample("/proc/self/status", false);
        DIR* directory = opendir("/proc/self/task");
        if (!directory) {
            tracer_status.store(-1, std::memory_order_relaxed);
            return;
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
            if (++checked > kMaxWatchedThreads) { complete = false; break; }
            sample("/proc/self/task/" + tid + "/status", true);
        }
        closedir(directory);
        tracer_status.store(complete && checked > 0 ? 1 : -1, std::memory_order_relaxed);
    }

    void sample_executable_text() {
        SelfTextVerification status{};
        (void)inspect_self_text(read_self_maps(), &status);
        const int value = status == SelfTextVerification::kModified ? 2 :
                          status == SelfTextVerification::kMatched ? 1 : -1;
        if (text_status.load(std::memory_order_relaxed) != 2)
            text_status.store(value, std::memory_order_relaxed);
    }

    void sample_hardware() {
        HardwareDebugVerification status{};
        (void)inspect_child_hwdebug(&status);
        const int value = status == HardwareDebugVerification::kAnomaly ? 2 :
                          status == HardwareDebugVerification::kMatched ? 1 :
                          status == HardwareDebugVerification::kNotApplicable ? 3 : -1;
        if (hw_status.load(std::memory_order_relaxed) != 2)
            hw_status.store(value, std::memory_order_relaxed);
    }

    void loop() {
        const auto now = std::chrono::steady_clock::now();
        auto next = now + std::chrono::seconds(1);
        auto next_text = now + std::chrono::seconds(5);
        auto next_hardware = now + std::chrono::seconds(15);
        while (!stop.load(std::memory_order_relaxed)) {
            pollfd item{fd, POLLIN, 0};
            const int ready = poll(&item, 1, 500);
            if (ready > 0 && (item.revents & POLLIN)) {
                alignas(inotify_event) char bytes[kEventBuffer];
                ssize_t count;
                do {
                    count = read(fd, bytes, sizeof(bytes));
                    if (count <= 0) break;
                    std::size_t offset = 0;
                    while (offset + sizeof(inotify_event) <= static_cast<std::size_t>(count)) {
                        const auto* event = reinterpret_cast<const inotify_event*>(bytes + offset);
                        const std::size_t length = sizeof(inotify_event) + event->len;
                        if (!length || length > static_cast<std::size_t>(count) - offset) break;
                        if (event->mask & IN_ACCESS) accesses.fetch_add(1, std::memory_order_relaxed);
                        if (event->mask & IN_Q_OVERFLOW) overflows.fetch_add(1, std::memory_order_relaxed);
                        offset += length;
                    }
                } while (count > 0);
            }
            if (std::chrono::steady_clock::now() >= next) {
                refresh_thread_watches();
                sample_tracer();
                next = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            }
            // Full read-only text comparison is IO-heavy; schedule at 5s,
            // while each task TracerPid and inotify are sampled every second.
            // Active PTRACE_SETREGSET runs only in a watchdog-bounded child
            // every 15s. Never write debug registers in the parent app.
            if (std::chrono::steady_clock::now() >= next_text) {
                sample_executable_text();
                next_text = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            }
            if (std::chrono::steady_clock::now() >= next_hardware) {
                sample_hardware();
                next_hardware = std::chrono::steady_clock::now() + std::chrono::seconds(15);
            }
        }
    }

    std::once_flag once;
    std::thread worker;
    std::atomic<bool> stop{false};
    std::atomic<int> init_error{0}, watches{0}, accesses{0}, tracer_pid{0};
    std::atomic<int> watch_errors{0}, watch_error_history{0}, overflows{0}, text_status{0}, hw_status{0}, tracer_status{0};
    std::set<std::string> known;
    int fd = -1;
};

RuntimeMonitor& monitor() {
    static RuntimeMonitor instance;
    return instance;
}

Finding observation(const char* label, std::string detail, FindingSeverity severity = FindingSeverity::kLow, FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {"RUNTIME", "ANTIDEBUG_MONITOR", label, std::move(detail), severity, false, {}, coverage};
}
}  // namespace

std::vector<Finding> inspect_runtime_antidebug_monitor() {
    auto& m = monitor();
    m.start_once();
    if (!m.armed()) {
        return {observation("Continuous AntiDebug unavailable",
            "Monitor worker could not be started; no negative result inferred.", FindingSeverity::kLow, FindingCoverage::kIncomplete)};
    }
    std::vector<Finding> findings{observation("Continuous AntiDebug monitor",
        std::string("Periodic TracerPid (1s), self-text (5s), disposable-child hardware ") +
        "GET/SETREGSET (15s); inotify armed=" + std::to_string(m.inotify_armed()) +
        "; watches added=" + std::to_string(m.watch_count()) +
        "; historical thread-watch errors=" + std::to_string(m.historical_watch_errors()) +
        "; tracer sample state=" + std::to_string(m.tracer_sample_status()) +
        "; self-text state=" + std::to_string(m.executable_status()) +
        "; child-HW state=" + std::to_string(m.hardware_status()) +
        ". No app crash, dumpability change or parent-process register writes.")};
    if (!m.inotify_armed() || m.unavailable_thread_watches() > 0 || m.overflow_events() > 0) {
        findings.push_back(observation("Continuous AntiDebug coverage incomplete",
            "inotify errno=" + std::to_string(m.error()) +
            ", thread-watch errors=" + std::to_string(m.unavailable_thread_watches()) +
            ", overflow events=" + std::to_string(m.overflow_events()) +
            ". Incomplete coverage never means clean.", FindingSeverity::kMedium, FindingCoverage::kIncomplete));
    }
    if (m.tracer_sample_status() <= 0 || m.executable_status() == 0 || m.hardware_status() == 0) {
        findings.push_back(observation("Continuous AntiDebug samples pending or incomplete",
            "TracerPid, self-text or hardware verification has not completed an applicable sample.",
            FindingSeverity::kLow, FindingCoverage::kIncomplete));
    }
    if (m.executable_status() == 2) {
        findings.push_back(observation("Continuous own executable text modified",
            "Periodic verification found executable bytes differing from their stable backing ELF.",
            FindingSeverity::kHigh));
    } else if (m.executable_status() < 0) {
        findings.push_back(observation("Continuous self-text unavailable",
            "Periodic executable-text comparison could not be verified.", FindingSeverity::kLow, FindingCoverage::kIncomplete));
    }
    if (m.hardware_status() == 2) {
        findings.push_back(observation("Continuous hardware breakpoint anomaly",
            "Disposable child's GETREGSET/SETREGSET checks found original NativeTest-style evidence.",
            FindingSeverity::kHigh));
    } else if (m.hardware_status() < 0) {
        findings.push_back(observation("Continuous hardware breakpoint unavailable",
            "Applicable periodic disposable-child hardware regset verification did not complete.", FindingSeverity::kLow, FindingCoverage::kIncomplete));
    }
    if (const auto hits = m.access_count(); hits > 0) {
        findings.push_back(observation("Observed proc mem access",
            "Inotify IN_ACCESS events since first scan=" + std::to_string(hits) +
            ". Events have no accessor identity and do not establish unauthorized tracing.",
            FindingSeverity::kHigh));
    }
    if (const auto tracer = m.tracer(); tracer > 0) {
        findings.push_back(observation("Continuous thread TracerPid",
            "A task reported nonzero TracerPid=" + std::to_string(tracer) +
            ". Recheck live task status before attributing the tracer.",
            FindingSeverity::kHigh));
    }
    return findings;
}
}  // namespace duckdetector::memory
