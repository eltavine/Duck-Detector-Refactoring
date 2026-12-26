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
#include "memory/detectors/build_text_checksum.h"
#include "memory/detectors/runtime_tracer_sample.h"
#include "memory/detectors/watch_dumpability.h"
#include "memory/detectors/runtime_watch_registry.h"
#include "memory/detectors/hwdebug_observation.h"
#include "common/fail_stop.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <set>
#include <map>
#include <sys/stat.h>
#include <string>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <thread>
#include <vector>
#include <unistd.h>

namespace duckdetector::memory {
namespace {

constexpr std::size_t kMaxWatches = 1024; // includes /proc/self/mem, as in NativeTest
constexpr std::size_t kEventBuffer = 1024 * (sizeof(inotify_event) + 16);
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

    bool start_once() {
        bool initialized = false;
        std::call_once(once, [this, &initialized] {
            initialized = true;
            initial_dumpable = prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L);
            fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
            if (fd < 0) {
                init_error.store(errno, std::memory_order_relaxed);
            } else {
                ScopedWatchDumpability dumpability(restore_error);
                self_watch = dumpability.add(fd, "/proc/self/mem");
                if (self_watch < 0) {
                    init_error.store(errno, std::memory_order_relaxed);
                    close(fd);
                    fd = -1;
                } else {
                    watches.store(1, std::memory_order_relaxed);
                    self_armed.store(true, std::memory_order_relaxed);
                }
            }
            // NativeTest AntiDebug performs the initial checks synchronously.
            // Finish the first monitor sample before publishing its coverage,
            // including when inotify is unavailable.
            refresh_thread_watches();
            sample_tracer();
            sample_executable_text();
            sample_libart_text();
            sample_build_checksum();
            sample_hardware();
            worker = std::thread([this] { loop(); });
        });
        return initialized;
    }

    int setup_dumpable() const { return initial_dumpable; }
    int error() const { return init_error.load(std::memory_order_relaxed); }
    int dumpability_restore_error() const { return restore_error.load(std::memory_order_relaxed); }
    int watch_count() const { return watches.load(std::memory_order_relaxed); }
    int access_count() const { return accesses.load(std::memory_order_relaxed); }
    int tracer() const { return tracer_pid.load(std::memory_order_relaxed); }
    int tracer_sample_status() const { return tracer_status.load(std::memory_order_relaxed); }
    bool armed() const { return worker.joinable(); }
    bool inotify_armed() const { return fd >= 0 && self_armed.load(std::memory_order_relaxed); }
    int unavailable_thread_watches() const { return watch_errors.load(std::memory_order_relaxed); }
    int historical_watch_errors() const { return watch_error_history.load(std::memory_order_relaxed); }
    int invalidated_watches() const { return invalidations.load(std::memory_order_relaxed); }
    int overflow_events() const { return overflows.load(std::memory_order_relaxed); }
    int checksum_status() const { return checksum_state.load(std::memory_order_relaxed); }
    int executable_status() const { return text_status.load(std::memory_order_relaxed); }
    int libart_status() const { return libart_text_status.load(std::memory_order_relaxed); }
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
        ScopedWatchDumpability dumpability(restore_error);
        if (self_watch < 0) {
            self_watch = dumpability.add(fd, "/proc/self/mem");
            self_armed.store(self_watch >= 0, std::memory_order_relaxed);
            if (self_watch >= 0) watches.fetch_add(1, std::memory_order_relaxed);
            else ++failures;
        }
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
            if (++considered >= kMaxWatches) {
                ++failures;
                enumerated = false;
                break;
            }
            const std::string path = "/proc/" + std::to_string(pid) + "/task/" + name + "/mem";
            current.insert(path);
            // procfs creates a distinct inode for a reused TID. Check identity,
            // not only the path, and also consume IN_IGNORED in the event loop.
            struct stat before{};
            if (stat(path.c_str(), &before) != 0) {
                if (errno != ENOENT) ++failures;
                continue;
            }
            auto old = known.find(path);
            if (old != known.end() && same_watch_inode(old->second, before.st_dev, before.st_ino)) continue;
            if (old != known.end()) {
                remove_thread_watch(old);
            }
            if (known.size() >= kMaxWatches - 1) { ++failures; continue; }
            const int wd = dumpability.add(fd, path.c_str());
            if (wd >= 0) {
                struct stat after{};
                if (stat(path.c_str(), &after) != 0 || after.st_dev != before.st_dev ||
                    after.st_ino != before.st_ino) {
                    if (!watch_referenced(known, self_watch, wd)) inotify_rm_watch(fd, wd);
                    ++failures;
                    continue;
                }
                known.emplace(path, RuntimeWatch{wd, after.st_dev, after.st_ino});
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
                if (!current.contains(it->first)) it = remove_thread_watch(it);
                else ++it;
            }
        }
        watch_errors.store(failures, std::memory_order_relaxed);
        watch_error_history.fetch_add(failures, std::memory_order_relaxed);
    }

    void sample_tracer() {
        const auto sample = sample_runtime_tracer();
        if (sample.pid > 0) tracer_pid.store(sample.pid, std::memory_order_relaxed);
        tracer_status.store(sample.complete ? 1 : -1, std::memory_order_relaxed);
    }

    void sample_executable_text() {
        SelfTextVerification status{};
        (void)inspect_self_text(read_self_maps(), &status);
        const int value = status == SelfTextVerification::kModified ? 2 :
                          status == SelfTextVerification::kMatched ? 1 : -1;
        if (text_status.load(std::memory_order_relaxed) != 2)
            text_status.store(value, std::memory_order_relaxed);
    }

    void sample_libart_text() {
        const auto result = verify_libart_text(read_self_maps());
        const int value = result == SelfTextVerification::kModified ? 2 :
                          result == SelfTextVerification::kMatched ? 1 : -1;
        if (libart_text_status.load(std::memory_order_relaxed) != 2)
            libart_text_status.store(value, std::memory_order_relaxed);
        if (result == SelfTextVerification::kModified && common::fail_stop_enabled()) common::fail_stop();
    }

    void sample_build_checksum() {
        const auto result = verify_build_text_checksum();
        const int value = result == SelfTextVerification::kModified ? 2 :
                          result == SelfTextVerification::kMatched ? 1 : -1;
        if (checksum_state.load(std::memory_order_relaxed) != 2)
            checksum_state.store(value, std::memory_order_relaxed);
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

    // NativeTest's worker calls Crash() when any continuous integrity check fails.
    void enforce_fail_stop() const {
        if (!common::fail_stop_enabled()) return;
        if (checksum_state.load(std::memory_order_relaxed) == 2 || text_status.load(std::memory_order_relaxed) == 2 ||
            libart_text_status.load(std::memory_order_relaxed) == 2 ||
            hw_status.load(std::memory_order_relaxed) == 2 || tracer_pid.load(std::memory_order_relaxed) > 0 ||
            accesses.load(std::memory_order_relaxed) > 0) common::fail_stop();
    }

    void loop() {
        const auto now = std::chrono::steady_clock::now();
        auto next = now + std::chrono::seconds(1);
        auto next_text = now + std::chrono::seconds(5);
#if defined(__aarch64__)
        auto next_hardware = now + std::chrono::seconds(1);
#endif
        while (!stop.load(std::memory_order_relaxed)) {
            enforce_fail_stop();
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
                        if (event->mask & IN_Q_OVERFLOW) {
                            overflows.fetch_add(1, std::memory_order_relaxed);
                            // An ignored notification may have been lost. Clear
                            // registrations and rebuild, preserving positive evidence.
                            while (!known.empty()) remove_thread_watch(known.begin());
                            if (self_watch >= 0) inotify_rm_watch(fd, self_watch);
                            self_watch = -1;
                            self_armed.store(false, std::memory_order_relaxed);
                        }
                        if (event->mask & IN_IGNORED) {
                            invalidations.fetch_add(1, std::memory_order_relaxed);
                            if (event->wd == self_watch) {
                                self_watch = -1;
                                self_armed.store(false, std::memory_order_relaxed);
                            }
                            forget_ignored_watch(known, event->wd);
                        }
                        offset += length;
                    }
                } while (count > 0);
            }
            if (std::chrono::steady_clock::now() >= next) {
                refresh_thread_watches();
                sample_tracer();
                sample_build_checksum();
                next = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            }
            // Backing-file comparison is IO-heavy; retain the extra 5s check.
            // Active PTRACE_SETREGSET runs only in a watchdog-bounded child
            // every 1s, as in NativeTest. Never write debug registers in the parent app.
            if (std::chrono::steady_clock::now() >= next_text) {
                sample_executable_text();
                sample_libart_text();
                next_text = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            }
#if defined(__aarch64__)
            if (std::chrono::steady_clock::now() >= next_hardware) {
                sample_hardware();
                next_hardware = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            }
#endif
        }
    }

    std::once_flag once;
    std::thread worker;
    std::atomic<bool> stop{false};
    std::atomic<int> init_error{0}, restore_error{0}, watches{0}, accesses{0}, tracer_pid{0};
    std::atomic<int> watch_errors{0}, watch_error_history{0}, overflows{0}, invalidations{0}, text_status{0}, libart_text_status{0}, checksum_state{0}, hw_status{0}, tracer_status{0};
    RuntimeWatchMap known;
    RuntimeWatchMap::iterator remove_thread_watch(RuntimeWatchMap::iterator it) {
        return erase_thread_watch(known, self_watch, it, [this](int wd) {
            inotify_rm_watch(fd, wd);
        });
    }
    int self_watch = -1;
    std::atomic<bool> self_armed{false};
    int fd = -1;
    // Published by call_once before any caller reads the initial state.
    int initial_dumpable = -1;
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
    const bool initialized = m.start_once();
    if (!m.armed()) {
        return {observation("Continuous AntiDebug unavailable",
            "Monitor worker could not be started; no negative result inferred.", FindingSeverity::kLow, FindingCoverage::kIncomplete)};
    }
    std::vector<Finding> findings{observation("Continuous AntiDebug monitor",
        std::string("Periodic TracerPid (1s), build checksum (1s), backing ELF (5s), disposable-child hardware ") +
        "GET/SETREGSET (1s); inotify armed=" + std::to_string(m.inotify_armed()) +
        "; watches added=" + std::to_string(m.watch_count()) +
        "; watch invalidations=" + std::to_string(m.invalidated_watches()) +
        "; historical thread-watch errors=" + std::to_string(m.historical_watch_errors()) +
        "; tracer sample state=" + std::to_string(m.tracer_sample_status()) +
        "; self-text state=" + std::to_string(m.executable_status()) +
        "; libart-text state=" + std::to_string(m.libart_status()) +
        "; build checksum state=" + std::to_string(m.checksum_status()) +
        "; child-HW state=" + std::to_string(m.hardware_status()) +
        "; initialized this snapshot=" + std::to_string(initialized) +
        "; watch setup dumpable=" + std::to_string(m.setup_dumpable()) +
        "; dumpability restore errno=" + std::to_string(m.dumpability_restore_error()) +
        ". Watch registration may briefly enable dumpability and restores the incoming state; no parent-process register writes.")};
    if (!m.inotify_armed() || m.unavailable_thread_watches() > 0 || m.overflow_events() > 0 || m.dumpability_restore_error() != 0) {
        findings.push_back(observation("Continuous AntiDebug coverage incomplete",
            "inotify errno=" + std::to_string(m.error()) +
            ", thread-watch errors=" + std::to_string(m.unavailable_thread_watches()) +
            ", overflow events=" + std::to_string(m.overflow_events()) +
            ", dumpability restore errno=" + std::to_string(m.dumpability_restore_error()) +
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
    if (m.checksum_status() == 2) {
        findings.push_back(observation("Continuous build text checksum differs",
            "Executable section bytes differ from the independent build-time CRC32.",
            FindingSeverity::kHigh));
    } else if (m.checksum_status() != 1) {
        findings.push_back(observation("Continuous build text checksum unavailable",
            "The build-time executable checksum could not be verified.",
            FindingSeverity::kLow, FindingCoverage::kIncomplete));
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
