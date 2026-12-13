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

#include "zygisk/probes/simd_stack_probe.h"

#include <android/api-level.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace duckdetector::zygisk {
namespace {
    SimdStackObservation observation;
    pid_t capture_pid = 0;

    // Read into BSS, never onto the stack being inspected. Capture once before
    // the scanner's allocations or JNI lookups can overwrite older frames.
    __attribute__((constructor(201))) void capture_initial_stack() {
        capture_pid = getpid();
        observation.state = SimdStackObservation::State::kUnsupported;
#if defined(__aarch64__)
        const int api = android_get_device_api_level();
        if (api < 33 || api > 35) return;
        observation.state = SimdStackObservation::State::kUnavailable;
        if (syscall(SYS_gettid) != getpid()) return;
        FILE *maps = fopen("/proc/self/maps", "re");
        if (maps == nullptr) return;
        char line[512];
        unsigned long long low = 0, high = 0;
        while (fgets(line, sizeof(line), maps) != nullptr) {
            if (strstr(line, "[stack]") == nullptr) continue;
            char permissions[5] = {};
            if (sscanf(line, "%llx-%llx %4s", &low, &high, permissions) != 3 ||
                permissions[0] != 'r') low = high = 0;
            break;
        }
        fclose(maps);
        if (high <= low) return;
        static uint8_t captured[64 * 1024];
        const size_t size = high - low < sizeof(captured)
                ? static_cast<size_t>(high - low) : sizeof(captured);
        const int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        size_t done = 0;
        while (done < size) {
            const ssize_t read_count = pread64(fd, captured + done, size - done,
                                               static_cast<off64_t>(high - size + done));
            if (read_count < 0 && errno == EINTR) continue;
            if (read_count <= 0) break;
            done += static_cast<size_t>(read_count);
        }
        close(fd);
        if (done == size) observation = inspect_simd_stack(captured, size);
        // Do not keep a stack snapshot for later consumers or exports.
        volatile uint8_t *wipe = captured;
        for (size_t i = 0; i < size; ++i) wipe[i] = 0;
#endif
    }
}

SimdStackObservation early_simd_stack_observation() {
    // A forked child must not present an ancestor's capture as its own.
    if (observation.state != SimdStackObservation::State::kUnsupported && capture_pid != getpid()) {
        SimdStackObservation unavailable;
        unavailable.state = SimdStackObservation::State::kUnavailable;
        return unavailable;
    }
    return observation;
}
}  // namespace duckdetector::zygisk
