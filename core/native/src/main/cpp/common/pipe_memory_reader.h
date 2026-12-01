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

#pragma once
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <unistd.h>

namespace duckdetector::common {
class PipeMemoryReader {
public:
    PipeMemoryReader() {
        int fds[2];
        if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0) {
            read_fd_ = fds[0];
            write_fd_ = fds[1];
        }
    }
    ~PipeMemoryReader() {
        if (read_fd_ >= 0) close(read_fd_);
        if (write_fd_ >= 0) close(write_fd_);
    }
    PipeMemoryReader(const PipeMemoryReader&) = delete;
    PipeMemoryReader& operator=(const PipeMemoryReader&) = delete;
    bool available() const { return read_fd_ >= 0 && write_fd_ >= 0; }

    // copy_from_user in pipe write fails safely on an unmapped address;
    // unlike proc mem, it neither generates mem IN_ACCESS nor forces GUP COW.
    bool read(std::uintptr_t address, std::size_t size, std::uint8_t* out) {
        return available() && read_prefix(address, size, out) == size;
    }

    // A caller searching for positive evidence may also inspect a successfully
    // copied prefix, but must not treat a short copy as complete coverage.
    std::size_t read_prefix(std::uintptr_t address, std::size_t size, std::uint8_t* out) {
        if (!available()) return 0;
        std::size_t done = 0;
        while (done < size) {
            const auto chunk = std::min<std::size_t>(4096, size - done);
            const ssize_t written = TEMP_FAILURE_RETRY(
                ::write(write_fd_, reinterpret_cast<const void*>(address + done), chunk));
            if (written <= 0) { drain(); return done; }
            std::size_t copied = 0;
            while (copied < static_cast<std::size_t>(written)) {
                const ssize_t got = TEMP_FAILURE_RETRY(
                    ::read(read_fd_, out + done + copied, static_cast<std::size_t>(written) - copied));
                if (got <= 0) { drain(); return done + copied; }
                copied += static_cast<std::size_t>(got);
            }
            done += copied;
        }
        return done;
    }
private:
    void drain() {
        std::uint8_t sink[4096];
        while (TEMP_FAILURE_RETRY(::read(read_fd_, sink, sizeof(sink))) > 0) {}
    }
    int read_fd_ = -1;
    int write_fd_ = -1;
};
}  // namespace duckdetector::common
