// SPDX-License-Identifier: Apache-2.0
#include "memory/detectors/maps_gap_probe.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <limits>
#include <sys/uio.h>
#include <unistd.h>

namespace duckdetector::memory::maps_gap {
namespace {

bool hex_address(const char*& p, std::uintptr_t& address) {
    const char* first = p;
    address = 0;
    for (;;) {
        const unsigned digit = *p >= '0' && *p <= '9' ? *p - '0' :
                (*p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : 16);
        if (digit == 16) return p != first;
        if (address > (std::numeric_limits<std::uintptr_t>::max() - digit) / 16)
            return false;
        address = address * 16 + digit;
        ++p;
    }
}

bool parse_range(const char* line, Range& range, std::size_t page) {
    const char* p = line;
    if (!hex_address(p, range.start) || *p++ != '-' || !hex_address(p, range.end) ||
        *p++ != ' ' || std::strlen(p) < 5) return false;
    return range.start < range.end && range.start % page == 0 && range.end % page == 0 &&
           (p[0] == 'r' || p[0] == '-') && (p[1] == 'w' || p[1] == '-') &&
           (p[2] == 'x' || p[2] == '-') && (p[3] == 'p' || p[3] == 's') && p[4] == ' ';
}

template<typename Header>
bool valid_elf_header(const unsigned char* bytes, std::size_t length) {
    if (length < sizeof(Header)) return false;
    Header header{};
    std::memcpy(&header, bytes, sizeof(header));
    return header.e_version == EV_CURRENT && header.e_ehsize == sizeof(Header) &&
           (header.e_type == ET_DYN || header.e_type == ET_EXEC);
}

bool elf_header(const unsigned char* bytes, std::size_t length) {
    if (length < EI_NIDENT || std::memcmp(bytes, ELFMAG, SELFMAG) != 0 ||
        bytes[EI_DATA] != ELFDATA2LSB || bytes[EI_VERSION] != EV_CURRENT) return false;
    if (bytes[EI_CLASS] == ELFCLASS64) return valid_elf_header<Elf64_Ehdr>(bytes, length);
    if (bytes[EI_CLASS] == ELFCLASS32) return valid_elf_header<Elf32_Ehdr>(bytes, length);
    return false;
}

}  // namespace

int read_ranges(Range* ranges, std::size_t& count, std::size_t page_size) {
    count = 0;
    const int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    char buffer[4096], prefix[64]{};
    std::size_t used = 0, total = 0;
    int error = 0;
    // Only the address/permission prefix is needed; arbitrarily long paths are not split into maps.
    auto finish_line = [&]() {
        prefix[used] = '\0';
        Range range;
        if (!parse_range(prefix, range, page_size) ||
            (count && range.start < ranges[count - 1].end)) return EPROTO;
        if (count == kMaxMaps) return EOVERFLOW;
        ranges[count++] = range;
        used = 0;
        return 0;
    };
    while (!error) {
        const ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { error = errno; break; }
        if (n == 0) { if (used) error = EPROTO; break; }
        total += static_cast<std::size_t>(n);
        if (total > 8 * 1024 * 1024) { error = EOVERFLOW; break; }
        for (ssize_t i = 0; i < n && !error; ++i) {
            if (buffer[i] == '\n') error = finish_line();
            else if (used < sizeof(prefix) - 1) prefix[used++] = buffer[i];
        }
    }
    close(fd);
    return error ? error : (count ? 0 : ENODATA);
}

void read_content(Candidate& candidate, Scratch& scratch, std::size_t& remaining) {
    const auto length = candidate.range.end - candidate.range.start;
    candidate.requested = std::min({length, kContentPerSpan, remaining});
    remaining -= candidate.requested;
    if (candidate.requested == 0) { candidate.read_error = E2BIG; return; }
    std::size_t overlap = 0;
    while (candidate.bytes_read < candidate.requested) {
        const auto step = std::min<std::size_t>(65536, candidate.requested - candidate.bytes_read);
        iovec local{scratch.content + overlap, step};
        iovec remote{reinterpret_cast<void*>(candidate.range.start + candidate.bytes_read), step};
        const ssize_t n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { candidate.read_error = n < 0 ? errno : EIO; break; }
        const auto got = static_cast<std::size_t>(n);
        if (got > step) { candidate.read_error = EPROTO; break; }
        if (!candidate.bytes_read) candidate.elf_header = elf_header(scratch.content, got);
        const auto available = overlap + got;
        for (std::size_t m = 0; m < sizeof(kMarkers) / sizeof(kMarkers[0]); ++m) {
            const auto size = std::strlen(kMarkers[m]) + 1;
            for (std::size_t i = 0; i + size <= available; ++i) {
                if ((i == 0 ? candidate.bytes_read == 0 : scratch.content[i - 1] == 0) &&
                    std::memcmp(scratch.content + i, kMarkers[m], size) == 0) {
                    candidate.markers |= 1U << m;
                    break;
                }
            }
        }
        candidate.bytes_read += got;
        if (got != step) { candidate.read_error = EIO; break; }
        // Preserve complete symbol strings that straddle read chunks; never inspect unread bytes.
        overlap = std::min<std::size_t>(32, available);
        std::memmove(scratch.content, scratch.content + available - overlap, overlap);
    }
}

}  // namespace duckdetector::memory::maps_gap
