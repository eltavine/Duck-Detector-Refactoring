#include "preload/mnt_strings_probe.h"
#include <cassert>
#include <cerrno>
#include <string>
#include <cstdio>
#include <array>
#include <sys/mman.h>
#include <unistd.h>

using namespace duckdetector::preload::mnt_strings;

int main() {
    constexpr char rawBytes[] = "magisk\0 /data/adb/modules\0 tmpfs\0 rw,relatime\0";
    const std::string raw(rawBytes, sizeof(rawBytes));
    Record record;
    assert(parse_bionic_buffer(raw.data(), raw.size(), record));
    assert(record.source == "magisk");
    assert(record.target == "/data/adb/modules");
    assert(record.filesystem == "tmpfs");
    assert(suspicious(record));
    const std::string visible = "42 40 0:5 / /data/adb/modules rw - tmpfs magisk rw\n";
    assert(present_in_mountinfo(record, visible));
    assert(!present_in_mountinfo(record, "43 40 0:5 / /data/adb/modulesx rw - tmpfs magisk rw\n"));
    assert(!present_in_mountinfo(record, "44 40 0:5 / /data/adb/modules rw - ext4 magisk rw\n"));
    assert(!present_in_mountinfo(record, "45 40 0:5 / /data/adb/modules rw - tmpfs tmpfs rw\n"));
    // Historical marker after >512 KiB of live mountinfo must still be found.
    FILE *stream = tmpfile();
    assert(stream);
    const std::string unrelated = "47 40 0:5 / /data/user/0 rw - tmpfs tmpfs rw\n";
    for (int index = 0; index < 16000; ++index) {
        assert(fwrite(unrelated.data(), 1, unrelated.size(), stream) == unrelated.size());
    }
    assert(fwrite(visible.data(), 1, visible.size(), stream) == visible.size());
    rewind(stream);
    bool complete = false;
    assert(present_in_mountinfo_stream(record, stream, complete));
    assert(complete);
    fclose(stream);
    stream = tmpfile();
    assert(stream);
    assert(fwrite(unrelated.data(), 1, unrelated.size(), stream) == unrelated.size());
    rewind(stream);
    assert(!present_in_mountinfo_stream(record, stream, complete));
    assert(complete);
    fclose(stream);
    constexpr char malformedBytes[] = "root\0bad_target\0ext4\0rw\0";
    const std::string malformed(malformedBytes, sizeof(malformedBytes));
    assert(!parse_bionic_buffer(malformed.data(), malformed.size(), record));
    assert(!parse_bionic_buffer(nullptr, 0, record));
    assert(!parse_bionic_buffer("\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16, record));
    assert(is_sensitive_partition("/system/bin"));
    assert(!is_sensitive_partition("/data/user"));
    // Exercise several pipe chunks and verify that the source is unmodified.
    std::array<char, 16384> source{}, destination{};
    for (std::size_t i = 0; i < source.size(); ++i) source[i] = static_cast<char>(i % 127);
    const auto original = source;
    int error = -1;
    assert(detail::read_self_bytes(reinterpret_cast<uintptr_t>(source.data()),
                                  destination.data(), destination.size(), error));
    assert(error == 0 && destination == original && source == original);
    const auto page = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
    auto *mapping = static_cast<char *>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    assert(mapping != MAP_FAILED);
    assert(mprotect(mapping + page, page, PROT_NONE) == 0);
    // A copy with an unreadable tail is a failure, even if its prefix was read.
    assert(!detail::read_self_bytes(reinterpret_cast<uintptr_t>(mapping + page - 16),
                                   destination.data(), 32, error));
    assert(error == EFAULT);
    assert(munmap(mapping, page * 2) == 0);
    HistoricalSample empty;
    assert(empty.status == "not_attempted");
    assert(empty.error == 0);
    return 0;
}
