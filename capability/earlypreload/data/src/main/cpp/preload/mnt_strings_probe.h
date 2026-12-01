#ifndef DUCKDETECTOR_PRELOAD_MNT_STRINGS_PROBE_H
#define DUCKDETECTOR_PRELOAD_MNT_STRINGS_PROBE_H

#include <cstddef>
#include <cstdio>
#include <cstdint>
#include <string>
#include <string_view>

namespace duckdetector::preload::mnt_strings {

struct Record {
    std::string source;
    std::string target;
    std::string filesystem;
    std::string options;
};

// Bionic getmntent_r() writes four NUL-separated strings into the TLS buffer.
// This parser is deliberately independent of libc/private TLS offsets.
bool parse_bionic_buffer(const char *bytes, std::size_t size, Record &out);
bool suspicious(const Record &record);
bool is_sensitive_partition(std::string_view path);
bool present_in_mountinfo(const Record &record, std::string_view mountinfo);
// Consume the entire readable stream, without truncating at an arbitrary
// mountinfo byte budget. An incomplete stream can never establish absence.
bool present_in_mountinfo_stream(const Record &record, FILE *stream,
                                 bool &complete);

struct HistoricalSample {
    std::string status = "not_attempted";
    bool observed = false;
    int error = 0;
    Record record;
};

// One bounded fork determines the same-thread TLS buffer address without reading
// the parent's TLS; a checked pipe copy reads the original parent bytes.
HistoricalSample sample_parent_tls();

namespace detail {
// Full checked self-read, or false with the original I/O error. A partial
// copy must never be used to establish a historical record.
bool read_self_bytes(uintptr_t address, char *out, std::size_t size, int &error);
}

}  // namespace duckdetector::preload::mnt_strings
#endif
