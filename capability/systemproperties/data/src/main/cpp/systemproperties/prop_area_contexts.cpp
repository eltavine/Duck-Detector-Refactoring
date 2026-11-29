/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

#include "systemproperties/prop_area_contexts.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>

namespace systemproperties {
    namespace {

        // AOSP Android 10-17, property_info_parser.h:61
        struct PropertyInfoHeader {
            uint32_t current_version;
            uint32_t minimum_supported_version;
            uint32_t size;
            uint32_t contexts_offset;
            uint32_t types_offset;
            uint32_t root_offset;
        };

        static_assert(sizeof(PropertyInfoHeader) == 24);

        std::vector<std::string> parse_contexts(const uint8_t *data, size_t size) {
            const auto *header = reinterpret_cast<const PropertyInfoHeader *>(data);
            if (header->minimum_supported_version > 1 || header->size != size) {
                return {};
            }
            const size_t offset = header->contexts_offset;
            if (offset < sizeof(PropertyInfoHeader) || offset % alignof(uint32_t) != 0 ||
                offset > size - sizeof(uint32_t)) {
                return {};
            }
            const auto *table = reinterpret_cast<const uint32_t *>(data + offset);
            const uint32_t count = table[0];
            if (count > (size - offset - sizeof(uint32_t)) / sizeof(uint32_t)) {
                return {};
            }

            std::vector<std::string> contexts;
            for (uint32_t index = 0; index < count; ++index) {
                const uint32_t name_offset = table[index + 1];
                if (name_offset < sizeof(PropertyInfoHeader) || name_offset >= size) {
                    return {};
                }
                const auto *name = reinterpret_cast<const char *>(data + name_offset);
                const auto *end = static_cast<const char *>(std::memchr(name, '\0', size - name_offset));
                if (end == nullptr) {
                    return {};
                }
                const std::string context(name, end);
                if (context.empty() || context == "." || context == ".." ||
                    context.find('/') != std::string::npos) {
                    return {};
                }
                contexts.push_back(context);
            }
            std::sort(contexts.begin(), contexts.end());
            contexts.erase(std::unique(contexts.begin(), contexts.end()), contexts.end());
            return contexts;
        }

    }  // namespace

    std::vector<std::string> read_prop_area_contexts() {
        // AOSP creates the directory with mode 0711, so apps cannot list its files
        // Read context names from property_info, as ContextsSerialized does
        // Android 17, contexts_serialized.cpp:45 and :109
        const std::string path = std::string(kPropAreaDirectory) + "/property_info";
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            return {};
        }
        struct stat metadata{};
        if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
            metadata.st_size < static_cast<off_t>(sizeof(PropertyInfoHeader)) ||
            static_cast<uint64_t>(metadata.st_size) > std::numeric_limits<size_t>::max()) {
            close(fd);
            return {};
        }
        const size_t size = static_cast<size_t>(metadata.st_size);
        void *mapping = mmap(nullptr, size, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (mapping == MAP_FAILED) {
            return {};
        }
        auto contexts = parse_contexts(static_cast<const uint8_t *>(mapping), size);
        munmap(mapping, size);
        return contexts;
    }

}  // namespace systemproperties
