/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

#include "systemproperties/prop_area_reader.h"
#include "systemproperties/prop_area_contexts.h"
#include "systemproperties/prop_area_format.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <set>
#include <string_view>
#include <utility>

namespace systemproperties {
    namespace {

        struct AreaValue {
            uint32_t serial;
            std::string value;
        };

        struct LibcValue {
            bool completed = false;
            std::optional<std::string> value;
        };

        LibcValue read_libc_value(const std::string &property) {
            const prop_info *info = __system_property_find(property.c_str());
            if (info == nullptr) {
                return {true, std::nullopt};
            }
            LibcValue result;
            __system_property_read_callback(info, [](void *cookie, const char *, const char *value,
                                                     uint32_t) {
                auto &read = *static_cast<LibcValue *>(cookie);
                if (value != nullptr) {
                    read.value = value;
                    read.completed = true;
                }
            }, &result);
            return result;
        }

        class MappedPropertyReader {
        public:
            MappedPropertyReader(const uint8_t *data, size_t size) : data_(data), size_(size) {}

            std::optional<uint32_t> find(std::string_view property) const {
                const auto *node = object_at<DiskPropTrieNode>(0);
                if (node == nullptr || node->namelen != 0 || property.empty()) {
                    return std::nullopt;
                }
                size_t remaining_nodes = size_ / sizeof(DiskPropTrieNode);
                size_t begin = 0;
                while (begin < property.size()) {
                    const size_t dot = property.find('.', begin);
                    const auto token = property.substr(begin, dot == std::string_view::npos
                            ? property.size() - begin : dot - begin);
                    if (token.empty()) {
                        return std::nullopt;
                    }
                    uint32_t offset = load(&node->children);
                    node = nullptr;
                    while (offset != 0 && remaining_nodes > 0) {
                        --remaining_nodes;
                        const auto *candidate = object_at<DiskPropTrieNode>(offset);
                        if (candidate == nullptr || candidate->namelen >=
                                size_ - offset - sizeof(DiskPropTrieNode) ||
                            candidate->name[candidate->namelen] != '\0') {
                            return std::nullopt;
                        }
                        // AOSP orders sibling nodes by length first, then by name
                        // AOSP android-17.0.0_r1, prop_area.cpp:220
                        const int order = token.size() == candidate->namelen
                                ? token.compare(std::string_view(candidate->name, candidate->namelen))
                                : (token.size() < candidate->namelen ? -1 : 1);
                        if (order == 0) {
                            node = candidate;
                            break;
                        }
                        offset = load(order < 0 ? &candidate->left : &candidate->right);
                    }
                    if (node == nullptr) {
                        return std::nullopt;
                    }
                    if (dot == std::string_view::npos) {
                        const uint32_t prop_offset = load(&node->prop);
                        if (prop_offset == 0 || object_at<DiskPropInfo>(prop_offset) == nullptr) {
                            return std::nullopt;
                        }
                        const auto name = string_at(prop_offset + sizeof(DiskPropInfo));
                        return name && *name == property ? std::optional<uint32_t>(prop_offset)
                                                        : std::nullopt;
                    }
                    begin = dot + 1;
                }
                return std::nullopt;
            }

            std::optional<AreaValue> read(uint32_t offset, std::string_view property) const {
                const auto *prop = object_at<DiskPropInfo>(offset);
                if (prop == nullptr) {
                    return std::nullopt;
                }
                const uint32_t serial = load(&prop->serial);
                if ((serial & 1U) != 0) {
                    return std::nullopt;
                }
                std::string value;
                // AOSP bionic/libc/system_properties/system_properties.cpp, ReadCallback:
                // is_long() is meaningful only for ro. properties; mutable serials
                // may set the same bit as part of their update counter.
                if (property.starts_with("ro.") && (serial & kLongFlag) != 0) {
                    const uint32_t relative = prop->long_property.offset;
                    if (relative < sizeof(DiskPropInfo) || relative >= size_ - offset) {
                        return std::nullopt;
                    }
                    const auto long_value = string_at(offset + relative);
                    if (!long_value) {
                        return std::nullopt;
                    }
                    value.assign(*long_value);
                } else if (property.starts_with("ro.")) {
                    // Android 15/16 appcompat writes can leave the old serial length
                    // ReadCallback uses the string itself for read-only properties
                    // AOSP android-16.0.0_r1, system_properties.cpp:249 and :397
                    const auto *end = static_cast<const char *>(std::memchr(prop->value, '\0', PROP_VALUE_MAX));
                    if (end == nullptr) {
                        return std::nullopt;
                    }
                    value.assign(prop->value, end);
                } else {
                    const size_t length = serial >> 24;
                    if (length >= PROP_VALUE_MAX) {
                        return std::nullopt;
                    }
                    value.assign(prop->value, length);
                    if (prop->value[length] != '\0' || value.find('\0') != std::string::npos) {
                        return std::nullopt;
                    }
                }
                // Skip an update in progress instead of waiting for the property writer
                // AOSP android-17.0.0_r1, system_properties.cpp:209-224
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__atomic_load_n(&prop->serial, __ATOMIC_RELAXED) != serial) {
                    return std::nullopt;
                }
                return AreaValue{serial, std::move(value)};
            }

        private:
            static uint32_t load(const uint32_t *value) {
                return __atomic_load_n(value, __ATOMIC_ACQUIRE);
            }

            template<typename T>
            const T *object_at(uint32_t offset) const {
                if (offset % alignof(T) != 0 || offset > size_ || size_ - offset < sizeof(T)) {
                    return nullptr;
                }
                return reinterpret_cast<const T *>(data_ + offset);
            }

            std::optional<std::string_view> string_at(size_t offset) const {
                if (offset >= size_) {
                    return std::nullopt;
                }
                const auto *start = reinterpret_cast<const char *>(data_ + offset);
                const auto *end = static_cast<const char *>(std::memchr(start, '\0', size_ - offset));
                if (end == nullptr) {
                    return std::nullopt;
                }
                return std::string_view(start, static_cast<size_t>(end - start));
            }

            const uint8_t *data_;
            size_t size_;
        };

        struct MappedArea {
            std::string context;
            void *mapping;
            size_t mapping_size;
            MappedPropertyReader reader;

            ~MappedArea() {
                munmap(mapping, mapping_size);
            }
        };

        std::unique_ptr<MappedArea> map_area(const std::string &context) {
            const std::string path = std::string(kPropAreaDirectory) + "/" + context;
            const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) {
                return nullptr;
            }
            struct stat metadata{};
            if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
                metadata.st_size < static_cast<off_t>(sizeof(DiskPropAreaHeader)) ||
                static_cast<uint64_t>(metadata.st_size) > std::numeric_limits<size_t>::max()) {
                close(fd);
                return nullptr;
            }
            const size_t size = static_cast<size_t>(metadata.st_size);
            void *mapping = mmap(nullptr, size, PROT_READ, MAP_SHARED, fd, 0);
            close(fd);
            if (mapping == MAP_FAILED) {
                return nullptr;
            }
            const auto *header = static_cast<const DiskPropAreaHeader *>(mapping);
            const uint32_t used = __atomic_load_n(&header->bytes_used, __ATOMIC_ACQUIRE);
            if (header->magic == kPropAreaMagic && header->version == kPropAreaVersion &&
                used >= sizeof(DiskPropTrieNode) && used <= size - sizeof(DiskPropAreaHeader)) {
                return std::unique_ptr<MappedArea>(new MappedArea{
                        context, mapping, size, MappedPropertyReader(header->data, used)});
            }
            munmap(mapping, size);
            return nullptr;
        }

        struct PropertyLocation {
            const MappedArea *area;
            uint32_t offset;
        };

        std::vector<PropertyLocation> find_property(
                const std::vector<std::unique_ptr<MappedArea>> &areas, std::string_view property) {
            std::vector<PropertyLocation> matches;
            for (const auto &area: areas) {
                if (const auto offset = area->reader.find(property)) {
                    matches.push_back({area.get(), *offset});
                }
            }
            return matches;
        }

    }  // namespace

    PropAreaReadSnapshot read_mapped_properties(const std::vector<std::string> &properties) {
        PropAreaReadSnapshot snapshot;
        std::vector<std::unique_ptr<MappedArea>> areas;
        for (const auto &context: read_prop_area_contexts()) {
            if (auto area = map_area(context)) {
                areas.push_back(std::move(area));
            }
        }
        snapshot.context_count = static_cast<int>(areas.size());

        // Android 15/16 bind-mount the override directory at the normal path
        // Android 17 keeps that path and enables lookup by an extra name prefix
        // AOSP android-17.0.0_r1, system_properties.cpp:145 and :175
        const bool use_overrides = std::getenv("BIONIC_APPCOMPAT_OVERRIDE") != nullptr;
        const std::set<std::string> requested(properties.begin(), properties.end());
        for (const auto &property: requested) {
            std::string area_property = property;
            std::vector<PropertyLocation> matches;
            if (use_overrides) {
                area_property = "ro.appcompat_override." + property;
                matches = find_property(areas, area_property);
            }
            if (matches.empty()) {
                area_property = property;
                matches = find_property(areas, area_property);
            }
            // A name found in several context files has no single reference value
            if (matches.size() != 1) {
                continue;
            }
            const auto &[area, offset] = matches.front();
            const auto before = area->reader.read(offset, area_property);
            if (!before) {
                continue;
            }
            const auto libc = read_libc_value(property);
            const auto libc_again = read_libc_value(property);
            const auto after = area->reader.read(offset, area_property);
            if (!after || before->serial != after->serial || before->value != after->value ||
                !libc.completed || !libc_again.completed || libc.value != libc_again.value) {
                continue;
            }
            snapshot.reads.push_back({property, area->context, before->value, libc.value, area_property});
        }
        return snapshot;
    }

}  // namespace systemproperties
