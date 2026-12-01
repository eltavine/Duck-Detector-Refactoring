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

#include "systemproperties/prop_area_parser.h"

#include <algorithm>
#include <cstring>

namespace systemproperties {

    size_t align_up(size_t value) {
        return (value + (kByteAlignment - 1)) & ~(kByteAlignment - 1);
    }

    PropAreaParser::PropAreaParser(const uint8_t *data, size_t bytes_used, bool mark_dirty_backup)
            : data_(data),
              bytes_used_(bytes_used),
              occupied_(bytes_used, 0),
              mark_dirty_backup_(mark_dirty_backup) {}

    template<typename T>
    const T *PropAreaParser::object_at(uint32_t offset) const {
        if (offset % kByteAlignment != 0 || offset > bytes_used_) {
            return nullptr;
        }
        if (bytes_used_ - offset < sizeof(T)) {
            return nullptr;
        }
        return reinterpret_cast<const T *>(data_ + offset);
    }

    bool PropAreaParser::parse(std::vector<HoleRun> *holes) {
        if (holes == nullptr || data_ == nullptr) {
            return false;
        }

        const auto *root = object_at<DiskPropTrieNode>(0);
        if (root == nullptr || root->namelen != 0) {
            return false;
        }

        if (!mark_range(0, sizeof(DiskPropTrieNode))) {
            return false;
        }
        // Android 10 starts live objects here; Android 11 adds a dirty value backup.
        // AOSP bionic/libc/system_properties/include/system_properties/prop_area.h:
        // prop_area constructor and dirty_backup_area(); the reserved PROP_VALUE_MAX
        // block lets ReadMutablePropertyValue read the old value while a writer updates it.
        // Reserve it before traversal on applicable SDKs so a live allocation overlapping
        // the backup is reported as malformed layout, rather than silently accepted.
        if (mark_dirty_backup_ &&
            !mark_range(static_cast<uint32_t>(sizeof(DiskPropTrieNode)),
                        kDirtyBackupAreaSize)) {
            return false;
        }

        if (!visit_root(root)) {
            return false;
        }

        return collect_holes(holes);
    }

    bool PropAreaParser::visit_properties(const PropertyVisitor &visitor) const {
        if (!visitor || !data_) return false;
        const auto *root = object_at<DiskPropTrieNode>(0);
        if (!root || root->namelen != 0) return false;
        struct Pending { uint32_t offset; bool property; };
        std::vector<Pending> pending{{root->prop, true}, {root->children, false},
                                     {root->right, false}, {root->left, false}};
        std::unordered_set<uint32_t> nodes, properties;
        bool complete = true;
        while (!pending.empty()) {
            const auto item = pending.back();
            pending.pop_back();
            if (!item.offset) continue;
            if (item.property) {
                // Duplicate prop references do not count twice. The layout pass
                // independently reports their overlap.
                if (!properties.insert(item.offset).second) continue;
                const auto *prop = object_at<DiskPropInfo>(item.offset);
                if (!prop || item.offset > UINT32_MAX - sizeof(DiskPropInfo)) {
                    complete = false;
                    continue;
                }
                const auto offset = item.offset + static_cast<uint32_t>(sizeof(DiskPropInfo));
                const auto length = bounded_c_string_length(offset);
                if (!length) { complete = false; continue; }
                visitor(*this, item.offset, *prop,
                        std::string_view(reinterpret_cast<const char *>(data_ + offset), *length));
                continue;
            }
            if (!nodes.insert(item.offset).second) continue;
            const auto *node = object_at<DiskPropTrieNode>(item.offset);
            if (!node || item.offset > UINT32_MAX - sizeof(DiskPropTrieNode)) {
                complete = false;
                continue;
            }
            const auto length = bounded_c_string_length(
                    item.offset + static_cast<uint32_t>(sizeof(DiskPropTrieNode)));
            if (!length || *length != node->namelen) {
                complete = false;
                continue;
            }
            pending.push_back({node->prop, true});
            pending.push_back({node->children, false});
            pending.push_back({node->right, false});
            pending.push_back({node->left, false});
        }
        return complete;
    }

    const uint8_t *PropAreaParser::data() const {
        return data_;
    }

    std::optional<size_t> PropAreaParser::bounded_c_string_length(uint32_t offset) const {
        if (offset >= bytes_used_) {
            return std::nullopt;
        }
        const void *terminator = std::memchr(data_ + offset, '\0', bytes_used_ - offset);
        if (terminator == nullptr) {
            return std::nullopt;
        }
        return static_cast<const uint8_t *>(terminator) - (data_ + offset);
    }

    bool PropAreaParser::visit_root(const DiskPropTrieNode *root) {
        return visit_trie(root->left) &&
               visit_trie(root->right) &&
               visit_trie(root->children) &&
               visit_prop(root->prop);
    }

    bool PropAreaParser::visit_trie(uint32_t offset) {
        // Explicit stack preserves Bionic traversal order without an artificial depth limit.
        struct Pending {
            uint32_t offset;
            bool property;
        };
        std::vector<Pending> pending{{offset, false}};
        while (!pending.empty()) {
            const auto item = pending.back();
            pending.pop_back();
            if (item.offset == 0) continue;
            if (item.property) {
                if (!visit_prop(item.offset)) return false;
                continue;
            }
            if (!visited_nodes_.insert(item.offset).second) {
                allocation_overlap_ = true;
                return false;
            }
            const auto *node = object_at<DiskPropTrieNode>(item.offset);
            if (!node) return false;
            const uint64_t name_offset = static_cast<uint64_t>(item.offset) + sizeof(DiskPropTrieNode);
            if (name_offset > UINT32_MAX) return false;
            const auto name_length = bounded_c_string_length(static_cast<uint32_t>(name_offset));
            if (!name_length || *name_length != node->namelen) return false;
            if (!mark_range(item.offset, align_up(sizeof(DiskPropTrieNode) + *name_length + 1))) return false;
            pending.push_back({node->prop, true});
            pending.push_back({node->children, false});
            pending.push_back({node->right, false});
            pending.push_back({node->left, false});
        }
        return true;
    }

    bool PropAreaParser::visit_prop(uint32_t offset) {
        if (offset == 0) {
            return true;
        }
        if (!visited_props_.insert(offset).second) {
            allocation_overlap_ = true;
            return false;
        }

        const auto *prop = object_at<DiskPropInfo>(offset);
        if (prop == nullptr) {
            return false;
        }

        const uint32_t name_offset = offset + static_cast<uint32_t>(sizeof(DiskPropInfo));
        const auto name_length = bounded_c_string_length(name_offset);
        if (!name_length.has_value()) {
            return false;
        }

        const size_t allocation_size = align_up(sizeof(DiskPropInfo) + *name_length + 1U);
        if (!mark_range(offset, allocation_size)) {
            return false;
        }

        // AOSP bionic/libc/system_properties/system_properties.cpp, ReadCallback:
        // check ro. before interpreting bit 16 as the long-value flag. For mutable
        // properties this bit can instead be part of the serial update counter.
        if (std::string_view(reinterpret_cast<const char *>(data_ + name_offset), *name_length).starts_with("ro.") &&
            (prop->serial & kLongFlag) != 0) {
            const uint32_t relative_offset = prop->long_property.offset;
            if (relative_offset < sizeof(DiskPropInfo)) {
                return false;
            }

            if (relative_offset > bytes_used_ - offset ||
                relative_offset > UINT32_MAX - offset) return false;
            const uint32_t long_value_offset = offset + relative_offset;
            if (long_value_offset >= bytes_used_) {
                return false;
            }

            const auto value_length = bounded_c_string_length(long_value_offset);
            if (!value_length.has_value()) {
                return false;
            }

            if (!mark_range(long_value_offset, align_up(*value_length + 1U))) return false;
        }
        return true;
    }

    bool PropAreaParser::mark_range(uint32_t offset, size_t size) {
        if (size == 0) {
            return true;
        }
        if (offset % kByteAlignment != 0 || size % kByteAlignment != 0) {
            return false;
        }
        if (offset > bytes_used_ || size > bytes_used_ - offset) {
            return false;
        }
        // The trie walker rejects repeated references before marking an object.
        // AOSP bionic/libc/system_properties/prop_area.cpp, allocate_obj:
        // each object consumes a distinct four-byte-aligned allocation.
        // Different allocations must never occupy overlapping bytes.
        if (std::any_of(occupied_.begin() + static_cast<std::ptrdiff_t>(offset),
                        occupied_.begin() + static_cast<std::ptrdiff_t>(offset + size),
                        [](uint8_t byte) { return byte != 0; })) {
            allocation_overlap_ = true;
            return false;
        }
        std::fill(
                occupied_.begin() + static_cast<std::ptrdiff_t>(offset),
                occupied_.begin() + static_cast<std::ptrdiff_t>(offset + size),
                1
        );
        return true;
    }

    bool PropAreaParser::collect_holes(std::vector<HoleRun> *holes) const {
        size_t index = 0;
        while (index < bytes_used_) {
            if (occupied_[index] != 0) {
                ++index;
                continue;
            }

            const size_t start = index;
            while (index < bytes_used_ && occupied_[index] == 0) {
                ++index;
            }
            const size_t length = index - start;
            if (start % kByteAlignment != 0 || length < kByteAlignment ||
                length % kByteAlignment != 0) {
                return false;
            }
            holes->push_back(HoleRun{
                    .offset = static_cast<uint32_t>(start),
                    .length = length,
            });
        }
        return true;
    }

}  // namespace systemproperties
