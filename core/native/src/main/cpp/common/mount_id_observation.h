// SPDX-License-Identifier: Apache-2.0
#ifndef DUCKDETECTOR_COMMON_MOUNT_ID_OBSERVATION_H
#define DUCKDETECTOR_COMMON_MOUNT_ID_OBSERVATION_H

#include <cstdint>
#include <algorithm>
#include <string_view>
#include <string>
#include <vector>

namespace duckdetector::common {

    struct MountIdObservation {
        int previousId;
        int currentId;
        std::string previousTarget;
        std::string currentTarget;

        [[nodiscard]] std::string detail() const {
            return "Adjacent mountinfo records: " + previousTarget + " (ID " +
                   std::to_string(previousId) + ") -> " + currentTarget + " (ID " +
                   std::to_string(currentId) +
                   "). Mount IDs need not be consecutive; this does not establish hidden mounts.";
        }
    };


    // Preserve NativeTest FindMountidLoophole's *three distinct comparison paths*
    // as observations, not security verdicts. Linux mount IDs are allocated by a
    // namespace-external allocator and can be recycled; even a matching bit mask
    // does not prove a module was hidden. The caller must supply a complete
    // mountinfo capture for an evaluated result.
    struct NativeTestMountIdObservation {
        int legacyBits = 0;
        std::vector<std::string> explanations;
    };

    template<typename Entry>
    NativeTestMountIdObservation observe_nativetest_mount_id_paths(
            const std::vector<Entry>& entries, std::string_view historicalMount = {}) {
        NativeTestMountIdObservation result;
        for (std::size_t index = 0; index < entries.size(); ++index) {
            const auto& current = entries[index];
            if (current.id <= 0) continue;
            const auto hasNextGap = index + 1 < entries.size() &&
                entries[index + 1].id > 0 &&
                static_cast<std::int64_t>(entries[index + 1].id) >
                    static_cast<std::int64_t>(current.id) + 1;
            if (current.target == "/apex/com.android.art" && hasNextGap) {
                result.legacyBits |= 4;
                result.explanations.push_back(
                    "NativeTest bit4 ART successor: mount " + std::to_string(current.id) +
                    " -> " + std::to_string(entries[index + 1].id) +
                    " (" + entries[index + 1].target + ")");
            }
            if (!historicalMount.empty() && current.target == historicalMount &&
                hasNextGap) {
                result.legacyBits |= 8;
                result.explanations.push_back(
                    "NativeTest bit8 historical-mount successor: " +
                    std::to_string(current.id) + " -> " +
                    std::to_string(entries[index + 1].id) +
                    " at " + std::string(historicalMount));
            }
            if (current.target != "/data_mirror") continue;
            std::int64_t cursor = current.id;
            for (int depth = 0; depth < 10; ++depth) {
                const auto previousId = cursor - 1;
                const auto previous = std::find_if(entries.begin(), entries.end(),
                    [previousId](const auto& entry) {
                        return static_cast<std::int64_t>(entry.id) == previousId;
                    });
                if (previous == entries.end()) {
                    result.legacyBits |= 16;
                    result.explanations.push_back(
                        "NativeTest bit16 data_mirror predecessor missing: " +
                        std::to_string(previousId) + " after " +
                        std::to_string(cursor));
                    break;
                }
                if (std::string_view(previous->target).starts_with("/data/user")) break;
                cursor = previousId;
            }
        }
        return result;
    }


    // NativeTest FindMountInfoLoophole also compares statx("/data/data")
    // to the *last literal /data/data mountinfo row*. It does not compare
    // against any ID in the namespace. Expose that exact predicate without
    // treating a covering mount/symlink resolution as malicious.
    enum class NativeTestStatxMountId {
        kNoLiteralMount,
        kSame,
        kDifferent,
    };

    template<typename Entry>
    NativeTestStatxMountId compare_nativetest_data_statx_id(
            const std::vector<Entry>& entries, std::uint64_t resolvedId,
            std::uint64_t& literalId) {
        literalId = 0;
        for (const auto& entry: entries) {
            if (entry.target == "/data/data" && entry.id > 0)
                literalId = static_cast<std::uint64_t>(entry.id);
        }
        if (!literalId || !resolvedId) return NativeTestStatxMountId::kNoLiteralMount;
        return literalId == resolvedId ? NativeTestStatxMountId::kSame
                                       : NativeTestStatxMountId::kDifferent;
    }

    // ACK fs/namespace.c uses a global, reusable ID allocator and iterates a namespace's
    // mount list, not an ID sequence. Source (android14-6.1):
    // https://android.googlesource.com/kernel/common/+/48e3cd973485465613da6d71fa17139773546573/fs/namespace.c
    // Both startup and runtime retain the same local observations without counting
    // supposedly missing mounts or making a security inference from their magnitude.
    template<typename Entry>
    std::vector<MountIdObservation> observe_mount_id_discontinuities(
            const std::vector<Entry> &entries
    ) {
        std::vector<MountIdObservation> observations;
        for (std::size_t index = 1; index < entries.size(); ++index) {
            const auto &previous = entries[index - 1];
            const auto &current = entries[index];
            if (previous.target != "/apex/com.android.art" && current.target != "/data_mirror") {
                continue;
            }
            if (previous.id <= 0 || current.id <= 0 ||
                static_cast<std::int64_t>(current.id) - previous.id == 1) {
                continue;
            }
            observations.push_back({previous.id, current.id, previous.target, current.target});
        }
        return observations;
    }

}  // namespace duckdetector::common

#endif  // DUCKDETECTOR_COMMON_MOUNT_ID_OBSERVATION_H
