// SPDX-License-Identifier: Apache-2.0
#include "common/mount_id_observation.h"

#include <cassert>
#include <climits>
#include <string>
#include <vector>

struct Entry {
    int id;
    std::string target;
};

using duckdetector::common::observe_mount_id_discontinuities;
using duckdetector::common::observe_nativetest_mount_id_paths;

int main() {
    // Synthetic mount lists exercise allocator/namespace semantics, not a stock-device baseline.
    for (const int skipped: {1, 2, 3, 8, 16}) {
        for (const bool art: {false, true}) {
            const std::vector<Entry> entries = art
                    ? std::vector<Entry>{{100, "/apex/com.android.art"}, {101 + skipped, "/apex/other"}}
                    : std::vector<Entry>{{100, "/data/user/0"}, {101 + skipped, "/data_mirror"}};
            const auto observations = observe_mount_id_discontinuities(entries);
            assert(observations.size() == 1);
            assert(observations[0].previousId == 100);
            assert(observations[0].currentId == 101 + skipped);
            const auto detail = observations[0].detail();
            assert(detail.find("ID 100") != std::string::npos);
            assert(detail.find("ID " + std::to_string(101 + skipped)) != std::string::npos);
            assert(detail.find("need not be consecutive") != std::string::npos);
            assert(detail.find("Missing") == std::string::npos);
            assert(detail.find("Expected") == std::string::npos);
        }
    }
    // A numerically intermediate ID is visible elsewhere: adjacent records cannot count
    // IDs absent from the namespace. Descending/reused IDs are valid observations too.
    const std::vector<Entry> reordered = {
            {105, "/other"}, {100, "/apex/com.android.art"}, {109, "/data_mirror"},
    };
    assert(observe_mount_id_discontinuities(reordered).size() == 1);
    const std::vector<Entry> descending = {{200, "/data/user"}, {12, "/data_mirror"}};
    assert(observe_mount_id_discontinuities(descending)[0].currentId == 12);
    const std::vector<Entry> large = {{INT_MAX, "/apex/com.android.art"}, {1, "/data_mirror"}};
    assert(observe_mount_id_discontinuities(large).size() == 1);
    const std::vector<Entry> consecutive = {{100, "/apex/com.android.art"}, {101, "/data_mirror"}};
    assert(observe_mount_id_discontinuities(consecutive).empty());
    assert(observe_mount_id_discontinuities(std::vector<Entry>{}).empty());
    assert(observe_mount_id_discontinuities(std::vector<Entry>{{100, "/data_mirror"}}).empty());
    assert(observe_mount_id_discontinuities(std::vector<Entry>{{100, "/apex/com.android.art"}}).empty());
    assert(observe_mount_id_discontinuities(std::vector<Entry>{{1, "/x"}, {900, "/y"}}).empty());
    assert(observe_mount_id_discontinuities(std::vector<Entry>{{0, "/x"}, {9, "/data_mirror"}}).empty());
    // Literal NativeTest bit4: only an ART successor with an upward ID gap.
    assert(observe_nativetest_mount_id_paths(
        std::vector<Entry>{{100, "/apex/com.android.art"}, {104, "/somewhere"}}
    ).legacyBits == 4);
    assert(observe_nativetest_mount_id_paths(
        std::vector<Entry>{{100, "/apex/com.android.art"}, {101, "/somewhere"}}
    ).legacyBits == 0);
    assert(observe_nativetest_mount_id_paths(
        std::vector<Entry>{{INT_MAX, "/apex/com.android.art"}, {1, "/somewhere"}}
    ).legacyBits == 0);

    // Literal bit8 uses the historical target, never the latest live mount.
    const std::vector<Entry> history = {{20, "/debug_ramdisk"}, {24, "/vendor"}};
    assert(observe_nativetest_mount_id_paths(history).legacyBits == 0);
    assert(observe_nativetest_mount_id_paths(history, "/debug_ramdisk").legacyBits == 8);
    assert(observe_nativetest_mount_id_paths(history, "/unrelated").legacyBits == 0);

    // Literal bit16 scans backward by ID from data_mirror, not adjacent rows.
    std::vector<Entry> completeChain{{20, "/data/user/0"}};
    for (int id = 21; id <= 29; ++id) completeChain.push_back({id, "/other"});
    completeChain.push_back({30, "/data_mirror"});
    assert(observe_nativetest_mount_id_paths(completeChain).legacyBits == 0);
    completeChain.erase(completeChain.begin() + 6);  // Missing ID=26.
    const auto hole = observe_nativetest_mount_id_paths(completeChain);
    assert(hole.legacyBits == 16);
    assert(hole.explanations.size() == 1);
    assert(hole.explanations.front().find("26") != std::string::npos);

    // If the predecessor chain has ten existing records and no /data/user,
    // the original check stops without inventing an eleventh missing ID.
    std::vector<Entry> limited;
    for (int id = 40; id <= 49; ++id) limited.push_back({id, "/other"});
    limited.push_back({50, "/data_mirror"});
    assert(observe_nativetest_mount_id_paths(limited).legacyBits == 0);
    // Removing ID40 creates a missing tenth predecessor: the original
    // loop does inspect it, so this must set bit16.
    limited.erase(limited.begin());
    assert(observe_nativetest_mount_id_paths(limited).legacyBits == 16);

    // One original scan can report all three distinct bits.
    const std::vector<Entry> all = {
        {99, "/apex/com.android.art"}, {103, "/debug_ramdisk"},
        {106, "/data_mirror"}
    };
    assert(observe_nativetest_mount_id_paths(all, "/debug_ramdisk").legacyBits == 28);

    // Original uses the last literal /data/data mountinfo row, even if a
    // covering mount with another ID is visible in the same namespace.
    uint64_t literalId = 0;
    const std::vector<Entry> coveredData = {
        {90, "/data/data"}, {91, "/data/user/0"}, {92, "/data/data"}
    };
    using duckdetector::common::NativeTestStatxMountId;
    using duckdetector::common::compare_nativetest_data_statx_id;
    assert(compare_nativetest_data_statx_id(coveredData, 92, literalId) ==
           NativeTestStatxMountId::kSame);
    assert(literalId == 92);
    assert(compare_nativetest_data_statx_id(coveredData, 90, literalId) ==
           NativeTestStatxMountId::kDifferent);
    assert(literalId == 92);
    assert(compare_nativetest_data_statx_id(history, 24, literalId) ==
           NativeTestStatxMountId::kNoLiteralMount);
    assert(literalId == 0);

}
