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

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace duckdetector::memory {

// FindUnload starts at solist->next(), NOT the solist head. Its first-page
// identity mismatch is error 996 (unavailable), not sFoundInjection bit4.
enum class UnloadOrderVerdict { kUnavailable, kMatch, kMismatch, kPartial };
struct UnloadOrderEntry {
    uintptr_t address;
    std::string_view path;
};
struct UnloadOrderResult {
    UnloadOrderVerdict verdict = UnloadOrderVerdict::kUnavailable;
    size_t index = 0;
    uintptr_t expected = 0;
    uintptr_t actual = 0;
    bool found_android = false;
    bool found_soundpool = false;
};

inline UnloadOrderResult compare_nativetest_unload_order(
    const std::vector<uintptr_t>& pages,
    size_t block_size,
    const std::vector<UnloadOrderEntry>& list_after_solist_head
) {
    UnloadOrderResult result{};
    if (pages.empty() || list_after_solist_head.empty() ||
        block_size < sizeof(uintptr_t) || block_size > 65536 ||
        pages[0] > std::numeric_limits<uintptr_t>::max() - 16 ||
        list_after_solist_head[0].address < 16 ||
        pages[0] != list_after_solist_head[0].address - 16)
        return result;
    size_t pn = 0;
    size_t slot = 0;
    size_t first_page_count = 0;
    for (size_t n = 0; n < list_after_solist_head.size(); ++n) {
        auto expected = [&]() -> uintptr_t {
            if (pn >= pages.size() || pages[pn] > std::numeric_limits<uintptr_t>::max() - 16 ||
                slot > (std::numeric_limits<uintptr_t>::max() - pages[pn] - 16) / block_size)
                return 0;
            return pages[pn] + 16 + slot * block_size;
        }();
        if (!expected) return result;
        const auto& node = list_after_solist_head[n];
        if (expected != node.address && pn == 0 && first_page_count == 0 && pages.size() > 1) {
            // Exact original first-page overflow fallback.
            pn = 1;
            first_page_count = slot;
            slot = 0;
            expected = pages[1] + 16;
        }
        if (expected != node.address) {
            result.verdict = UnloadOrderVerdict::kMismatch;
            result.index = n;
            result.expected = expected;
            result.actual = node.address;
            return result;
        }
        result.found_android |= node.path.ends_with("/libandroid.so");
        result.found_soundpool |= node.path.ends_with("/libsoundpool.so");
        if (result.found_android && result.found_soundpool) {
            result.verdict = UnloadOrderVerdict::kMatch;
            return result;
        }
        ++slot;
        if (first_page_count != 0 && slot == first_page_count) {
            slot = 0;
            ++pn;
            if (pn >= pages.size()) return result;
        }
    }
    result.verdict = UnloadOrderVerdict::kPartial;
    return result;
}
} // namespace duckdetector::memory
