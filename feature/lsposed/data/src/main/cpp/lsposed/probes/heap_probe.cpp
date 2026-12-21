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

#include "lsposed/probes/heap_probe.h"
#include "lsposed/probes/heap_keyword_matcher.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include "common/pipe_memory_reader.h"
#include <optional>
#include <set>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace duckdetector::lsposed {
    namespace {

        struct Region {
            std::uintptr_t start = 0;
            std::uintptr_t end = 0;
            std::string name;
            bool legacy_window = false;
        };

        constexpr std::size_t kReadChunkBytes = 64 * 1024;
        constexpr std::size_t kHeapReadBudgetBytes = 32 * 1024 * 1024;
        // Allow keywords, bounded identifiers and startup prefixes to cross
        // two adjacent reads without treating nonresident gaps as contiguous.
        constexpr std::size_t kReadOverlapBytes = 128;
        // Retain the original first-six-region, head/middle/tail predicate
        // when resident-page coverage cannot inspect the whole region.
        constexpr std::size_t kLegacyRegionLimit = 6;
        constexpr std::size_t kLegacyWindowBytes = 256 * 1024;

        bool is_legacy_candidate_region(const char *perms, const std::string &lower_name) {
            if (perms[0] != 'r') {
                return false;
            }
            return lower_name.find("dalvik-main space") != std::string::npos ||
                   lower_name.find("dalvik-data space") != std::string::npos ||
                   lower_name.find("dalvik-large object space") != std::string::npos ||
                   lower_name.find("dalvik-alloc space") != std::string::npos ||
                   lower_name.find("dalvik-zygote space") != std::string::npos;
        }

        bool is_candidate_region(const char *perms, const std::string &lower_name) {
            return is_legacy_candidate_region(perms, lower_name) ||
                   (perms[0] == 'r' &&
                    lower_name.find("dalvik-free list large object space") != std::string::npos);
        }

        bool mark_legacy_window(const char *perms, const std::string &lower_name,
                                std::size_t &legacy_count) {
            if (!is_legacy_candidate_region(perms, lower_name)) return false;
            return legacy_count++ < kLegacyRegionLimit;
        }

        std::vector<Region> collect_candidate_regions() {
            std::vector<Region> regions;
            std::size_t legacy_count = 0;
            FILE *maps = std::fopen("/proc/self/maps", "r");
            if (maps == nullptr) {
                return regions;
            }

            char line[1024];
            while (std::fgets(line, sizeof(line), maps) != nullptr) {
                unsigned long long start = 0;
                unsigned long long end = 0;
                char perms[5] = {};
                char name[512] = {};
                const int parsed = std::sscanf(
                        line,
                        "%llx-%llx %4s %*s %*s %*s %511[^\n]",
                        &start,
                        &end,
                        perms,
                        name
                );
                if (parsed < 3) {
                    continue;
                }

                const std::string region_name = parsed >= 4 ? std::string(name) : std::string();
                const std::string lower_name = to_lower(region_name);
                if (!is_candidate_region(perms, lower_name)) {
                    continue;
                }

                regions.push_back(
                        Region{
                                .start = static_cast<std::uintptr_t>(start),
                                .end = static_cast<std::uintptr_t>(end),
                                .name = region_name.empty() ? "[unnamed dalvik region]"
                                                            : region_name,
                                .legacy_window = mark_legacy_window(perms, lower_name, legacy_count),
                        }
                );
            }

            std::fclose(maps);
            return regions;
        }

        std::optional<HeapEvidence> legacy_window_match(
                duckdetector::common::PipeMemoryReader &reader,
                const Region &region,
                ProbeResult &result
        ) {
            const std::size_t size = static_cast<std::size_t>(region.end - region.start);
            const std::array<std::size_t, 3> offsets = {
                    0,
                    size > kLegacyWindowBytes ? size / 2 : 0,
                    size > kLegacyWindowBytes ? size - kLegacyWindowBytes : 0,
            };
            std::set<std::size_t> visited;
            std::vector<char> buffer(kLegacyWindowBytes);
            std::optional<HeapEvidence> first_match;
            for (const auto offset: offsets) {
                if (!visited.insert(offset).second) continue;
                const auto length = std::min(kLegacyWindowBytes, size - offset);
                const auto copied = reader.read_prefix(
                        region.start + offset, length,
                        reinterpret_cast<std::uint8_t *>(buffer.data()));
                if (copied != length) result.available = false;
                if (auto match = find_keyword(buffer.data(), copied)) {
                    HeapEvidence found{
                            .keyword = match->keyword,
                            .identifier = match->related_identifier,
                            .surrounding_token = match->surrounding_token,
                            .region = region.name,
                            .sample = "legacy-window",
                            .region_offset = offset + match->offset,
                            .startup_argument_like = match->startup_argument_like,
                    };
                    if (!first_match) first_match = found;
                    if (!found.identifier.empty()) return found;
                }
            }
            return first_match;
        }

        // The earliest keyword in a mapped region is often just a stray
        // "lsposed" token. Look for independently complete, bounded framework
        // identifiers as additional evidence; never export arbitrary heap text.
        std::optional<HeapEvidence> region_match(
                duckdetector::common::PipeMemoryReader& reader,
                const Region &region,
                const std::size_t page_size,
                ProbeResult &result,
                std::vector<HeapEvidence> *identifiers = nullptr
        ) {
            const std::size_t region_size = static_cast<std::size_t>(region.end - region.start);
            if (region_size == 0U) {
                return std::nullopt;
            }
            result.heap_mapped_bytes += region_size;
            const std::size_t page_count = (region_size + page_size - 1) / page_size;
            std::vector<unsigned char> residency(page_count);
            if (mincore(reinterpret_cast<void*>(region.start), region_size,
                        residency.data()) != 0) {
                result.available = false;
                return std::nullopt;
            }

            std::optional<HeapEvidence> first_match;
            std::vector<char> buffer(kReadChunkBytes);
            for (std::size_t i = 0; i < page_count;) {
                if ((residency[i] & 1U) == 0U) {
                    ++i;
                    continue;
                }
                const std::size_t start_page = i;
                while (i < page_count && (residency[i] & 1U) != 0U) ++i;
                const std::size_t run_begin = start_page * page_size;
                const std::size_t run_end = std::min(i * page_size, region_size);
                result.heap_resident_bytes += run_end - run_begin;

                std::string overlap;
                for (std::size_t offset = run_begin; offset < run_end;) {
                    if (result.heap_read_bytes >= kHeapReadBudgetBytes) {
                        result.heap_budget_exhausted = true;
                        break;
                    }
                    const std::size_t length = std::min({
                            kReadChunkBytes,
                            run_end - offset,
                            kHeapReadBudgetBytes - result.heap_read_bytes,
                    });
                    const std::size_t copied = reader.read_prefix(
                            region.start + offset, length,
                            reinterpret_cast<std::uint8_t*>(buffer.data()));
                    result.heap_read_bytes += copied;
                    if (copied && (!first_match ||
                                   (identifiers && identifiers->size() < kMaxIdentifiersPerRegion))) {
                        std::string sample = overlap;
                        sample.append(buffer.data(), copied);
                        if (!first_match) {
                            if (auto match = find_keyword(sample.data(), sample.size())) {
                                first_match = HeapEvidence{
                                    .keyword = match->keyword,
                                    .identifier = match->related_identifier,
                                    .surrounding_token = match->surrounding_token,
                                    .region = region.name,
                                    .sample = "resident",
                                    .region_offset = offset - overlap.size() + match->offset,
                                    .startup_argument_like = match->startup_argument_like,
                                };
                            }
                        }
                        if (identifiers && identifiers->size() < kMaxIdentifiersPerRegion) {
                            for (const HeapMatch &found: find_identifiers(
                                         sample.data(), sample.size())) {
                                const bool known = std::any_of(identifiers->begin(),
                                        identifiers->end(), [&](const HeapEvidence &previous) {
                                            return previous.identifier == found.related_identifier;
                                        });
                                if (known) continue;
                                identifiers->push_back(HeapEvidence{
                                        .keyword = found.keyword,
                                        .identifier = found.related_identifier,
                                        .region = region.name,
                                        .sample = "resident",
                                        .region_offset = offset - overlap.size() + found.offset,
                                        .startup_argument_like = found.startup_argument_like,
                                });
                                if (identifiers->size() >= kMaxIdentifiersPerRegion) break;
                            }
                        }
                        overlap = sample.substr(sample.size() -
                                std::min(kReadOverlapBytes, sample.size()));
                    }
                    if (copied != length) {
                        result.available = false;
                        overlap.clear();
                    }
                    offset += length;
                }
            }
            return first_match;
        }

    }  // namespace

    ProbeResult scan_heap_residuals() {
        ProbeResult result;
        const std::vector<Region> regions = collect_candidate_regions();
        result.scanned_count = static_cast<int>(regions.size());

        duckdetector::common::PipeMemoryReader reader;
        if (!reader.available() || regions.empty()) {
            result.available = false;
            return result;
        }

        const long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0) {
            result.available = false;
            return result;
        }
        for (const Region &region: regions) {
            std::vector<HeapEvidence> identifiers;
            const auto resident_before = result.heap_resident_bytes;
            const auto read_before = result.heap_read_bytes;
            auto evidence = region_match(
                    reader, region, static_cast<std::size_t>(page_size), result, &identifiers);
            const auto resident = result.heap_resident_bytes - resident_before;
            const auto read = result.heap_read_bytes - read_before;
            // The resident-only pass can skip swapped pages or exhaust its
            // 32 MiB budget before reaching the old tail/middle windows.
            // Preserve those historical samples for the original six regions.
            if (region.legacy_window &&
                identifiers.size() < kMaxIdentifiersPerRegion &&
                (resident < region.end - region.start || read < resident)) {
                const auto legacy = legacy_window_match(reader, region, result);
                if (!evidence) {
                    evidence = legacy;
                } else if (legacy && !legacy->identifier.empty() &&
                           legacy->identifier != evidence->identifier) {
                    const bool known = std::any_of(identifiers.begin(), identifiers.end(),
                            [&](const HeapEvidence &item) {
                                return item.identifier == legacy->identifier;
                            });
                    if (!known) identifiers.push_back(*legacy);
                }
            }
            if (!evidence && identifiers.empty()) {
                continue;
            }
            ++result.hit_count;
            if (evidence) {
                const bool duplicate = !evidence->identifier.empty() &&
                        std::any_of(identifiers.begin(), identifiers.end(),
                                [&](const HeapEvidence &found) {
                                    return found.identifier == evidence->identifier;
                                });
                if (!duplicate) identifiers.push_back(*evidence);
            }
            for (const auto &found: identifiers) {
                const std::string detail = "Keyword sample matched in " + found.region +
                    "; keyword=" + found.keyword +
                    (found.identifier.empty() ? "" : "; identifier=" + found.identifier) +
                    "; sample=" + found.sample +
                    "; region_offset=" + std::to_string(found.region_offset) +
                    "; context=" + (found.startup_argument_like
                                    ? "startup-argument-like" : "unattributed");
                result.traces.push_back(NativeTrace{
                            .group = "HEAP",
                            .label = "Heap residual",
                            .detail = detail,
                            .severity = Severity::kWarning,
                            .heap = found,
                    });
            }
        }

        result.heap_coverage_complete =
                result.available && !result.heap_budget_exhausted &&
                result.heap_read_bytes == result.heap_resident_bytes;

        return result;
    }

}  // namespace duckdetector::lsposed
