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

#include "lsposed/probes/art_classloader_probe.h"

#include "common/pipe_memory_reader.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace duckdetector::lsposed {
    namespace {

        constexpr std::uintptr_t kMinValidAddress = 0x10000U;
#if INTPTR_MAX == INT64_MAX
        constexpr std::uintptr_t kMaxValidAddress = 0x0000800000000000ULL;
#else
        constexpr std::uintptr_t kMaxValidAddress = 0xF0000000UL;
#endif
        constexpr int kScanSlots = 160;
        // Bound work under concurrent ART mutation; this is not an ART count invariant.
        constexpr int kMaxWalkNodes = 256;
        constexpr int kWarningThreshold = 16;
        constexpr std::uintptr_t kWeakGlobalRefKind = 3U;

        std::atomic<int> g_cached_runtime_offset{-1};
        std::atomic<int> g_cached_list_offset{-1};

        struct AddressRange {
            std::uintptr_t start = 0;
            std::uintptr_t end = 0;
        };

        struct LibArtRanges {
            std::vector<AddressRange> ro_data;
            std::vector<AddressRange> exec;
        };

        // AArch64 Scudo/MTE heap pointers carry a top-byte tag (TBI). Strip it only for
        // range/maps validation; keep original tagged pointers for PipeMemoryReader reads
        // and linked-list node identity comparisons.
        std::uintptr_t untag_pointer(const std::uintptr_t value) {
#if defined(__aarch64__)
            return value & UINT64_C(0x00ffffffffffffff);
#else
            return value;
#endif
        }

        bool is_plausible_pointer(const std::uintptr_t value) {
            const std::uintptr_t addr = untag_pointer(value);
            return addr >= kMinValidAddress && addr < kMaxValidAddress &&
                   (addr % sizeof(std::uintptr_t)) == 0;
        }

        bool safe_read_ptr(
                common::PipeMemoryReader &reader, const std::uintptr_t addr, std::uintptr_t *out) {
            const std::uintptr_t untagged = untag_pointer(addr);
            if (untagged < kMinValidAddress || untagged > kMaxValidAddress - sizeof(std::uintptr_t)) {
                return false;
            }
            return reader.read(addr, sizeof(std::uintptr_t), reinterpret_cast<std::uint8_t *>(out));
        }

        bool address_in_ranges(const std::uintptr_t addr, const std::vector<AddressRange> &ranges) {
            for (const AddressRange &r: ranges) {
                if (addr >= r.start && addr < r.end) return true;
            }
            return false;
        }

        bool find_libart_ranges(LibArtRanges *out) {
            out->ro_data.clear();
            out->exec.clear();
            FILE *fp = std::fopen("/proc/self/maps", "r");
            if (fp == nullptr) return false;

            char line[768];
            while (std::fgets(line, sizeof(line), fp) != nullptr) {
                if (std::strstr(line, "/libart.so") == nullptr &&
                    std::strstr(line, "/libartd.so") == nullptr) continue;
                unsigned long start = 0, end = 0;
                char perms[8] = {};
                if (std::sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3 || end <= start) {
                    continue;
                }
                const AddressRange r{static_cast<std::uintptr_t>(start),
                                     static_cast<std::uintptr_t>(end)};
                if (perms[2] == 'x') out->exec.push_back(r);
                else if (perms[0] == 'r') out->ro_data.push_back(r);
            }
            std::fclose(fp);
            return !out->ro_data.empty() && !out->exec.empty();
        }

        bool is_libart_vtable(
                common::PipeMemoryReader &reader, const std::uintptr_t vtable,
                const LibArtRanges &ranges) {
            if (!is_plausible_pointer(vtable) ||
                !address_in_ranges(untag_pointer(vtable), ranges.ro_data)) return false;
            std::uintptr_t first_method = 0;
            return safe_read_ptr(reader, vtable, &first_method) &&
                   address_in_ranges(untag_pointer(first_method), ranges.exec);
        }

        bool walk_forward_list(
                common::PipeMemoryReader &reader, const std::uintptr_t first_node,
                const std::uintptr_t sentinel, std::vector<std::uintptr_t> *out_nodes) {
            constexpr size_t kPtrSize = sizeof(std::uintptr_t);
            out_nodes->clear();
            std::uintptr_t cursor = first_node;
            std::uintptr_t expected_prev = sentinel;
            while (cursor != sentinel) {
                if (static_cast<int>(out_nodes->size()) >= kMaxWalkNodes ||
                    !is_plausible_pointer(cursor)) return false;
                std::uintptr_t node_prev = 0, node_next = 0;
                if (!safe_read_ptr(reader, cursor, &node_prev) ||
                    !safe_read_ptr(reader, cursor + kPtrSize, &node_next) ||
                    node_prev != expected_prev) return false;
                out_nodes->push_back(cursor);
                expected_prev = cursor;
                cursor = node_next;
            }
            return true;
        }

        bool walk_backward_count(
                common::PipeMemoryReader &reader, const std::uintptr_t last_node,
                const std::uintptr_t sentinel, int *out_count) {
            std::uintptr_t cursor = last_node;
            int count = 0;
            while (cursor != sentinel) {
                if (count >= kMaxWalkNodes || !is_plausible_pointer(cursor)) return false;
                std::uintptr_t node_prev = 0;
                if (!safe_read_ptr(reader, cursor, &node_prev)) return false;
                ++count;
                cursor = node_prev;
            }
            *out_count = count;
            return true;
        }

        // Validates libc++ std::list layout ({ __prev_, __next_, __size_ }) fail-closed:
        // forward walk, backward walk, and stored __size_ must all agree.
        bool inspect_list_sentinel(
                common::PipeMemoryReader &reader, const std::uintptr_t sentinel,
                std::vector<std::uintptr_t> *out_nodes) {
            constexpr size_t kPtrSize = sizeof(std::uintptr_t);
            std::uintptr_t prev = 0, next = 0, stored_size = 0;
            if (!safe_read_ptr(reader, sentinel, &prev) ||
                !safe_read_ptr(reader, sentinel + kPtrSize, &next) ||
                !safe_read_ptr(reader, sentinel + 2U * kPtrSize, &stored_size)) return false;
            if (stored_size == 0 || stored_size > kMaxWalkNodes) return false;
            if (!is_plausible_pointer(prev) || !is_plausible_pointer(next) ||
                prev == sentinel || next == sentinel) return false;

            std::uintptr_t prev_next = 0, next_prev = 0;
            if (!safe_read_ptr(reader, prev + kPtrSize, &prev_next) || prev_next != sentinel) {
                return false;
            }
            if (!safe_read_ptr(reader, next, &next_prev) || next_prev != sentinel) return false;

            if (!walk_forward_list(reader, next, sentinel, out_nodes)) return false;
            int backward_count = 0;
            if (!walk_backward_count(reader, prev, sentinel, &backward_count)) return false;

            const auto forward_count = static_cast<int>(out_nodes->size());
            return forward_count == backward_count &&
                   static_cast<std::uintptr_t>(forward_count) == stored_size;
        }

        // Verifies AOSP art::ClassLinker::ClassLoaderData node payload:
        // { jweak weak_root (IndirectRefKind::kWeakGlobal = 3); ClassTable* class_table; LinearAlloc* allocator; }.
        bool validate_class_loader_nodes(
                common::PipeMemoryReader &reader, const std::uintptr_t sentinel,
                const std::vector<std::uintptr_t> &nodes) {
            constexpr size_t kPtrSize = sizeof(std::uintptr_t);
            size_t weak_global_nodes = 0, populated_nodes = 0;

            for (const std::uintptr_t node: nodes) {
                std::uintptr_t weak_root = 0, class_table = 0, allocator = 0;
                if (!safe_read_ptr(reader, node + 2U * kPtrSize, &weak_root) ||
                    !safe_read_ptr(reader, node + 3U * kPtrSize, &class_table) ||
                    !safe_read_ptr(reader, node + 4U * kPtrSize, &allocator)) return false;
                if (weak_root != 0) {
                    if ((weak_root & 0x3U) != kWeakGlobalRefKind || weak_root == sentinel) {
                        return false;
                    }
                    ++weak_global_nodes;
                }
                if (class_table != 0 && !is_plausible_pointer(class_table)) return false;
                if (allocator != 0 && !is_plausible_pointer(allocator)) return false;
                if (class_table != 0 && allocator != 0) {
                    if (untag_pointer(class_table) == untag_pointer(allocator)) return false;
                    ++populated_nodes;
                }
            }
            return weak_global_nodes >= 1U &&
                   (weak_global_nodes + 1U) >= nodes.size() &&
                   populated_nodes >= 1U;
        }

        // ClassLinker mutates this list under its private lock. The probe cannot take that lock,
        // so require the same node order and valid payloads in two complete walks.
        // Concurrent updates still make this an observation, not an atomic census.
        bool inspect_stable_classloader_list(
                common::PipeMemoryReader &reader, const std::uintptr_t sentinel,
                std::vector<std::uintptr_t> *nodes) {
            std::vector<std::uintptr_t> second;
            return inspect_list_sentinel(reader, sentinel, nodes) &&
                   validate_class_loader_nodes(reader, sentinel, *nodes) &&
                   inspect_list_sentinel(reader, sentinel, &second) &&
                   *nodes == second &&
                   validate_class_loader_nodes(reader, sentinel, second);
        }

        bool try_cached_offsets(
                common::PipeMemoryReader &reader, const std::uintptr_t runtime_addr,
                const LibArtRanges &ranges, int *out_count, int *out_runtime_offset,
                int *out_list_offset) {
            const int runtime_off = g_cached_runtime_offset.load(std::memory_order_acquire);
            const int list_off = g_cached_list_offset.load(std::memory_order_acquire);
            if (runtime_off < 0 || list_off < 0) return false;

            std::uintptr_t candidate = 0, vtable = 0;
            if (!safe_read_ptr(reader, runtime_addr + static_cast<size_t>(runtime_off), &candidate) ||
                !is_plausible_pointer(candidate) ||
                !safe_read_ptr(reader, candidate, &vtable) ||
                !is_libart_vtable(reader, vtable, ranges)) return false;

            const std::uintptr_t sentinel = candidate + static_cast<size_t>(list_off);
            std::vector<std::uintptr_t> nodes;
            if (!inspect_stable_classloader_list(reader, sentinel, &nodes)) return false;

            *out_count = static_cast<int>(nodes.size());
            *out_runtime_offset = runtime_off;
            *out_list_offset = list_off;
            return true;
        }

    }  // namespace

    ArtClassLoaderProbeResult scan_art_classloaders(JavaVM *jvm) {
        ArtClassLoaderProbeResult result;
        if (jvm == nullptr) return result;

        common::PipeMemoryReader reader;
        if (!reader.available()) return result;

        // ART JavaVMExt begins with { const JNIInvokeInterface* functions; Runtime* runtime_; }.
        std::uintptr_t runtime_addr = 0;
        const auto jvm_addr = reinterpret_cast<std::uintptr_t>(jvm);
        if (!safe_read_ptr(reader, jvm_addr + sizeof(std::uintptr_t), &runtime_addr) ||
            !is_plausible_pointer(runtime_addr)) return result;

        LibArtRanges libart_ranges;
        if (!find_libart_ranges(&libart_ranges)) return result;

        int found_count = 0, found_runtime_offset = -1, found_list_offset = -1;
        bool located = try_cached_offsets(
                reader, runtime_addr, libart_ranges,
                &found_count, &found_runtime_offset, &found_list_offset);

        if (!located) {
            constexpr size_t kPtrSize = sizeof(std::uintptr_t);
            std::vector<std::uintptr_t> visited_candidates;
            int match_count = 0;
            std::vector<std::uintptr_t> nodes;

            for (int r_slot = 0; r_slot < kScanSlots && match_count <= 1; ++r_slot) {
                const size_t runtime_off = static_cast<size_t>(r_slot) * kPtrSize;
                std::uintptr_t candidate = 0;
                if (!safe_read_ptr(reader, runtime_addr + runtime_off, &candidate) ||
                    !is_plausible_pointer(candidate)) continue;
                const std::uintptr_t cand_key = untag_pointer(candidate);
                if (std::find(visited_candidates.begin(), visited_candidates.end(), cand_key) !=
                    visited_candidates.end()) continue;
                visited_candidates.push_back(cand_key);

                std::uintptr_t vtable = 0;
                if (!safe_read_ptr(reader, candidate, &vtable) ||
                    !is_libart_vtable(reader, vtable, libart_ranges)) continue;

                for (int l_slot = 0; l_slot < kScanSlots && match_count <= 1; ++l_slot) {
                    const size_t list_off = static_cast<size_t>(l_slot) * kPtrSize;
                    const std::uintptr_t sentinel = candidate + list_off;
                    if (!inspect_stable_classloader_list(reader, sentinel, &nodes)) continue;
                    ++match_count;
                    if (match_count == 1) {
                        found_count = static_cast<int>(nodes.size());
                        found_runtime_offset = static_cast<int>(runtime_off);
                        found_list_offset = static_cast<int>(list_off);
                    }
                }
            }

            if (match_count == 1) {
                g_cached_runtime_offset.store(found_runtime_offset, std::memory_order_release);
                g_cached_list_offset.store(found_list_offset, std::memory_order_release);
                located = true;
            }
        }

        if (!located) return result;

        result.available = true;
        result.classloader_count = found_count;

        // Raw count alone stays WARNING with a high review threshold (> 16) because OEM ROMs
        // (e.g. Xiaomi MIUI/HyperOS) and apps loading WebView/GMS/dynamic plugins legitimately
        // register extra framework ClassLoaders; Kotlin correlation evaluates detached
        // (ART - JVM) gaps and corroborating suspicious loader tokens separately.
        if (found_count > kWarningThreshold) {
            result.hit_count = 1;
            std::ostringstream detail;
            detail << "ART ClassLinker::class_loaders_ holds " << found_count
                   << " registered ClassLoader(s) (review > " << kWarningThreshold
                   << "; Runtime+0x" << std::hex << found_runtime_offset
                   << ", list+0x" << found_list_offset << ")";
            result.traces.push_back(NativeTrace{
                    .group = "ART",
                    .label = "Above-baseline ART ClassLoader count",
                    .detail = detail.str(),
                    .severity = Severity::kWarning,
            });
        }

        return result;
    }

}  // namespace duckdetector::lsposed
