// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/atexit/table.h"
#include "zygisk/common/map_utils.h"

#include <limits>
#include <sstream>

namespace duckdetector::zygisk::atexit {
    namespace {
        std::string basename(const std::string &path) {
            const auto slash = path.find_last_of('/');
            return path.substr(slash == std::string::npos ? 0 : slash + 1);
        }

        bool app_image(const std::string &path) {
            return starts_with(path, "/data/app/") || starts_with(path, "/data/user/") ||
                   starts_with(path, "/data/data/") || starts_with(path, "/mnt/expand/");
        }

        std::string dso_path(const Entry &entry, const std::vector<MapEntry> &maps) {
            const auto *owner = find_map_for_address(maps, entry.dso);
            return owner == nullptr ? std::string{} : owner->path;
        }

        bool perfetto(const Entry &entry, const std::vector<MapEntry> &maps) {
            const auto *fn = find_map_for_address(maps, normalize_code_pointer(entry.function));
            return fn != nullptr && fn->executable() && basename(fn->path) == "libart.so" &&
                   basename(dso_path(entry, maps)) == "libperfetto_hprof.so";
        }

        std::string format_hex(const uintptr_t value) {
            std::ostringstream out;
            out << "0x" << std::hex << value;
            return out.str();
        }

        bool covered_atexit_array(const std::vector<MapEntry> &maps, uintptr_t start, size_t bytes) {
            if (bytes == 0 || bytes > std::numeric_limits<uintptr_t>::max() - start) return false;
            const uintptr_t end = start + bytes;
            bool matched_start = false;
            uintptr_t cursor = start;
            for (const auto &map : maps) {
                if (map.end <= cursor) continue;
                if (map.start > cursor) return false;
                if (!matched_start && map.start != start) return false;
                matched_start = true;
                if (!map.readable() || map.writable() || map.executable() || !map.private_mapping() ||
                    map.inode != 0 || (!map.path.empty() && map.path != "[anon:atexit handlers]")) {
                    return false;
                }
                if (map.end >= end) return true;
                cursor = map.end;
            }
            return false;
        }

        bool verify_atexit_vma_layout(const Table &table, const std::vector<MapEntry> &maps) {
            const size_t size = table.entries.size();
            if (size == 0 || size > table.capacity || table.extracted_entries > table.capacity ||
                table.total_appends < size || table.page_size < 4096 ||
                (table.page_size & (table.page_size - 1)) != 0 ||
                table.pointer == 0 || table.pointer % table.page_size != 0) {
                return false;
            }
            if (table.capacity > (std::numeric_limits<size_t>::max() - (table.page_size - 1)) / sizeof(Entry)) {
                return false;
            }
            const size_t raw_bytes = table.capacity * sizeof(Entry);
            const size_t expected_bytes = (raw_bytes + table.page_size - 1) & ~(table.page_size - 1);
            return covered_atexit_array(maps, table.pointer, expected_bytes);
        }
    }

    const char *state_name(const TableState state) {
        switch (state) {
            case TableState::kNotCollected: return "NOT_COLLECTED";
            case TableState::kCollected: return "COLLECTED";
            case TableState::kUnsupported: return "UNSUPPORTED";
            case TableState::kUnavailable: return "UNAVAILABLE";
            case TableState::kPermissionDenied: return "PERMISSION_DENIED";
            case TableState::kBusy: return "BUSY";
            case TableState::kInvalid: return "INVALID";
            case TableState::kPartial: return "PARTIAL";
        }
        return "NOT_COLLECTED";
    }

    bool verify_tampered_table_layout(const Table &table, const std::vector<MapEntry> &maps) {
        if (!verify_atexit_vma_layout(table, maps)) {
            return false;
        }
        bool has_regular_file_backed = false;
        for (const auto &entry : table.entries) {
            if (entry.empty()) continue;
            if (entry.function == 0) return false;
            const auto *owner = find_map_for_address(maps, normalize_code_pointer(entry.function));
            if (owner == nullptr || !owner->executable()) return false;
            if (is_regular_file_backed_exec_owner(*owner)) {
                has_regular_file_backed = true;
            }
        }
        return has_regular_file_backed;
    }

    Evidence interpret_table(const std::vector<Entry> &entries, const std::vector<MapEntry> &maps) {
        Evidence out;
        size_t boundary = entries.size();
        // Application registrations are legitimate unload/JIT activity, outside the zygote window.
        for (size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].empty()) { ++out.null_entries; continue; }
            if (app_image(dso_path(entries[i], maps))) boundary = std::min(boundary, i);
        }
        for (size_t i = 0; i + 1 < boundary; ++i) {
            if (perfetto(entries[i], maps) && perfetto(entries[i + 1], maps)) {
                boundary = i + 1;
                break;
            }
        }
        // An absent boundary cannot establish which registrations came from zygote.
        out.bounded = boundary < entries.size();
        out.boundary = boundary;
        // A discovery-rule quality cutoff, not a Bionic invariant: extensive finalization removes
        // too much live ordering context. Decline interpretation and retain partial coverage.
        out.dense_clearing = !entries.empty() && out.null_entries * 5 >= entries.size() * 3;
        if (!out.bounded || out.dense_clearing) return out;
        for (size_t i = 0; i < boundary; ++i) {
            const auto &entry = entries[i];
            if (entry.empty()) continue;
            const auto *owner = find_map_for_address(maps, normalize_code_pointer(entry.function));
            if (owner == nullptr || !owner->executable()) { ++out.unresolved_callbacks; continue; }
            if (is_anonymous_exec_owner(*owner)) {
                ++out.anonymous_callbacks;
                if (out.anonymous_callbacks <= 8) out.traces.push_back({
                    SignalGroup::kLinker, SignalSeverity::kWarning,
                    "Anonymous exit-handler callback",
                    "Handler " + std::to_string(i) + " resolves into " +
                    (owner->path.empty() ? std::string("[unnamed anonymous mapping]") : owner->path) +
                    " before application registrations. This is heuristic residue, not a framework identity.",
                });
            }
        }
        // Missing mappings are coverage failures; only all-zero entries are known finalization holes.
        for (size_t start = 0; start < boundary;) {
            if (!entries[start].empty()) { ++start; continue; }
            size_t end = start;
            while (end < entries.size() && entries[end].empty()) ++end;
            const size_t count = end - start;
            bool anchored = false;
            if (count >= 3 && start > 0 && end <= boundary && end < entries.size()) {
                const auto previous = basename(dso_path(entries[start - 1], maps));
                anchored = previous == "libadbconnection.so" || previous == "libwilhelm.so";
                if (previous == "libart.so" && start >= 16) {
                    anchored = true;
                    for (size_t i = start - 16; i < start; ++i) {
                        anchored = anchored && !entries[i].empty() && basename(dso_path(entries[i], maps)) == "libart.so";
                    }
                }
                if (end + 1 < entries.size()) anchored = anchored ||
                    (perfetto(entries[end], maps) && perfetto(entries[end + 1], maps));
            }
            if (anchored) {
                ++out.anchored_gaps;
                if (out.anchored_gaps <= 8) out.traces.push_back({
                    SignalGroup::kLinker, SignalSeverity::kWarning,
                    "Exit-handler gap near system runtime",
                    std::to_string(count) + " cleared handlers at indices " + std::to_string(start) + "–" +
                    std::to_string(end - 1) + " precede application registrations and adjoin a runtime anchor. "
                    "Normal DSO finalization can produce the same pattern; review alongside other evidence.",
                });
            }
            start = end;
        }
        return out;
    }

    bool apply_metadata_drift(const Table &table, const std::vector<MapEntry> &stable_maps, Evidence &evidence) {
        if (table.extracted_entries == evidence.null_entries) return true;
        if (!evidence.bounded || evidence.unresolved_callbacks > 0 ||
            !verify_tampered_table_layout(table, stable_maps)) {
            return false;
        }
        evidence.metadata_drift = true;
        evidence.traces.push_back({
            SignalGroup::kLinker, SignalSeverity::kWarning,
            "Exit-handler metadata drift",
            "Libc exit-handler metadata records extracted_count=" +
            std::to_string(table.extracted_entries) + ", but the locked table has " +
            std::to_string(evidence.null_entries) + " cleared slot(s) across " +
            std::to_string(table.entries.size()) +
            " entries. Unmodified Bionic updates extracted_count and cleared slots together under g_atexit_lock.",
        });
        return true;
    }

    void apply_unmapped_callbacks(
            const Table &table,
            const std::vector<MapEntry> &before_maps,
            const std::vector<MapEntry> &after_maps,
            const std::vector<MapEntry> &stable_maps,
            Evidence &evidence
    ) {
        if (!evidence.bounded || evidence.dense_clearing || evidence.unresolved_callbacks == 0 ||
            before_maps.empty() || after_maps.empty() ||
            evidence.boundary > table.entries.size() ||
            !verify_atexit_vma_layout(table, stable_maps)) {
            return;
        }
        bool has_regular_resolved = false;
        for (const auto &entry : table.entries) {
            if (entry.empty() || entry.function == 0) continue;
            const auto *owner = find_map_for_address(stable_maps, normalize_code_pointer(entry.function));
            if (owner != nullptr && is_regular_file_backed_exec_owner(*owner)) {
                has_regular_resolved = true;
                break;
            }
        }
        if (!has_regular_resolved) return;

        for (size_t i = 0; i < evidence.boundary; ++i) {
            const auto &entry = table.entries[i];
            if (entry.empty() || entry.function == 0) continue;
            const uintptr_t code_addr = normalize_code_pointer(entry.function);
            const auto *stable_owner = find_map_for_address(stable_maps, code_addr);
            if (stable_owner != nullptr && stable_owner->executable()) continue;
            // Only promote when the address is absent from BOTH pre- and post-read snapshots.
            // A mapping present in either snapshot indicates concurrent dlopen/dlclose or
            // non-executable overlap and stays unresolved (partial coverage).
            const auto *before_owner = find_map_for_address(before_maps, code_addr);
            const auto *after_owner = find_map_for_address(after_maps, code_addr);
            if (before_owner != nullptr || after_owner != nullptr || code_addr < table.page_size) {
                continue;
            }
            if (evidence.unresolved_callbacks > 0) --evidence.unresolved_callbacks;
            ++evidence.unmapped_callbacks;
            if (evidence.unmapped_callbacks <= 8) {
                evidence.traces.push_back({
                    SignalGroup::kLinker, SignalSeverity::kWarning,
                    "Unmapped exit-handler callback",
                    "Handler " + std::to_string(i) + " references " + format_hex(entry.function) +
                    " before application registrations, absent from both pre- and post-read memory maps. "
                    "A module unmapped without running __cxa_finalize or a leaked dso_handle can leave "
                    "this residue; review alongside other evidence.",
                });
            }
        }
    }
}  // namespace duckdetector::zygisk::atexit
