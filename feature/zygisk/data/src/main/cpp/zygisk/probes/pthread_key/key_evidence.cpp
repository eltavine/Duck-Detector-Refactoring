// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/pthread_key/key_table.h"
#include "zygisk/common/map_utils.h"

#include <sstream>

namespace duckdetector::zygisk::pthread_key {
    namespace {
        constexpr size_t kMaxTraces = 8;

        bool is_suspicious_destructor_owner(const MapEntry &map) {
            if (is_anonymous_exec_owner(map)) return true;
            const auto lower = lowercase_copy(map.path);
            const bool deleted_so = lower.find("(deleted)") != std::string::npos &&
                                    lower.find(".so") != std::string::npos;
            return deleted_so || is_restricted_runtime_path(map.path);
        }

        std::string format_hex(const uintptr_t value) {
            std::ostringstream out;
            out << "0x" << std::hex << value;
            return out.str();
        }

        std::string owner_label(const MapEntry &map) {
            return map.path.empty() ? "[unnamed anonymous mapping]" : map.path;
        }
    }  // namespace

    const char *state_name(const TableState state) {
        switch (state) {
            case TableState::kNotCollected: return "NOT_COLLECTED";
            case TableState::kCollected: return "COLLECTED";
            case TableState::kUnsupported: return "UNSUPPORTED";
            case TableState::kUnavailable: return "UNAVAILABLE";
            case TableState::kPermissionDenied: return "PERMISSION_DENIED";
            case TableState::kInvalid: return "INVALID";
            case TableState::kPartial: return "PARTIAL";
        }
        return "NOT_COLLECTED";
    }

    KeyEvidence interpret_key_table(
            const KeyArray &first_slots,
            const KeyArray &second_slots,
            const size_t page_size,
            const std::vector<MapEntry> &before_maps,
            const std::vector<MapEntry> &after_maps
    ) {
        KeyEvidence out;
        if (page_size < 4096 || (page_size & (page_size - 1)) != 0 ||
            before_maps.empty() || after_maps.empty()) {
            return out;
        }

        for (size_t index = 0; index < kBionicPthreadKeyCount; ++index) {
            if (!(first_slots[index] == second_slots[index])) {
                // Lock-free create/delete raced on this slot between reads; keep partial coverage.
                ++out.unstable_slots;
                continue;
            }
            const uintptr_t seq = first_slots[index].seq;
            const uintptr_t raw_destructor = first_slots[index].destructor;

            // In unmodified Bionic pthread_key_create(), seq flips from 0 to 1 before storing
            // key_destructor, and seq increments by 1 per create/delete transition.
            if ((seq == 0 && raw_destructor != 0) || seq > kMaxPlausibleKeySeq) {
                return KeyEvidence{};
            }
            if (seq == 0) continue;

            const bool active = (seq & uintptr_t{1}) != 0;
            if (active) {
                ++out.active_keys;
            } else {
                ++out.deleted_keys;
            }
            if (raw_destructor == 0) continue;

            const uintptr_t code_addr = normalize_code_pointer(raw_destructor);
            if (code_addr < page_size) {
                return KeyEvidence{};
            }

            const auto *before_owner = find_map_for_address(before_maps, code_addr);
            const auto *after_owner = find_map_for_address(after_maps, code_addr);

            if (before_owner == nullptr && after_owner == nullptr) {
                if (active) {
                    ++out.dangling_active_destructors;
                    if (out.traces.size() < kMaxTraces) {
                        out.traces.push_back({
                                SignalGroup::kLinker,
                                SignalSeverity::kWarning,
                                "Dangling active pthread_key destructor",
                                "Active pthread_key slot " + std::to_string(index) + " (seq=" +
                                std::to_string(seq) + ") references destructor " +
                                format_hex(raw_destructor) +
                                " outside any mapped region in pre- and post-read memory maps. "
                                "A library unmapped without deleting its TLS key can leave this state; "
                                "review alongside other evidence.",
                        });
                    }
                } else {
                    ++out.stale_unmapped_destructors;
                    if (out.traces.size() < kMaxTraces) {
                        out.traces.push_back({
                                SignalGroup::kLinker,
                                SignalSeverity::kWarning,
                                "Stale pthread_key destructor",
                                "Deleted pthread_key slot " + std::to_string(index) + " (seq=" +
                                std::to_string(seq) + ") retains destructor " +
                                format_hex(raw_destructor) +
                                " outside any mapped region in pre- and post-read memory maps. "
                                "Unloaded custom-loaded modules or normal dlclose after pthread_key_delete "
                                "can leave this residue; review alongside other evidence.",
                        });
                    }
                }
                continue;
            }

            if (before_owner == nullptr || after_owner == nullptr ||
                !same_map_entry(*before_owner, *after_owner)) {
                // Concurrent dlopen/dlclose/mprotect changed the mapping during the read window.
                ++out.unstable_slots;
                continue;
            }

            if (!before_owner->executable()) {
                if (active) {
                    ++out.dangling_active_destructors;
                    if (out.traces.size() < kMaxTraces) {
                        out.traces.push_back({
                                SignalGroup::kLinker,
                                SignalSeverity::kWarning,
                                "Dangling active pthread_key destructor",
                                "Active pthread_key slot " + std::to_string(index) + " (seq=" +
                                std::to_string(seq) + ") references destructor " +
                                format_hex(raw_destructor) + " inside non-executable mapping " +
                                owner_label(*before_owner) +
                                ". Virtual address reuse after unmapping can produce this state; "
                                "review alongside other evidence.",
                        });
                    }
                } else {
                    ++out.stale_unmapped_destructors;
                    if (out.traces.size() < kMaxTraces) {
                        out.traces.push_back({
                                SignalGroup::kLinker,
                                SignalSeverity::kWarning,
                                "Stale pthread_key destructor",
                                "Deleted pthread_key slot " + std::to_string(index) + " (seq=" +
                                std::to_string(seq) + ") retains destructor " +
                                format_hex(raw_destructor) + " inside non-executable mapping " +
                                owner_label(*before_owner) +
                                ". Virtual address reuse after module unload or dlclose can leave "
                                "this residue; review alongside other evidence.",
                        });
                    }
                }
                continue;
            }

            if (is_suspicious_destructor_owner(*before_owner)) {
                ++out.anonymous_destructors;
                if (out.traces.size() < kMaxTraces) {
                    out.traces.push_back({
                            SignalGroup::kLinker,
                            SignalSeverity::kWarning,
                            "Anonymous pthread_key destructor",
                            std::string(active ? "Active" : "Deleted") + " pthread_key slot " +
                            std::to_string(index) + " (seq=" + std::to_string(seq) +
                            ") references destructor " + format_hex(raw_destructor) + " in " +
                            owner_label(*before_owner) +
                            ". This is heuristic residue, not a framework identity.",
                    });
                }
                continue;
            }

            if (active && is_regular_file_backed_exec_owner(*before_owner)) {
                ++out.verified_live_destructors;
            }
        }

        // Fail closed unless at least one active key resolves to a regular file-backed executable
        // library (e.g. ART Thread::pthread_key_self_ or Bionic _res_key), preventing false hits
        // on unreviewed vendor libc layouts.
        if (out.verified_live_destructors == 0) {
            return KeyEvidence{};
        }
        out.layout_valid = true;
        return out;
    }

}  // namespace duckdetector::zygisk::pthread_key
