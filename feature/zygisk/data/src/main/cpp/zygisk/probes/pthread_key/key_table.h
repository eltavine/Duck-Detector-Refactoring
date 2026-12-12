// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "zygisk/common/types.h"
#include "zygisk/probes/pthread_key/key_objects.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace duckdetector::zygisk::pthread_key {

    using TableState = PthreadKeyTableState;

    // Matches AOSP Bionic libc/bionic/pthread_key.cpp pthread_key_internal_t:
    //   atomic_uintptr_t seq;            // bit 0 == 1 in use, even >= 2 deleted
    //   atomic_uintptr_t key_destructor; // retained across pthread_key_delete()
    struct KeySlot {
        uintptr_t seq = 0;
        uintptr_t destructor = 0;

        bool operator==(const KeySlot &other) const {
            return seq == other.seq && destructor == other.destructor;
        }
    };

    static_assert(sizeof(KeySlot) == 2 * sizeof(uintptr_t));
    static_assert(alignof(KeySlot) == alignof(uintptr_t));

    // Upper bound on plausible per-slot create/delete cycles; catches swapped or shifted layouts.
    constexpr uintptr_t kMaxPlausibleKeySeq = 0x10000000U;

    using KeyArray = std::array<KeySlot, kBionicPthreadKeyCount>;

    struct KeyTableSnapshot {
        TableState state = TableState::kNotCollected;
        size_t page_size = 0;
        KeyArray first_slots{};
        KeyArray second_slots{};
        std::string detail;
    };

    struct KeyEvidence {
        bool layout_valid = false;
        size_t active_keys = 0;
        size_t deleted_keys = 0;
        size_t verified_live_destructors = 0;
        size_t stale_unmapped_destructors = 0;
        size_t dangling_active_destructors = 0;
        size_t anonymous_destructors = 0;
        size_t unstable_slots = 0;
        std::vector<Trace> traces;
    };

    const char *state_name(TableState state);
    KeyTableSnapshot read_key_table(const std::vector<MapEntry> &maps);
    KeyEvidence interpret_key_table(
            const KeyArray &first_slots,
            const KeyArray &second_slots,
            size_t page_size,
            const std::vector<MapEntry> &before_maps,
            const std::vector<MapEntry> &after_maps
    );

}  // namespace duckdetector::zygisk::pthread_key
