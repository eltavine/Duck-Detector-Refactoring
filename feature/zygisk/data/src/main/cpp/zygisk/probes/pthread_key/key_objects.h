// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace duckdetector::zygisk::pthread_key {

    // Verified across AOSP Bionic Android 10-17:
    //   LIBC_PTHREAD_KEY_RESERVED_COUNT (1) + JEMALLOC_PTHREAD_KEY_RESERVED_COUNT (1)
    //   + PTHREAD_KEYS_MAX (128) = 130 slots in static pthread_key_internal_t key_map[].
    constexpr size_t kBionicPthreadKeyCount = 130;

    enum class ObjectState { kFound, kMissing, kMalformed };

    struct KeyMapObject {
        ObjectState state = ObjectState::kMissing;
        uintptr_t address = 0;
        size_t size = 0;
    };

    KeyMapObject locate_key_map(const std::vector<uint8_t> &image, uintptr_t load_bias);

}  // namespace duckdetector::zygisk::pthread_key
