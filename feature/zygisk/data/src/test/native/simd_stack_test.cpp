// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/simd_stack_probe.h"
#include <algorithm>
#include <cassert>
#include <cstring>
#include <vector>
using namespace duckdetector::zygisk;
using State = SimdStackObservation::State;

int main() {
    constexpr size_t anchor = 0x3800, locator = anchor - 0x100;
    std::vector<uint8_t> bytes(0x4000);
    const auto inspect = [&] { return inspect_simd_stack(bytes.data(), bytes.size()); };
    assert(inspect_simd_stack(nullptr, 0).state == State::kAnchorUnavailable);
    assert(inspect().state == State::kAnchorUnavailable);
    std::memcpy(bytes.data() + anchor, "\0PATH=/", 7);
    assert(inspect().state == State::kLocatorNotObserved);
    for (size_t i = 0; i < 16; ++i) bytes[locator + i] = 1 << ((i % 4) * 2);
    auto result = inspect();
    assert(result.state == State::kCollected && result.locators == 1 && result.descriptors == 0);
    const char descriptor[] = "ring;Z[Ljava/lan";
    static_assert(sizeof(descriptor) == 17);
    std::memcpy(bytes.data() + locator + 16, descriptor, 16);
    assert(inspect().descriptors == 0); // Correct text at the wrong register slot.
    std::memcpy(bytes.data() + locator + 32, "/apex/benign/lib ", 16);
    assert(inspect().descriptors == 0);
    std::memcpy(bytes.data() + locator + 32, descriptor, 16);
    assert(inspect().descriptors == 1);
    bytes[locator + 32] = 0;
    assert(inspect().descriptors == 0); // Binary bytes do not establish a signature.
    std::memcpy(bytes.data() + anchor - 64, "\0PATH=/", 7);
    assert(inspect().state == State::kAnchorUnavailable); // Ambiguous anchor.
    std::fill(bytes.begin(), bytes.end(), 0);
    std::memcpy(bytes.data() + 7, "\0PATH=/", 7);
    assert(inspect().state == State::kAnchorUnavailable); // Truncated backward range.
    return 0;
}
