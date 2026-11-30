// SPDX-License-Identifier: Apache-2.0
#include "common/utf8_display.h"

#include <cassert>
#include <string_view>
#include <vector>

using duckdetector::common::decode_display_utf8;

int main() {
    assert(decode_display_utf8("").empty());
    assert((decode_display_utf8("abc") == std::vector<uint16_t>{'a', 'b', 'c'}));
    assert((decode_display_utf8("\xc3\xa9") == std::vector<uint16_t>{0x00e9}));
    assert((decode_display_utf8("\xf0\x9f\x98\x80") == std::vector<uint16_t>{0xd83d, 0xde00}));
    assert((decode_display_utf8(std::string_view("a\0b", 3)) == std::vector<uint16_t>{'a', 0, 'b'}));
    assert((decode_display_utf8("\xff") == std::vector<uint16_t>{92, 'x', 'F', 'F'}));
    assert((decode_display_utf8("\xc0\x80") == std::vector<uint16_t>{92, 'x', 'C', '0', 92, 'x', '8', '0'}));
    assert((decode_display_utf8("\xe2") == std::vector<uint16_t>{92, 'x', 'E', '2'}));
    assert((decode_display_utf8("\xed\xa0\x80") ==
            std::vector<uint16_t>{92, 'x', 'E', 'D', 92, 'x', 'A', '0', 92, 'x', '8', '0'}));
}
