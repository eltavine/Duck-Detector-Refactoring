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

#include "common/witness_seal_render.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace duckdetector::common {
    namespace {

        struct Rgba {
            std::uint8_t r;
            std::uint8_t g;
            std::uint8_t b;
            std::uint8_t a;
        };

        struct Glyph5x7 {
            char ch;
            std::array<std::uint8_t, 7U> rows;  // lower 5 bits per row, MSB = left pixel
        };

        constexpr std::array<Glyph5x7, 36U> kFont = {{
                {' ', {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
                {'0', {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E}},
                {'1', {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E}},
                {'2', {0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F}},
                {'3', {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E}},
                {'4', {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02}},
                {'5', {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E}},
                {'6', {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E}},
                {'7', {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08}},
                {'8', {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E}},
                {'9', {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C}},
                {'A', {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}},
                {'B', {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E}},
                {'C', {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E}},
                {'D', {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C}},
                {'E', {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F}},
                {'F', {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10}},
                {'G', {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F}},
                {'H', {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}},
                {'I', {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E}},
                {'K', {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11}},
                {'L', {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F}},
                {'M', {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11}},
                {'N', {0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11}},
                {'O', {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}},
                {'R', {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11}},
                {'S', {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E}},
                {'T', {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04}},
                {'U', {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}},
                {'V', {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04}},
                {'W', {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11}},
                {'X', {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11}},
                {'+', {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00}},
                {'-', {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00}},
                {':', {0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00}},
                {'!', {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04}},
        }};

        const std::array<std::uint8_t, 7U> &glyph_for(const char ch) {
            for (const auto &entry: kFont) {
                if (entry.ch == ch) {
                    return entry.rows;
                }
            }
            return kFont[0].rows;
        }

        void put_pixel(
                std::vector<std::uint8_t> &buf,
                const std::int32_t width,
                const std::int32_t height,
                const std::int32_t x,
                const std::int32_t y,
                const Rgba color
        ) {
            if (x < 0 || y < 0 || x >= width || y >= height) {
                return;
            }
            const auto offset = (static_cast<std::size_t>(y) * static_cast<std::size_t>(width) +
                                 static_cast<std::size_t>(x)) * 4U;
            buf[offset + 0U] = color.r;
            buf[offset + 1U] = color.g;
            buf[offset + 2U] = color.b;
            buf[offset + 3U] = color.a;
        }

        void fill_rect(
                std::vector<std::uint8_t> &buf,
                const std::int32_t width,
                const std::int32_t height,
                const std::int32_t x0,
                const std::int32_t y0,
                const std::int32_t rect_w,
                const std::int32_t rect_h,
                const Rgba color
        ) {
            const std::int32_t x_end = std::min(width, x0 + rect_w);
            const std::int32_t y_end = std::min(height, y0 + rect_h);
            for (std::int32_t y = std::max(0, y0); y < y_end; ++y) {
                for (std::int32_t x = std::max(0, x0); x < x_end; ++x) {
                    put_pixel(buf, width, height, x, y, color);
                }
            }
        }

        std::string hex_upper_32(const std::uint32_t value) {
            constexpr char kHex[] = "0123456789ABCDEF";
            std::string out(8U, '0');
            for (std::size_t i = 0U; i < 8U; ++i) {
                out[7U - i] = kHex[(value >> (i * 4U)) & 0x0FU];
            }
            return out;
        }

        void draw_text(
                std::vector<std::uint8_t> &buf,
                const std::int32_t width,
                const std::int32_t height,
                const std::int32_t start_x,
                const std::int32_t start_y,
                const std::int32_t scale,
                const std::string &text,
                const Rgba color
        ) {
            std::int32_t cursor_x = start_x;
            for (const char ch: text) {
                const auto &rows = glyph_for(ch);
                for (std::int32_t ry = 0; ry < 7; ++ry) {
                    const std::uint8_t bits = rows[static_cast<std::size_t>(ry)];
                    for (std::int32_t rx = 0; rx < 5; ++rx) {
                        if ((bits & (1U << (4 - rx))) != 0U) {
                            fill_rect(buf, width, height,
                                      cursor_x + rx * scale,
                                      start_y + ry * scale,
                                      scale, scale, color);
                        }
                    }
                }
                cursor_x += 6 * scale;
                if (cursor_x >= width) {
                    break;
                }
            }
        }

    }  // namespace

    std::vector<std::uint8_t> render_witness_seal_rgba(
            const std::uint32_t short_tag,
            const std::int32_t state_code,
            const std::int32_t mismatch_count,
            const std::int32_t width,
            const std::int32_t height
    ) {
        if (width < kSealMinWidth || width > kSealMaxWidth ||
            height < kSealMinHeight || height > kSealMaxHeight) {
            return {};
        }

        const bool is_mismatch = state_code == kSealStateMismatch || mismatch_count > 0;
        const bool is_unavailable = !is_mismatch && state_code == kSealStateUnavailable;
        const bool is_warning = !is_mismatch && !is_unavailable && state_code == kSealStateWarning;

        Rgba bg{20, 34, 29, 255};
        Rgba accent{46, 184, 114, 255};
        Rgba fg{232, 245, 239, 255};
        Rgba micro_dim{34, 62, 52, 255};
        if (is_mismatch) {
            bg = {56, 18, 22, 255};
            accent = {224, 62, 74, 255};
            fg = {255, 236, 238, 255};
            micro_dim = {96, 30, 36, 255};
        } else if (is_warning) {
            bg = {44, 33, 14, 255};
            accent = {234, 168, 48, 255};
            fg = {255, 244, 220, 255};
            micro_dim = {78, 58, 22, 255};
        } else if (is_unavailable) {
            bg = {32, 36, 42, 255};
            accent = {126, 138, 152, 255};
            fg = {216, 224, 232, 255};
            micro_dim = {58, 66, 76, 255};
        }

        std::vector<std::uint8_t> buf(
                static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4U);
        fill_rect(buf, width, height, 0, 0, width, height, bg);

        // Left status band + top/bottom hairline border.
        const std::int32_t band_w = std::clamp(width / 32, 4, 10);
        fill_rect(buf, width, height, 0, 0, band_w, height, accent);
        fill_rect(buf, width, height, 0, 0, width, 1, accent);
        fill_rect(buf, width, height, 0, height - 1, width, 1, accent);

        const std::int32_t bounded_mismatch = std::clamp(mismatch_count, 0, 999);
        std::string label = "SEAL " + hex_upper_32(short_tag);
        if (is_mismatch) {
            label += " ERR:" + std::to_string(bounded_mismatch);
        } else if (is_warning) {
            label += " WARN";
        } else if (is_unavailable) {
            label += " UNAV";
        } else {
            label += " OK";
        }

        const std::int32_t scale = std::clamp((height - 6) / 7, 1, 4);
        const std::int32_t text_y = std::max(1, (height - (7 * scale)) / 2);
        const std::int32_t text_x = band_w + std::max(4, scale * 3);
        draw_text(buf, width, height, text_x, text_y, scale, label, fg);

        // Deterministic 8x4 visual tag matrix anchored on the right edge.
        const std::int32_t cell = std::clamp((height - 6) / 4, 2, 8);
        const std::int32_t grid_w = 8 * cell;
        const std::int32_t grid_h = 4 * cell;
        if (width > text_x + grid_w + 16) {
            const std::int32_t gx = width - grid_w - 4;
            const std::int32_t gy = std::max(2, (height - grid_h) / 2);
            for (std::int32_t r = 0; r < 4; ++r) {
                for (std::int32_t c = 0; c < 8; ++c) {
                    const unsigned bit_index = static_cast<unsigned>((r * 8) + c);
                    const bool on = ((short_tag >> bit_index) & 1U) != 0U;
                    fill_rect(buf, width, height, gx + c * cell, gy + r * cell,
                              cell - 1, cell - 1, on ? accent : micro_dim);
                }
            }
        }

        return buf;
    }

}  // namespace duckdetector::common
