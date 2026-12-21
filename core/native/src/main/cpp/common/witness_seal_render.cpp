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
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>

namespace duckdetector::common {
    namespace {

        struct Rgb {
            std::uint8_t r;
            std::uint8_t g;
            std::uint8_t b;
        };

        struct PillPalette {
            Rgb bg;
            Rgb border;
            Rgb dot;
            Rgb text;
        };

        struct Glyph5x7 {
            char ch;
            std::array<std::uint8_t, 7U> rows;
        };

        constexpr std::array<Glyph5x7, 25U> kFont = {{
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
                {'H', {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}},
                {'I', {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E}},
                {'M', {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11}},
                {'S', {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E}},
                {'T', {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04}},
                {'-', {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00}},
                {'!', {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04}},
                {'?', {0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04}},
        }};

        const std::array<std::uint8_t, 7U> &glyph_for(const char ch) {
            for (const auto &entry: kFont) {
                if (entry.ch == ch) return entry.rows;
            }
            return kFont[0].rows;
        }

        std::uint8_t to_byte(const float v) {
            return static_cast<std::uint8_t>(std::clamp(v + 0.5f, 0.0f, 255.0f));
        }

        Rgb lerp_rgb(const Rgb a, const Rgb b, const float t) {
            return {
                    to_byte(a.r + (b.r - a.r) * t),
                    to_byte(a.g + (b.g - a.g) * t),
                    to_byte(a.b + (b.b - a.b) * t),
            };
        }

        PillPalette palette_for(const std::int32_t base_state, const bool dark) {
            if (base_state == kSealStateMismatch) {
                return dark
                        ? PillPalette{{59, 21, 25}, {239, 68, 68}, {239, 68, 68}, {252, 165, 165}}
                        : PillPalette{{254, 226, 226}, {239, 68, 68}, {239, 68, 68}, {153, 27, 27}};
            }
            if (base_state == kSealStateWarning) {
                return dark
                        ? PillPalette{{51, 38, 15}, {120, 82, 20}, {245, 158, 11}, {253, 230, 138}}
                        : PillPalette{{254, 243, 199}, {245, 158, 11}, {245, 158, 11}, {146, 64, 14}};
            }
            if (base_state == kSealStateUnavailable) {
                return dark
                        ? PillPalette{{30, 32, 37}, {50, 54, 62}, {107, 114, 128}, {139, 145, 156}}
                        : PillPalette{{241, 243, 245}, {216, 220, 226}, {156, 163, 175}, {107, 114, 128}};
            }
            return dark
                    ? PillPalette{{30, 32, 37}, {50, 54, 62}, {52, 168, 83}, {196, 199, 206}}
                    : PillPalette{{241, 243, 245}, {216, 220, 226}, {52, 168, 83}, {68, 71, 78}};
        }

        std::string hex_upper_32(const std::uint32_t value) {
            constexpr char kHex[] = "0123456789ABCDEF";
            std::string out(8U, '0');
            for (std::size_t i = 0U; i < 8U; ++i) {
                out[7U - i] = kHex[(value >> (i * 4U)) & 0x0FU];
            }
            return out;
        }

        void blend_pixel(
                std::vector<std::uint8_t> &buf,
                const std::int32_t width,
                const std::int32_t height,
                const std::int32_t x,
                const std::int32_t y,
                const Rgb color,
                const float alpha
        ) {
            if (x < 0 || y < 0 || x >= width || y >= height || alpha <= 0.0f) return;
            const auto off = (static_cast<std::size_t>(y) * static_cast<std::size_t>(width) +
                              static_cast<std::size_t>(x)) * 4U;
            const float dst_a = static_cast<float>(buf[off + 3U]) / 255.0f;
            if (dst_a <= 0.0f) return;
            const float cov = std::clamp(alpha, 0.0f, 1.0f);
            // Premultiplied RGBA8888 source-over onto opaque pill interior.
            const float inv = 1.0f - cov;
            const float src_r = static_cast<float>(color.r) * cov * dst_a;
            const float src_g = static_cast<float>(color.g) * cov * dst_a;
            const float src_b = static_cast<float>(color.b) * cov * dst_a;
            buf[off + 0U] = to_byte(src_r + static_cast<float>(buf[off + 0U]) * inv);
            buf[off + 1U] = to_byte(src_g + static_cast<float>(buf[off + 1U]) * inv);
            buf[off + 2U] = to_byte(src_b + static_cast<float>(buf[off + 2U]) * inv);
        }

        void draw_aa_circle(
                std::vector<std::uint8_t> &buf,
                const std::int32_t width,
                const std::int32_t height,
                const float cx,
                const float cy,
                const float radius,
                const Rgb color
        ) {
            const auto x0 = std::max<std::int32_t>(0, static_cast<std::int32_t>(std::floor(cx - radius - 1.0f)));
            const auto x1 = std::min<std::int32_t>(width - 1, static_cast<std::int32_t>(std::ceil(cx + radius + 1.0f)));
            const auto y0 = std::max<std::int32_t>(0, static_cast<std::int32_t>(std::floor(cy - radius - 1.0f)));
            const auto y1 = std::min<std::int32_t>(height - 1, static_cast<std::int32_t>(std::ceil(cy + radius + 1.0f)));
            for (std::int32_t y = y0; y <= y1; ++y) {
                for (std::int32_t x = x0; x <= x1; ++x) {
                    const float dx = (static_cast<float>(x) + 0.5f) - cx;
                    const float dy = (static_cast<float>(y) + 0.5f) - cy;
                    const float cov = std::clamp(radius - std::sqrt(dx * dx + dy * dy) + 0.5f, 0.0f, 1.0f);
                    blend_pixel(buf, width, height, x, y, color, cov);
                }
            }
        }

        void draw_text(
                std::vector<std::uint8_t> &buf,
                const std::int32_t width,
                const std::int32_t height,
                const std::int32_t start_x,
                const std::int32_t start_y,
                const std::int32_t scale,
                const std::int32_t spacing,
                const std::string &text,
                const Rgb color
        ) {
            std::int32_t cursor_x = start_x;
            for (const char ch: text) {
                const auto &rows = glyph_for(ch);
                for (std::int32_t ry = 0; ry < 7; ++ry) {
                    const std::uint8_t bits = rows[static_cast<std::size_t>(ry)];
                    for (std::int32_t rx = 0; rx < 5; ++rx) {
                        if ((bits & (1U << (4 - rx))) == 0U) continue;
                        for (std::int32_t sy = 0; sy < scale; ++sy) {
                            for (std::int32_t sx = 0; sx < scale; ++sx) {
                                blend_pixel(buf, width, height,
                                            cursor_x + rx * scale + sx,
                                            start_y + ry * scale + sy,
                                            color, 1.0f);
                            }
                        }
                    }
                }
                cursor_x += (5 * scale) + spacing;
                if (cursor_x >= width) break;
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

        const bool dark_theme = (state_code & kSealThemeDarkBit) != 0;
        const std::int32_t raw_state = state_code & kSealStateMask;
        const std::int32_t effective_state =
                (raw_state == kSealStateMismatch || mismatch_count > 0)
                        ? kSealStateMismatch
                        : (raw_state == kSealStateWarning || raw_state == kSealStateUnavailable)
                                ? raw_state
                                : kSealStateOk;

        const PillPalette palette = palette_for(effective_state, dark_theme);
        std::vector<std::uint8_t> buf(
                static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4U, 0U);

        // True anti-aliased rounded pill mask (radius = height / 2) with 1px hairline border.
        const float half_h = static_cast<float>(height) * 0.5f;
        const float x_left = half_h;
        const float x_right = std::max(x_left, static_cast<float>(width) - half_h);
        const float outer_r = half_h - 0.5f;
        const float inner_r = std::max(0.0f, outer_r - 1.0f);

        for (std::int32_t y = 0; y < height; ++y) {
            const float dy = (static_cast<float>(y) + 0.5f) - half_h;
            for (std::int32_t x = 0; x < width; ++x) {
                const float px = static_cast<float>(x) + 0.5f;
                const float dx = px < x_left ? (x_left - px) : (px > x_right ? (px - x_right) : 0.0f);
                const float dist = std::sqrt(dx * dx + dy * dy);
                const float cov_outer = std::clamp(outer_r - dist + 0.5f, 0.0f, 1.0f);
                if (cov_outer <= 0.0f) continue;
                const float cov_fill = std::clamp(inner_r - dist + 0.5f, 0.0f, 1.0f);
                const Rgb c = lerp_rgb(palette.border, palette.bg, cov_fill);
                const auto off = (static_cast<std::size_t>(y) * static_cast<std::size_t>(width) +
                                  static_cast<std::size_t>(x)) * 4U;
                buf[off + 0U] = to_byte(static_cast<float>(c.r) * cov_outer);
                buf[off + 1U] = to_byte(static_cast<float>(c.g) * cov_outer);
                buf[off + 2U] = to_byte(static_cast<float>(c.b) * cov_outer);
                buf[off + 3U] = to_byte(255.0f * cov_outer);
            }
        }

        const std::string tag = hex_upper_32(short_tag);
        std::int32_t scale = std::clamp((height - 10) / 7, 1, 3);
        const float dot_r = std::clamp(static_cast<float>(height) * 0.13f, 2.5f, 7.0f);
        const std::int32_t dot_d = static_cast<std::int32_t>(std::ceil(dot_r * 2.0f));
        const std::int32_t gap = std::max<std::int32_t>(6, scale * 4);
        const std::int32_t h_pad = std::max<std::int32_t>(8, height / 3);

        const auto label_width = [&](const std::string &s, const std::int32_t sc) {
            const std::int32_t sp = std::max<std::int32_t>(1, sc);
            return s.empty() ? 0 : static_cast<std::int32_t>(s.size()) * ((5 * sc) + sp) - sp;
        };

        std::string label;
        if (effective_state == kSealStateUnavailable) {
            label = "--------";
        } else if (effective_state == kSealStateMismatch) {
            const std::string wide = "MISMATCH " + tag;
            label = (dot_d + gap + label_width(wide, scale) + 2 * h_pad <= width) ? wide : (tag + " !");
        } else if (effective_state == kSealStateWarning) {
            label = tag + " !";
        } else {
            label = tag;
        }

        while (scale > 1 && (dot_d + gap + label_width(label, scale) + 2 * h_pad > width)) {
            --scale;
        }
        const std::int32_t spacing = std::max<std::int32_t>(1, scale);
        const std::int32_t total_w = dot_d + gap + label_width(label, scale);
        const std::int32_t start_x = std::max<std::int32_t>(h_pad / 2, (width - total_w) / 2);

        draw_aa_circle(buf, width, height,
                       static_cast<float>(start_x) + dot_r, half_h, dot_r, palette.dot);
        const std::int32_t text_y = std::max<std::int32_t>(1, (height - (7 * scale)) / 2);
        draw_text(buf, width, height, start_x + dot_d + gap, text_y, scale, spacing, label, palette.text);
        return buf;
    }

}  // namespace duckdetector::common
