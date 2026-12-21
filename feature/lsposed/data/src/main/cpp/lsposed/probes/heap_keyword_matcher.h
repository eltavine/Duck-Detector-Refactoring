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

#ifndef DUCKDETECTOR_LSPOSED_PROBES_HEAP_KEYWORD_MATCHER_H
#define DUCKDETECTOR_LSPOSED_PROBES_HEAP_KEYWORD_MATCHER_H

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace duckdetector::lsposed {

    struct HeapMatch {
        std::string keyword;
        std::size_t offset = 0;
        bool startup_argument_like = false;
        std::string related_identifier;
        std::string surrounding_token;
    };

    inline constexpr const char *kKeywords[] = {
            "lsposed",
            "org.lsposed",
            "de.robv.android.xposed",
            "xposedbridge",
            "handlehookedmethod",
            "lsplant",
            "libxposed",
            "edxposed",
            "lspatch",
            "lsposed-bridge",
            "lsphooker_",
            "dev.duck.bypass",
            "duckbypassmodule",
            "baselineraw",
    };

    inline constexpr std::size_t kMaxIdentifiersPerRegion = 6;

    inline std::string to_lower(const std::string &value) {
        std::string lower = value;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](const unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        return lower;
    }

    inline std::optional<HeapMatch> find_keyword(const char *buffer, const std::size_t size) {
        if (buffer == nullptr || size == 0U) {
            return std::nullopt;
        }

        std::string lower_chunk(buffer, size);
        std::transform(lower_chunk.begin(), lower_chunk.end(), lower_chunk.begin(),
                       [](const unsigned char ch) {
                           return static_cast<char>(std::tolower(ch));
                       });

        std::optional<HeapMatch> match;
        for (const char *keyword: kKeywords) {
            const auto pos = lower_chunk.find(keyword);
            if (pos == std::string::npos) continue;
            // Prefer the earliest match and the most specific keyword on ties.
            // This changes diagnostics, not the historical hit predicate.
            if (!match || pos < match->offset ||
                (pos == match->offset && std::strlen(keyword) > match->keyword.size()))
                match = HeapMatch{keyword, pos, false, {}, {}};
        }
        if (!match) return std::nullopt;
        // An adjacent argument prefix is only a clue, not proof of Zygote
        // provenance: normal Java code can construct the same bytes.
        for (const char *prefix: {"--nice-name=", "--package-name="}) {
            const auto length = std::strlen(prefix);
            if (match->offset >= length &&
                lower_chunk.compare(match->offset - length, length, prefix) == 0) {
                match->startup_argument_like = true;
                break;
            }
        }
        // Only retain a bounded LSPosed-family or bypass identifier. Never export
        // adjacent arbitrary heap bytes, which may contain app data.
        const auto identifier_char = [](const char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '_' || c == '.';
        };
        auto start = match->offset;
        while (start > 0 && match->offset - start < 96 &&
               identifier_char(lower_chunk[start - 1])) --start;
        auto end = match->offset + match->keyword.size();
        while (end < lower_chunk.size() && end - start < 96 &&
               identifier_char(lower_chunk[end])) ++end;
        const auto identifier = lower_chunk.substr(start, end - start);
        const bool complete_identifier =
                (start == 0 || !identifier_char(lower_chunk[start - 1])) &&
                (end == lower_chunk.size() || !identifier_char(lower_chunk[end]));
        // Bounded diagnostic token, regardless of the framework-identifier allowlist.
        // Do not export arbitrary adjacent heap bytes or reinterpret this as proof.
        if (complete_identifier && identifier.size() <= 96)
            match->surrounding_token = identifier;
        if (complete_identifier && identifier.size() <= 96 &&
            (identifier.starts_with("org.lsposed.") ||
             identifier.starts_with("de.robv.android.xposed.") ||
             identifier.starts_with("dev.duck.bypass.")))
            match->related_identifier = identifier;
        return match;
    }

    inline std::vector<HeapMatch> find_identifiers(const char *buffer, const std::size_t size) {
        std::vector<HeapMatch> matches;
        if (buffer == nullptr || size == 0U) return matches;
        const std::string lower = to_lower(std::string(buffer, size));
        const auto identifier_char = [](const char ch) {
            return (ch >= 'a' && ch <= 'z') ||
                   (ch >= '0' && ch <= '9') || ch == '_' || ch == '.';
        };
        for (const char *prefix: {"org.lsposed.", "de.robv.android.xposed.", "dev.duck.bypass."}) {
            const std::size_t prefix_len = std::strlen(prefix);
            std::size_t from = 0;
            // Bound work for a chunk full of repeated identifiers.
            for (int attempt = 0; attempt < 24; ++attempt) {
                const auto pos = lower.find(prefix, from);
                if (pos == std::string::npos) break;
                std::size_t end = pos + prefix_len;
                while (end < lower.size() && end - pos < 96 &&
                       identifier_char(lower[end])) ++end;
                from = std::max(end, pos + 1);
                if (end == pos + prefix_len ||
                    (pos > 0 && identifier_char(lower[pos - 1])) ||
                    (end < lower.size() && identifier_char(lower[end])))
                    continue;

                const std::string id = lower.substr(pos, end - pos);
                const bool already_found = std::any_of(
                        matches.begin(), matches.end(), [&](const HeapMatch &existing) {
                            return existing.related_identifier == id;
                        });
                if (already_found) continue;
                const auto keyword = std::string(prefix).substr(0, prefix_len - 1);
                bool startup_like = false;
                for (const char *arg: {"--nice-name=", "--package-name="}) {
                    const auto arg_len = std::strlen(arg);
                    if (pos >= arg_len && lower.compare(pos - arg_len, arg_len, arg) == 0) {
                        startup_like = true;
                        break;
                    }
                }
                matches.push_back(HeapMatch{keyword, pos, startup_like, id, {}});
                if (matches.size() >= kMaxIdentifiersPerRegion) return matches;
            }
        }
        return matches;
    }

}  // namespace duckdetector::lsposed

#endif  // DUCKDETECTOR_LSPOSED_PROBES_HEAP_KEYWORD_MATCHER_H
