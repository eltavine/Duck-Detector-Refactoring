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

#ifndef DUCKDETECTOR_MEMORY_COMMON_COPY_TEXT_H
#define DUCKDETECTOR_MEMORY_COMMON_COPY_TEXT_H

#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace duckdetector::memory::copy {

    class CopyText;

    /**
     * One argument of a typed native copy message: raw evidence, a number, or a nested typed
     * message. Raw literals stay byte-for-byte intact; they are never inspected for meaning.
     */
    class CopyArg {
    public:
        CopyArg(const char *value) : literal_(value == nullptr ? "" : value) {}

        CopyArg(const std::string &value) : literal_(value) {}

        CopyArg(std::string &&value) : literal_(std::move(value)) {}

        CopyArg(std::string_view value) : literal_(value) {}

        template <typename T, std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<T, bool>, int> = 0>
        CopyArg(T value) : literal_(std::to_string(value)) {}

        CopyArg(const CopyText &nested);

        CopyArg(CopyText &&nested);

        const std::string &literal() const { return literal_; }

        const CopyText *nested() const { return nested_.get(); }

    private:
        std::string literal_;
        std::shared_ptr<const CopyText> nested_;
    };

    /** A stable copy code plus typed arguments; never a formatted sentence. */
    class CopyText {
    public:
        CopyText() = default;

        CopyText(std::string code, std::vector<CopyArg> args = {})
            : code_(std::move(code)), args_(std::move(args)) {}

        const std::string &code() const { return code_; }

        const std::vector<CopyArg> &args() const { return args_; }

        bool empty() const { return code_.empty(); }

    private:
        std::string code_;
        std::vector<CopyArg> args_;
    };

    inline CopyArg::CopyArg(const CopyText &nested)
        : nested_(std::make_shared<const CopyText>(nested)) {}

    inline CopyArg::CopyArg(CopyText &&nested)
        : nested_(std::make_shared<const CopyText>(std::move(nested))) {}

    inline std::string hex_encode(const std::string &raw) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string encoded;
        encoded.reserve(raw.size() * 2);
        for (const unsigned char byte: raw) {
            encoded.push_back(kHex[byte >> 4]);
            encoded.push_back(kHex[byte & 0x0f]);
        }
        return encoded;
    }

    inline void append_copy_text(std::string &out, const CopyText &text) {
        out += "M:";
        out += text.code();
        out.push_back(':');
        out += std::to_string(text.args().size());
        for (const CopyArg &arg: text.args()) {
            if (const CopyText *nested = arg.nested()) {
                out.push_back(':');
                append_copy_text(out, *nested);
            } else {
                out += ":L:";
                out += hex_encode(arg.literal());
            }
        }
    }

    /**
     * Wire grammar over ASCII tokens: M:<code>:<argc>(:L:<hex> | :M:...)*. Literal bytes travel
     * as lowercase hex so arbitrary evidence (paths, errno text, separators) cannot break the
     * line protocol.
     */
    inline std::string encode_copy_text(const CopyText &text) {
        if (text.empty()) {
            return {};
        }
        std::string out;
        append_copy_text(out, text);
        return out;
    }

}  // namespace duckdetector::memory::copy

#endif  // DUCKDETECTOR_MEMORY_COMMON_COPY_TEXT_H
