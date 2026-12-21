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

#ifndef DUCKDETECTOR_COMMON_WITNESS_CRYPTO_H
#define DUCKDETECTOR_COMMON_WITNESS_CRYPTO_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace duckdetector::common {

    inline constexpr std::size_t kSha256DigestSize = 32U;
    inline constexpr std::size_t kSha256BlockSize = 64U;

    // FIPS 180-4 SHA-256 streaming hasher (dependency-free, host-testable).
    class Sha256 {
    public:
        Sha256();

        void update(const std::uint8_t *data, std::size_t length);

        void update(std::span<const std::uint8_t> data) {
            update(data.data(), data.size());
        }

        [[nodiscard]] std::array<std::uint8_t, kSha256DigestSize> finalize();

    private:
        void process_block(const std::uint8_t block[kSha256BlockSize]);

        std::array<std::uint32_t, 8U> state_{};
        std::array<std::uint8_t, kSha256BlockSize> buffer_{};
        std::size_t buffer_size_ = 0U;
        std::uint64_t total_bits_ = 0U;
    };

    std::array<std::uint8_t, kSha256DigestSize> sha256(std::span<const std::uint8_t> data);

    // RFC 2104 / RFC 4231 HMAC-SHA256.
    std::array<std::uint8_t, kSha256DigestSize> hmac_sha256(
            std::span<const std::uint8_t> key,
            std::span<const std::uint8_t> message
    );

    // Constant-time byte-slice comparison for MAC verification.
    bool constant_time_equal(
            std::span<const std::uint8_t> lhs,
            std::span<const std::uint8_t> rhs
    );

    // Fills out with OS CSPRNG bytes via getrandom() on Android/Linux.
    // Returns false on failure; never falls back to predictable PRNGs.
    bool fill_csprng_bytes(std::span<std::uint8_t> out);

}  // namespace duckdetector::common

#endif  // DUCKDETECTOR_COMMON_WITNESS_CRYPTO_H
