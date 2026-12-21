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

#include "common/witness_crypto.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#if defined(__ANDROID__) || defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <stdlib.h>
#else
#include <random>
#endif

namespace duckdetector::common {
    namespace {

        constexpr std::array<std::uint32_t, 64U> kRoundConstants = {
                0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
                0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
                0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
                0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
                0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
                0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
                0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
                0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
                0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
                0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
                0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
                0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
                0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
                0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
                0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
                0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
        };

        constexpr std::uint32_t rotr(const std::uint32_t value, const unsigned shift) {
            return (value >> shift) | (value << (32U - shift));
        }

        std::uint32_t read_be32(const std::uint8_t *src) {
            return (static_cast<std::uint32_t>(src[0]) << 24U) |
                   (static_cast<std::uint32_t>(src[1]) << 16U) |
                   (static_cast<std::uint32_t>(src[2]) << 8U) |
                   static_cast<std::uint32_t>(src[3]);
        }

        void write_be32(std::uint8_t *dst, const std::uint32_t value) {
            dst[0] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
            dst[1] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
            dst[2] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
            dst[3] = static_cast<std::uint8_t>(value & 0xFFU);
        }

        void write_be64(std::uint8_t *dst, const std::uint64_t value) {
            write_be32(dst, static_cast<std::uint32_t>((value >> 32U) & 0xFFFFFFFFU));
            write_be32(dst + 4U, static_cast<std::uint32_t>(value & 0xFFFFFFFFU));
        }

        void wipe_bytes(std::uint8_t *data, const std::size_t length) {
            volatile std::uint8_t *cursor = data;
            for (std::size_t i = 0U; i < length; ++i) {
                cursor[i] = 0U;
            }
        }

    }  // namespace

    Sha256::Sha256()
            : state_{
                      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
              } {}

    void Sha256::process_block(const std::uint8_t block[kSha256BlockSize]) {
        std::array<std::uint32_t, 64U> w{};
        for (std::size_t i = 0U; i < 16U; ++i) {
            w[i] = read_be32(block + (i * 4U));
        }
        for (std::size_t i = 16U; i < 64U; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15U], 7U) ^ rotr(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
            const std::uint32_t s1 = rotr(w[i - 2U], 17U) ^ rotr(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }

        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];

        for (std::size_t i = 0U; i < 64U; ++i) {
            const std::uint32_t S1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + S1 + ch + kRoundConstants[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    void Sha256::update(const std::uint8_t *data, std::size_t length) {
        if (data == nullptr || length == 0U) {
            return;
        }
        total_bits_ += static_cast<std::uint64_t>(length) * 8U;
        while (length > 0U) {
            const std::size_t take = std::min(length, kSha256BlockSize - buffer_size_);
            std::memcpy(buffer_.data() + buffer_size_, data, take);
            buffer_size_ += take;
            data += take;
            length -= take;
            if (buffer_size_ == kSha256BlockSize) {
                process_block(buffer_.data());
                buffer_size_ = 0U;
            }
        }
    }

    std::array<std::uint8_t, kSha256DigestSize> Sha256::finalize() {
        buffer_[buffer_size_++] = 0x80U;
        if (buffer_size_ > 56U) {
            std::memset(buffer_.data() + buffer_size_, 0, kSha256BlockSize - buffer_size_);
            process_block(buffer_.data());
            buffer_size_ = 0U;
        }
        std::memset(buffer_.data() + buffer_size_, 0, 56U - buffer_size_);
        write_be64(buffer_.data() + 56U, total_bits_);
        process_block(buffer_.data());
        buffer_size_ = 0U;

        std::array<std::uint8_t, kSha256DigestSize> digest{};
        for (std::size_t i = 0U; i < state_.size(); ++i) {
            write_be32(digest.data() + (i * 4U), state_[i]);
        }
        return digest;
    }

    std::array<std::uint8_t, kSha256DigestSize> sha256(const std::span<const std::uint8_t> data) {
        Sha256 hasher;
        hasher.update(data);
        return hasher.finalize();
    }

    std::array<std::uint8_t, kSha256DigestSize> hmac_sha256(
            const std::span<const std::uint8_t> key,
            const std::span<const std::uint8_t> message
    ) {
        std::array<std::uint8_t, kSha256BlockSize> key_block{};
        if (key.size() > kSha256BlockSize) {
            const auto hashed_key = sha256(key);
            std::memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
        } else if (!key.empty()) {
            std::memcpy(key_block.data(), key.data(), key.size());
        }

        std::array<std::uint8_t, kSha256BlockSize> ipad{};
        std::array<std::uint8_t, kSha256BlockSize> opad{};
        for (std::size_t i = 0U; i < kSha256BlockSize; ++i) {
            ipad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36U);
            opad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5CU);
        }

        Sha256 inner;
        inner.update(ipad);
        inner.update(message);
        const auto inner_digest = inner.finalize();

        Sha256 outer;
        outer.update(opad);
        outer.update(inner_digest);
        const auto tag = outer.finalize();

        wipe_bytes(key_block.data(), key_block.size());
        wipe_bytes(ipad.data(), ipad.size());
        wipe_bytes(opad.data(), opad.size());
        return tag;
    }

    bool constant_time_equal(
            const std::span<const std::uint8_t> lhs,
            const std::span<const std::uint8_t> rhs
    ) {
        if (lhs.size() != rhs.size()) {
            return false;
        }
        std::uint8_t diff = 0U;
        for (std::size_t i = 0U; i < lhs.size(); ++i) {
            diff |= static_cast<std::uint8_t>(lhs[i] ^ rhs[i]);
        }
        return diff == 0U;
    }

    bool fill_csprng_bytes(const std::span<std::uint8_t> out) {
        if (out.empty()) {
            return true;
        }
#if defined(__ANDROID__) || defined(__linux__)
#if defined(__NR_getrandom)
        std::size_t offset = 0U;
        while (offset < out.size()) {
            const long got = ::syscall(__NR_getrandom, out.data() + offset, out.size() - offset, 0U);
            if (got < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
            if (got == 0) {
                return false;
            }
            offset += static_cast<std::size_t>(got);
        }
        return true;
#else
        return false;
#endif
#elif defined(__APPLE__)
        ::arc4random_buf(out.data(), out.size());
        return true;
#else
        // Host non-Linux test path (e.g., Windows mingw-w64): std::random_device
        // delegates to OS entropy (rand_s on Windows) without weak fallbacks.
        try {
            std::random_device rd;
            std::size_t offset = 0U;
            while (offset < out.size()) {
                const unsigned int word = rd();
                const std::size_t take = std::min(sizeof(word), out.size() - offset);
                std::memcpy(out.data() + offset, &word, take);
                offset += take;
            }
            return true;
        } catch (...) {
            return false;
        }
#endif
    }

}  // namespace duckdetector::common
