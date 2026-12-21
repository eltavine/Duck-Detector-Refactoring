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

#ifndef DUCKDETECTOR_COMMON_WITNESS_LEDGER_H
#define DUCKDETECTOR_COMMON_WITNESS_LEDGER_H

#include "common/witness_crypto.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <string_view>

namespace duckdetector::common {

    // Packed severity codes shared with Kotlin NativeWitnessBridge.
    inline constexpr std::uint8_t kWitnessSeverityUnspecified = 0U;
    inline constexpr std::uint8_t kWitnessSeverityInfoSupport = 1U;
    inline constexpr std::uint8_t kWitnessSeverityInfoError = 2U;
    inline constexpr std::uint8_t kWitnessSeverityAllClear = 3U;
    inline constexpr std::uint8_t kWitnessSeverityWarning = 4U;
    inline constexpr std::uint8_t kWitnessSeverityDanger = 5U;

    inline constexpr int kWitnessVerifyUnavailable = -1;
    inline constexpr int kWitnessVerifyMismatch = 0;
    inline constexpr int kWitnessVerifyOk = 1;

    inline constexpr std::uint32_t kReconcileOk = 0U;
    inline constexpr std::uint32_t kReconcileDowngraded = 1U << 0;
    inline constexpr std::uint32_t kReconcileSelfTextTampered = 1U << 1;
    inline constexpr std::uint32_t kReconcileUnavailable = 1U << 2;

    inline constexpr std::size_t kWitnessKeySize = 32U;
    inline constexpr std::size_t kWitnessMaxEntries = 64U;

    // Mutex-guarded per-process native witness ledger. Stores opaque caller-supplied
    // detector keys only; never hardcodes detector names inside :core:native.
    // Note: an in-process ephemeral HMAC key raises the cost of Java/Xposed result
    // rewriting and detects post-export edits without K_session, but cannot defeat
    // full native/kernel compromise of the process itself.
    class WitnessLedger {
    public:
        WitnessLedger() = default;

        // Deterministic initialization helper strictly for isolated unit tests.
        void init_for_test(
                const std::array<std::uint8_t, kWitnessKeySize> &key,
                std::uint64_t session_id
        );

        void begin_epoch(std::int64_t epoch_id);

        std::uint64_t session_id();

        void record(
                std::string_view detector_key,
                std::uint8_t severity_floor,
                std::uint32_t flags = 0U
        );

        void latch_preload(
                std::string_view detector_key,
                std::uint8_t severity_floor,
                std::uint32_t flags = 0U
        );

        void record_self_text_status(bool tampered);

        bool sign_claim(
                std::span<const std::uint8_t> payload,
                std::array<std::uint8_t, kSha256DigestSize> *out_tag
        );

        int verify_claim(
                std::span<const std::uint8_t> payload,
                std::span<const std::uint8_t> tag
        );

        std::uint32_t reconcile_claim(
                std::string_view detector_key,
                std::int64_t epoch_id,
                std::uint8_t claimed_packed_verdict
        );

        bool compute_seal_short_tag(
                std::int64_t epoch_id,
                std::int32_t state_code,
                std::int32_t mismatch_count,
                std::uint32_t *out_short_tag
        );

        std::string seal_export_envelope(
                std::span<const std::uint8_t> report_utf8,
                std::int64_t epoch_id,
                std::int32_t state_code,
                std::int32_t mismatch_count
        );

    private:
        struct Entry {
            std::int64_t epoch_id = 0;
            std::uint8_t severity_floor = kWitnessSeverityUnspecified;
            std::uint32_t flags = 0U;
        };

        bool ensure_initialized_locked();

        std::uint32_t compute_seal_short_tag_locked(
                std::int64_t epoch_id,
                std::int32_t state_code,
                std::int32_t mismatch_count
        ) const;

        static void upsert_high_water(
                std::map<std::string, Entry, std::less<>> &table,
                std::string_view detector_key,
                std::int64_t epoch_id,
                std::uint8_t severity_floor,
                std::uint32_t flags
        );

        std::mutex mutex_;
        bool init_attempted_ = false;
        bool initialized_ = false;
        std::array<std::uint8_t, kWitnessKeySize> session_key_{};
        std::uint64_t session_id_ = 0U;
        std::int64_t current_epoch_ = 0;
        bool self_text_tampered_ = false;
        std::map<std::string, Entry, std::less<>> records_;
        std::map<std::string, Entry, std::less<>> preload_latches_;
    };

    WitnessLedger &global_witness_ledger();

    void witness_begin_epoch(std::int64_t epoch_id);

    std::uint64_t witness_session_id();

    void witness_record(
            std::string_view detector_key,
            std::uint8_t severity_floor,
            std::uint32_t flags = 0U
    );

    void witness_latch_preload(
            std::string_view detector_key,
            std::uint8_t severity_floor,
            std::uint32_t flags = 0U
    );

    void witness_record_self_text_status(bool tampered);

    bool witness_sign_claim(
            std::span<const std::uint8_t> payload,
            std::array<std::uint8_t, kSha256DigestSize> *out_tag
    );

    int witness_verify_claim(
            std::span<const std::uint8_t> payload,
            std::span<const std::uint8_t> tag
    );

    std::uint32_t witness_reconcile_claim(
            std::string_view detector_key,
            std::int64_t epoch_id,
            std::uint8_t claimed_packed_verdict
    );

    bool witness_compute_seal_short_tag(
            std::int64_t epoch_id,
            std::int32_t state_code,
            std::int32_t mismatch_count,
            std::uint32_t *out_short_tag
    );

    std::string witness_seal_export_envelope(
            std::span<const std::uint8_t> report_utf8,
            std::int64_t epoch_id,
            std::int32_t state_code,
            std::int32_t mismatch_count
    );

}  // namespace duckdetector::common

#endif  // DUCKDETECTOR_COMMON_WITNESS_LEDGER_H
