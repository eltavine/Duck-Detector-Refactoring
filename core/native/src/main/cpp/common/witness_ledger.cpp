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

#include "common/witness_ledger.h"

#include <algorithm>
#include <sstream>
#include <vector>

namespace duckdetector::common {
    namespace {

        constexpr std::size_t kMaxKeyLength = 64U;

        void append_be32(std::vector<std::uint8_t> &out, const std::uint32_t value) {
            out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
            out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
            out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
            out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
        }

        void append_be64(std::vector<std::uint8_t> &out, const std::uint64_t value) {
            append_be32(out, static_cast<std::uint32_t>((value >> 32U) & 0xFFFFFFFFU));
            append_be32(out, static_cast<std::uint32_t>(value & 0xFFFFFFFFU));
        }

        void append_str(std::vector<std::uint8_t> &out, const std::string_view text) {
            out.insert(out.end(),
                       reinterpret_cast<const std::uint8_t *>(text.data()),
                       reinterpret_cast<const std::uint8_t *>(text.data() + text.size()));
        }

        std::string to_hex_lower(std::span<const std::uint8_t> bytes) {
            constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(bytes.size() * 2U);
            for (const std::uint8_t b: bytes) {
                out.push_back(kHex[(b >> 4U) & 0x0FU]);
                out.push_back(kHex[b & 0x0FU]);
            }
            return out;
        }

        std::string hex_be64(const std::uint64_t value) {
            std::array<std::uint8_t, 8U> buf{};
            for (std::size_t i = 0U; i < 8U; ++i) {
                buf[i] = static_cast<std::uint8_t>((value >> (56U - (i * 8U))) & 0xFFU);
            }
            return to_hex_lower(buf);
        }

        std::string hex_be32(const std::uint32_t value) {
            const std::array<std::uint8_t, 4U> buf = {
                    static_cast<std::uint8_t>((value >> 24U) & 0xFFU),
                    static_cast<std::uint8_t>((value >> 16U) & 0xFFU),
                    static_cast<std::uint8_t>((value >> 8U) & 0xFFU),
                    static_cast<std::uint8_t>(value & 0xFFU),
            };
            return to_hex_lower(buf);
        }

        std::uint8_t clamp_severity(const std::uint8_t severity) {
            return severity <= kWitnessSeverityDanger ? severity : kWitnessSeverityUnspecified;
        }

    }  // namespace

    void WitnessLedger::init_for_test(
            const std::array<std::uint8_t, kWitnessKeySize> &key, std::uint64_t session_id) {
        std::lock_guard lock(mutex_);
        session_key_ = key;
        session_id_ = session_id;
        init_attempted_ = true;
        initialized_ = true;
        current_epoch_ = 0;
        self_text_tampered_ = false;
        records_.clear();
        preload_latches_.clear();
    }

    bool WitnessLedger::ensure_initialized_locked() {
        if (init_attempted_) return initialized_;
        init_attempted_ = true;
        std::array<std::uint8_t, 8U> id_bytes{};
        if (!fill_csprng_bytes(session_key_) || !fill_csprng_bytes(id_bytes)) {
            session_key_.fill(0U);
            session_id_ = 0U;
            initialized_ = false;
            return false;
        }
        std::uint64_t id = 0U;
        for (const std::uint8_t b: id_bytes) id = (id << 8U) | b;
        session_id_ = id == 0U ? 1U : id;
        initialized_ = true;
        return true;
    }

    void WitnessLedger::upsert_high_water(
            std::map<std::string, Entry, std::less<>> &table, std::string_view detector_key,
            std::int64_t epoch_id, std::uint8_t severity_floor, std::uint32_t flags) {
        if (detector_key.empty() || detector_key.size() > kMaxKeyLength) return;
        const std::uint8_t clamped = clamp_severity(severity_floor);
        if (const auto it = table.find(detector_key); it != table.end()) {
            it->second.epoch_id = epoch_id;
            it->second.severity_floor = std::max(it->second.severity_floor, clamped);
            it->second.flags |= flags;
            return;
        }
        if (table.size() < kWitnessMaxEntries) {
            table.emplace(std::string(detector_key), Entry{epoch_id, clamped, flags});
        }
    }

    void WitnessLedger::begin_epoch(std::int64_t epoch_id) {
        std::lock_guard lock(mutex_);
        (void) ensure_initialized_locked();
        if (epoch_id == current_epoch_) return;
        current_epoch_ = epoch_id;
        records_.clear();
    }

    std::uint64_t WitnessLedger::session_id() {
        std::lock_guard lock(mutex_);
        return ensure_initialized_locked() ? session_id_ : 0U;
    }

    void WitnessLedger::record(std::string_view detector_key, std::uint8_t severity_floor,
                               std::uint32_t flags) {
        std::lock_guard lock(mutex_);
        (void) ensure_initialized_locked();
        upsert_high_water(records_, detector_key, current_epoch_, severity_floor, flags);
    }

    void WitnessLedger::latch_preload(std::string_view detector_key, std::uint8_t severity_floor,
                                      std::uint32_t flags) {
        std::lock_guard lock(mutex_);
        (void) ensure_initialized_locked();
        upsert_high_water(preload_latches_, detector_key, 0, severity_floor, flags);
    }

    void WitnessLedger::record_self_text_status(bool tampered) {
        if (!tampered) return;
        std::lock_guard lock(mutex_);
        self_text_tampered_ = true;
    }

    bool WitnessLedger::sign_claim(std::span<const std::uint8_t> payload,
                                   std::array<std::uint8_t, kSha256DigestSize> *out_tag) {
        if (out_tag == nullptr) return false;
        std::lock_guard lock(mutex_);
        if (!ensure_initialized_locked()) return false;
        constexpr std::string_view kDomain = "DUCK_CLAIM_V1";
        std::vector<std::uint8_t> domain_msg;
        domain_msg.reserve(kDomain.size() + 1U + payload.size());
        append_str(domain_msg, kDomain);
        domain_msg.push_back(0U);
        domain_msg.insert(domain_msg.end(), payload.begin(), payload.end());
        *out_tag = hmac_sha256(session_key_, domain_msg);
        return true;
    }

    int WitnessLedger::verify_claim(std::span<const std::uint8_t> payload,
                                    std::span<const std::uint8_t> tag) {
        std::array<std::uint8_t, kSha256DigestSize> expected{};
        if (!sign_claim(payload, &expected)) return kWitnessVerifyUnavailable;
        return constant_time_equal(expected, tag) ? kWitnessVerifyOk : kWitnessVerifyMismatch;
    }

    std::uint32_t WitnessLedger::reconcile_claim(std::string_view detector_key,
                                                 std::int64_t epoch_id,
                                                 std::uint8_t claimed_packed_verdict) {
        std::lock_guard lock(mutex_);
        std::uint32_t flags = kReconcileOk;
        if (!ensure_initialized_locked()) flags |= kReconcileUnavailable;
        if (self_text_tampered_) flags |= kReconcileSelfTextTampered;
        std::uint8_t floor = kWitnessSeverityUnspecified;
        if (const auto preload = preload_latches_.find(detector_key); preload != preload_latches_.end()) {
            floor = std::max(floor, preload->second.severity_floor);
        }
        if (const auto rec = records_.find(detector_key);
                rec != records_.end() && (rec->second.epoch_id == epoch_id || epoch_id == current_epoch_)) {
            floor = std::max(floor, rec->second.severity_floor);
        }
        if (floor >= kWitnessSeverityWarning && clamp_severity(claimed_packed_verdict) < floor) {
            flags |= kReconcileDowngraded;
        }
        return flags;
    }

    std::uint32_t WitnessLedger::compute_seal_short_tag_locked(
            std::int64_t epoch_id, std::int32_t state_code, std::int32_t mismatch_count) const {
        constexpr std::string_view kDomain = "DUCK_SEAL_V1";
        std::vector<std::uint8_t> msg;
        msg.reserve(kDomain.size() + 1U + 16U);
        append_str(msg, kDomain);
        msg.push_back(0U);
        append_be64(msg, static_cast<std::uint64_t>(epoch_id));
        append_be32(msg, static_cast<std::uint32_t>(state_code & 0xFF));
        append_be32(msg, static_cast<std::uint32_t>(mismatch_count));
        const auto mac = hmac_sha256(session_key_, msg);
        return (static_cast<std::uint32_t>(mac[0]) << 24U) |
               (static_cast<std::uint32_t>(mac[1]) << 16U) |
               (static_cast<std::uint32_t>(mac[2]) << 8U) |
               static_cast<std::uint32_t>(mac[3]);
    }

    bool WitnessLedger::compute_seal_short_tag(std::int64_t epoch_id, std::int32_t state_code,
                                               std::int32_t mismatch_count,
                                               std::uint32_t *out_short_tag) {
        if (out_short_tag == nullptr) return false;
        std::lock_guard lock(mutex_);
        if (!ensure_initialized_locked()) return false;
        *out_short_tag = compute_seal_short_tag_locked(epoch_id, state_code, mismatch_count);
        return true;
    }

    std::string WitnessLedger::seal_export_envelope(
            std::span<const std::uint8_t> report_utf8, std::int64_t epoch_id,
            std::int32_t state_code, std::int32_t mismatch_count) {
        std::lock_guard lock(mutex_);
        if (!ensure_initialized_locked()) return {};
        const auto report_hash = sha256(report_utf8);
        const std::uint32_t short_tag = compute_seal_short_tag_locked(epoch_id, state_code, mismatch_count);

        std::string canonical_records;
        std::uint32_t record_count = 0U;
        auto append_entry = [&](const std::string &key, const Entry &entry, bool preload) {
            if (!canonical_records.empty()) canonical_records.push_back(',');
            canonical_records.append(key).push_back(':');
            canonical_records.append(std::to_string(entry.severity_floor));
            if (preload) canonical_records.append(":P");
            ++record_count;
        };
        for (const auto &[key, entry]: preload_latches_) append_entry(key, entry, true);
        for (const auto &[key, entry]: records_) {
            if (entry.epoch_id == epoch_id || epoch_id == current_epoch_) append_entry(key, entry, false);
        }

        constexpr std::string_view kDomain = "DUCK_EXPORT_V1";
        std::vector<std::uint8_t> mac_input;
        mac_input.reserve(kDomain.size() + 1U + 25U + report_hash.size() + 4U + canonical_records.size());
        append_str(mac_input, kDomain);
        mac_input.push_back(0U);
        append_be64(mac_input, session_id_);
        append_be64(mac_input, static_cast<std::uint64_t>(epoch_id));
        append_be32(mac_input, static_cast<std::uint32_t>(state_code));
        append_be32(mac_input, static_cast<std::uint32_t>(mismatch_count));
        mac_input.push_back(self_text_tampered_ ? 1U : 0U);
        mac_input.insert(mac_input.end(), report_hash.begin(), report_hash.end());
        append_be32(mac_input, record_count);
        append_str(mac_input, canonical_records);
        const auto mac = hmac_sha256(session_key_, mac_input);

        std::ostringstream out;
        out << "[WITNESS VERIFICATION ENVELOPE]\n"
            << "schema_version=1\n"
            << "session_id=" << hex_be64(session_id_) << '\n'
            << "epoch_id=" << epoch_id << '\n'
            << "seal_short_tag=" << hex_be32(short_tag) << '\n'
            << "state_code=" << state_code << '\n'
            << "mismatch_count=" << mismatch_count << '\n'
            << "self_text_tampered=" << (self_text_tampered_ ? '1' : '0') << '\n'
            << "report_sha256=" << to_hex_lower(report_hash) << '\n'
            << "records=" << (canonical_records.empty() ? "none" : canonical_records) << '\n'
            << "hmac_sha256=" << to_hex_lower(mac) << '\n';
        return out.str();
    }

    WitnessLedger &global_witness_ledger() {
        static WitnessLedger ledger;
        return ledger;
    }

    void witness_begin_epoch(std::int64_t epoch_id) { global_witness_ledger().begin_epoch(epoch_id); }
    std::uint64_t witness_session_id() { return global_witness_ledger().session_id(); }

    void witness_record(std::string_view detector_key, std::uint8_t severity_floor, std::uint32_t flags) {
        global_witness_ledger().record(detector_key, severity_floor, flags);
    }

    void witness_latch_preload(std::string_view detector_key, std::uint8_t severity_floor, std::uint32_t flags) {
        global_witness_ledger().latch_preload(detector_key, severity_floor, flags);
    }

    void witness_record_self_text_status(bool tampered) { global_witness_ledger().record_self_text_status(tampered); }

    bool witness_sign_claim(std::span<const std::uint8_t> payload,
                            std::array<std::uint8_t, kSha256DigestSize> *out_tag) {
        return global_witness_ledger().sign_claim(payload, out_tag);
    }

    int witness_verify_claim(std::span<const std::uint8_t> payload, std::span<const std::uint8_t> tag) {
        return global_witness_ledger().verify_claim(payload, tag);
    }

    std::uint32_t witness_reconcile_claim(std::string_view detector_key, std::int64_t epoch_id,
                                          std::uint8_t claimed_packed_verdict) {
        return global_witness_ledger().reconcile_claim(detector_key, epoch_id, claimed_packed_verdict);
    }

    bool witness_compute_seal_short_tag(std::int64_t epoch_id, std::int32_t state_code,
                                        std::int32_t mismatch_count, std::uint32_t *out_short_tag) {
        return global_witness_ledger().compute_seal_short_tag(epoch_id, state_code, mismatch_count, out_short_tag);
    }

    std::string witness_seal_export_envelope(std::span<const std::uint8_t> report_utf8, std::int64_t epoch_id,
                                             std::int32_t state_code, std::int32_t mismatch_count) {
        return global_witness_ledger().seal_export_envelope(report_utf8, epoch_id, state_code, mismatch_count);
    }

}  // namespace duckdetector::common
