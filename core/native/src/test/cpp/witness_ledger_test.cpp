// SPDX-License-Identifier: Apache-2.0
#include "common/witness_crypto.h"
#include "common/witness_ledger.h"
#include "common/witness_seal_render.h"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using namespace duckdetector::common;

namespace {

    std::vector<std::uint8_t> to_bytes(const std::string_view text) {
        return std::vector<std::uint8_t>(text.begin(), text.end());
    }

    std::string to_hex(std::span<const std::uint8_t> bytes) {
        constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2U);
        for (const std::uint8_t b: bytes) {
            out.push_back(kHex[(b >> 4U) & 0x0FU]);
            out.push_back(kHex[b & 0x0FU]);
        }
        return out;
    }

    void test_sha256_and_hmac_vectors() {
        const auto empty_hash = sha256(to_bytes(""));
        assert(to_hex(empty_hash) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

        const auto abc_hash = sha256(to_bytes("abc"));
        assert(to_hex(abc_hash) ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        // RFC 4231 Test Case 1: key = 20 bytes of 0x0b, data = "Hi There".
        std::array<std::uint8_t, 20U> key1{};
        key1.fill(0x0BU);
        const auto mac1 = hmac_sha256(key1, to_bytes("Hi There"));
        assert(to_hex(mac1) ==
               "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?".
        const auto mac2 = hmac_sha256(to_bytes("Jefe"), to_bytes("what do ya want for nothing?"));
        assert(to_hex(mac2) ==
               "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

        // RFC 4231 Test Case 6: key longer than block size (131 bytes of 0xaa).
        std::array<std::uint8_t, 131U> key6{};
        key6.fill(0xAAU);
        const auto mac6 = hmac_sha256(
                key6,
                to_bytes("Test Using Larger Than Block-Size Key - Hash Key First"));
        assert(to_hex(mac6) ==
               "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

        assert(constant_time_equal(mac1, mac1));
        assert(!constant_time_equal(mac1, mac2));
        assert(!constant_time_equal(mac1, std::span<const std::uint8_t>(mac1.data(), 31U)));
    }

    void test_csprng() {
        std::array<std::uint8_t, 32U> a{};
        std::array<std::uint8_t, 32U> b{};
        assert(fill_csprng_bytes(a));
        assert(fill_csprng_bytes(b));
        assert(a != b);
    }

    void test_ledger_reconcile_and_latches() {
        WitnessLedger ledger;
        std::array<std::uint8_t, kWitnessKeySize> key{};
        key.fill(0x42U);
        ledger.init_for_test(key, 0x0102030405060708ULL);
        assert(ledger.session_id() == 0x0102030405060708ULL);

        ledger.begin_epoch(10);
        // Unknown detector claimed clear -> OK.
        assert(ledger.reconcile_claim("det_alpha", 10, kWitnessSeverityAllClear) == kReconcileOk);

        // Record DANGER floor, ensure high-water cannot be lowered.
        ledger.record("det_alpha", kWitnessSeverityDanger);
        ledger.record("det_alpha", kWitnessSeverityAllClear);
        assert(ledger.reconcile_claim("det_alpha", 10, kWitnessSeverityDanger) == kReconcileOk);
        assert(ledger.reconcile_claim("det_alpha", 10, kWitnessSeverityWarning) == kReconcileDowngraded);
        assert(ledger.reconcile_claim("det_alpha", 10, kWitnessSeverityAllClear) == kReconcileDowngraded);
        assert(ledger.reconcile_claim("det_alpha", 10, kWitnessSeverityInfoSupport) == kReconcileDowngraded);
        assert(ledger.reconcile_claim("det_alpha", 10, kWitnessSeverityUnspecified) == kReconcileDowngraded);
        assert(ledger.reconcile_claim("det_alpha", 10, 99U) == kReconcileDowngraded);

        // Record WARNING floor: WARNING is OK, ALL_CLEAR is downgraded.
        ledger.record("det_beta", kWitnessSeverityWarning);
        assert(ledger.reconcile_claim("det_beta", 10, kWitnessSeverityWarning) == kReconcileOk);
        assert(ledger.reconcile_claim("det_beta", 10, kWitnessSeverityDanger) == kReconcileOk);
        assert(ledger.reconcile_claim("det_beta", 10, kWitnessSeverityAllClear) == kReconcileDowngraded);

        // Preload latch survives epoch rollover while per-epoch records reset.
        ledger.latch_preload("det_preload", kWitnessSeverityDanger);
        ledger.begin_epoch(11);
        assert(ledger.reconcile_claim("det_alpha", 11, kWitnessSeverityAllClear) == kReconcileOk);
        assert(ledger.reconcile_claim("det_preload", 11, kWitnessSeverityAllClear) == kReconcileDowngraded);

        // Self-text tamper latch persists permanently.
        ledger.record_self_text_status(true);
        ledger.record_self_text_status(false);
        assert((ledger.reconcile_claim("det_alpha", 11, kWitnessSeverityAllClear) &
                kReconcileSelfTextTampered) != 0U);
        assert(ledger.reconcile_claim("det_preload", 11, kWitnessSeverityAllClear) ==
               (kReconcileDowngraded | kReconcileSelfTextTampered));
    }

    void test_sign_verify_and_envelope() {
        WitnessLedger ledger;
        std::array<std::uint8_t, kWitnessKeySize> key{};
        key.fill(0x7FU);
        ledger.init_for_test(key, 0xAABBCCDDEEFF0011ULL);
        ledger.begin_epoch(7);
        ledger.record("det_one", kWitnessSeverityDanger);

        const auto payload = to_bytes("epoch=7;state=ok");
        std::array<std::uint8_t, kSha256DigestSize> tag{};
        assert(ledger.sign_claim(payload, &tag));
        assert(ledger.verify_claim(payload, tag) == kWitnessVerifyOk);

        auto tampered_tag = tag;
        tampered_tag[0] ^= 0x01U;
        assert(ledger.verify_claim(payload, tampered_tag) == kWitnessVerifyMismatch);
        assert(ledger.verify_claim(to_bytes("epoch=7;state=no"), tag) == kWitnessVerifyMismatch);
        assert(ledger.verify_claim(payload, std::span<const std::uint8_t>(tag.data(), 16U)) ==
               kWitnessVerifyMismatch);

        std::uint32_t short_tag = 0U;
        std::uint32_t dark_short_tag = 0U;
        assert(ledger.compute_seal_short_tag(7, kSealStateOk, 0, &short_tag));
        assert(ledger.compute_seal_short_tag(7, kSealStateOk | kSealThemeDarkBit, 0, &dark_short_tag));
        assert(short_tag == dark_short_tag);
        char short_hex[16];
        constexpr char kHex[] = "0123456789abcdef";
        for (int i = 0; i < 4; ++i) {
            const auto byte = static_cast<std::uint8_t>((short_tag >> ((3 - i) * 8)) & 0xFFU);
            short_hex[i * 2] = kHex[(byte >> 4) & 0x0F];
            short_hex[i * 2 + 1] = kHex[byte & 0x0F];
        }
        short_hex[8] = '\0';

        const auto report_a = to_bytes("report-body-alpha");
        const auto report_b = to_bytes("report-body-alphb");
        const std::string env_a = ledger.seal_export_envelope(report_a, 7, kSealStateOk, 0);
        const std::string env_b = ledger.seal_export_envelope(report_b, 7, kSealStateOk, 0);
        assert(env_a.find("[WITNESS VERIFICATION ENVELOPE]") == 0U);
        assert(env_a.find(std::string("seal_short_tag=") + short_hex) != std::string::npos);
        assert(env_a.find("det_one:5") != std::string::npos);
        assert(env_a != env_b);
    }

    void test_seal_renderer() {
        assert(render_witness_seal_rgba(0x12345678U, kSealStateOk, 0, 63, 32).empty());
        assert(render_witness_seal_rgba(0x12345678U, kSealStateOk, 0, 1025, 32).empty());
        assert(render_witness_seal_rgba(0x12345678U, kSealStateOk, 0, 168, 15).empty());
        assert(render_witness_seal_rgba(0x12345678U, kSealStateOk, 0, 168, 129).empty());

        const auto ok_light = render_witness_seal_rgba(0xDEADBEEFU, kSealStateOk, 0, 168, 32);
        const auto ok_dark = render_witness_seal_rgba(
                0xDEADBEEFU, kSealStateOk | kSealThemeDarkBit, 0, 168, 32);
        const auto ok_other_tag = render_witness_seal_rgba(0xCAFEBABEU, kSealStateOk, 0, 168, 32);
        const auto warn_dark = render_witness_seal_rgba(
                0xDEADBEEFU, kSealStateWarning | kSealThemeDarkBit, 0, 168, 32);
        const auto err_light = render_witness_seal_rgba(0xDEADBEEFU, kSealStateMismatch, 2, 168, 32);
        const auto err_dark = render_witness_seal_rgba(
                0xDEADBEEFU, kSealStateMismatch | kSealThemeDarkBit, 2, 260, 32);
        const auto unav_dark = render_witness_seal_rgba(
                0xDEADBEEFU, kSealStateUnavailable | kSealThemeDarkBit, 0, 168, 32);

        assert(ok_light.size() == 168U * 32U * 4U);
        assert(err_dark.size() == 260U * 32U * 4U);
        // True rounded-pill outer corner (0, 0) is fully transparent.
        assert(ok_light[3] == 0U && ok_dark[3] == 0U && err_light[3] == 0U);
        // Distinct states, themes, and tags render distinct pixel buffers.
        assert(ok_light != ok_dark);
        assert(ok_light != ok_other_tag);
        assert(ok_dark != warn_dark);
        assert(ok_dark != unav_dark);
        assert(ok_light != err_light);
        // Interior background pixel at (84, 4) matches theme surface luminance (light > dark).
        const std::size_t interior = (4U * 168U + 84U) * 4U;
        assert(ok_light[interior + 3U] == 255U && ok_dark[interior + 3U] == 255U);
        assert(ok_light[interior + 0U] > 200U && ok_dark[interior + 0U] < 60U);
        // Mismatch background pixel carries strong red channel vs green/blue.
        assert(err_light[interior + 0U] > err_light[interior + 1U]);
    }

}  // namespace

int main() {
    test_sha256_and_hmac_vectors();
    test_csprng();
    test_ledger_reconcile_and_latches();
    test_sign_verify_and_envelope();
    test_seal_renderer();
    return 0;
}
