// SPDX-License-Identifier: Apache-2.0
#include "common/self_art_method_integrity.h"

#include <cassert>
#include <cstdint>
#include <optional>

namespace duckdetector::common {
    namespace {

        struct FakeArtMethod {
            std::uint32_t declaring_class = 0x11223344U;
            std::uint32_t access_flags = 0U;
            std::uint32_t dex_method_index = 7U;
            std::uint16_t method_index = 3U;
            std::uint16_t hotness_count = 0U;
            std::uintptr_t data = 0U;
            std::uintptr_t entry_point = 0U;
        };

        constexpr std::uintptr_t kLibArtTrampoline = 0x70001000ULL;
        constexpr std::uintptr_t kJitAddr = 0x70002000ULL;
        constexpr std::uintptr_t kSelfSoFnA = 0x71001000ULL;
        constexpr std::uintptr_t kSelfSoFnB = 0x71002000ULL;
        constexpr std::uintptr_t kLsplantHook = 0x73001000ULL;
        constexpr std::uintptr_t kCustomExec = 0x74001000ULL;

        CodeAddressInfo jit_rx() {
            return classify_mapping_and_symbol("[anon:dalvik-jit-code-cache]", "", true, false, false);
        }

        CodeAddressInfo jit_rwx() {
            return classify_mapping_and_symbol("[anon:dalvik-jit-code-cache]", "", true, false, true);
        }

        ArtMethodLayout make_layout(const AddressClassifier &classifier) {
            FakeArtMethod norm_a{};
            norm_a.access_flags = kAccPublic | kAccStatic;
            norm_a.entry_point = kLibArtTrampoline;
            FakeArtMethod norm_b = norm_a;
            norm_b.dex_method_index = 8U;
            FakeArtMethod nat_a = norm_a;
            nat_a.access_flags = kAccPublic | kAccStatic | kAccNative;
            nat_a.data = kSelfSoFnA;
            FakeArtMethod nat_b = norm_b;
            nat_b.access_flags = kAccPublic | kAccStatic | kAccNative;
            nat_b.data = kSelfSoFnB;
            const auto layout = infer_art_method_layout_from_memory(
                    reinterpret_cast<const std::uint8_t *>(&norm_a),
                    reinterpret_cast<const std::uint8_t *>(&norm_b),
                    reinterpret_cast<const std::uint8_t *>(&nat_a),
                    reinterpret_cast<const std::uint8_t *>(&nat_b),
                    sizeof(FakeArtMethod), kSelfSoFnA, kSelfSoFnB, classifier);
            assert(layout.is_supported());
            return layout;
        }

        const std::uint8_t *bytes(const FakeArtMethod &m) {
            return reinterpret_cast<const std::uint8_t *>(&m);
        }

    }  // namespace

    void run_jit_rwx_regression_tests() {
        const AddressClassifier rwx_classifier = [](std::uintptr_t addr) -> CodeAddressInfo {
            switch (addr) {
                case kLibArtTrampoline:
                    return classify_mapping_and_symbol("/apex/com.android.art/lib64/libart.so", "", true, false);
                case kSelfSoFnA:
                case kSelfSoFnB:
                    return classify_mapping_and_symbol("/data/app/libduckdetector.so", "Java_duck_fn", true, true);
                case kJitAddr:
                    return jit_rwx();
                case kCustomExec:
                    return classify_mapping_and_symbol("[anon:custom-exec]", "", true, false, true);
                default:
                    return {};
            }
        };
        const auto layout = make_layout(rwx_classifier);

        // Single-sample RX -> RWX -> RX states on [anon:dalvik-jit-code-cache]: 0 -> 0x820 -> 0.
        assert(resolve_target_anomaly_flags(kJitAddr, jit_rx(), true) == 0U);
        const auto single_rwx = resolve_target_anomaly_flags(kJitAddr, jit_rwx(), true);
        assert(single_rwx == (kIntegrityFlagWritableExecMapping | kIntegrityFlagSuspiciousExecMapping));
        assert(single_rwx == 0x820U);

        // Transient single-view JIT update (fresh sample returns RX JIT cache) clears 0x820.
        const WritableExecResampler transient_rx = [](bool, std::uintptr_t addr) {
            return FreshTargetSample{addr, jit_rx(), jit_rx()};
        };
        CodeAddressInfo resolved{};
        assert(resolve_target_anomaly_flags(kJitAddr, jit_rwx(), true, transient_rx, &resolved) == 0U);
        assert(resolved.in_valid_jit_cache && !resolved.is_writable_exec);

        // Persistent RWX stays flagged as 0x820 even with a JIT cache name.
        const WritableExecResampler persistent_rwx = [](bool, std::uintptr_t addr) {
            return FreshTargetSample{addr, jit_rwx(), jit_rwx()};
        };
        assert(resolve_target_anomaly_flags(kJitAddr, jit_rwx(), true, persistent_rwx) == 0x820U);

        // Non-JIT RWX -> RX mapping is never waived by a re-sample.
        const auto custom_rwx = classify_mapping_and_symbol("[anon:custom-exec]", "", true, false, true);
        const auto custom_rx = classify_mapping_and_symbol("[anon:custom-exec]", "", true, false, false);
        assert(resolve_target_anomaly_flags(
                       kCustomExec, custom_rwx, true,
                       [&](bool, std::uintptr_t addr) { return FreshTargetSample{addr, custom_rx, custom_rx}; }) == 0x820U);

        // Spoofed JIT transition redirecting the fresh target into a hook library still flags it.
        const auto hook_info = classify_mapping_and_symbol("/data/adb/lspd/liblsplant.so", "", true, false);
        const auto redirected = resolve_target_anomaly_flags(
                kJitAddr, jit_rwx(), true,
                [&](bool, std::uintptr_t) { return FreshTargetSample{kLsplantHook, hook_info, jit_rx()}; });
        assert((redirected & kIntegrityFlagHookLibraryTarget) != 0U);

        // Failed fresh re-sample fails closed (keeps 0x820 and sets partial).
        bool resample_partial = false;
        const auto failed = resolve_target_anomaly_flags(
                kJitAddr, jit_rwx(), true,
                [](bool, std::uintptr_t) -> std::optional<FreshTargetSample> { return std::nullopt; },
                nullptr, &resample_partial);
        assert(failed == 0x820U && resample_partial);

        // Managed method: transient RWX clears 0x820 but still catches JIT compiler contradiction.
        FakeArtMethod m{};
        m.access_flags = kAccPublic | kAccStatic | kAccCompileDontBother;
        m.entry_point = kJitAddr;
        const auto contradiction = verify_managed_method(layout, bytes(m), rwx_classifier, 34, transient_rx);
        assert((contradiction.observations & kIntegrityFlagJitCompilerContradiction) != 0U);
        assert((contradiction.observations & kIntegrityFlagWritableExecMapping) == 0U);

        // Track A and framework native: transient RWX clears, persistent RWX remains flagged.
        FakeArtMethod nat{};
        nat.access_flags = kAccPublic | kAccStatic | kAccNative;
        nat.data = kSelfSoFnA;
        nat.entry_point = kJitAddr;
        assert(!verify_native_jni_method(layout, bytes(nat), kSelfSoFnA, rwx_classifier, false, transient_rx)
                        .has_observations());
        assert((verify_native_jni_method(layout, bytes(nat), kSelfSoFnA, rwx_classifier, false, persistent_rwx)
                        .observations & kIntegrityFlagWritableExecMapping) != 0U);
        assert(!verify_framework_native_method(layout, bytes(nat), rwx_classifier, transient_rx)
                        .has_observations());
        assert((verify_framework_native_method(layout, bytes(nat), rwx_classifier, persistent_rwx)
                        .observations & kIntegrityFlagWritableExecMapping) != 0U);
    }

}  // namespace duckdetector::common
