// SPDX-License-Identifier: Apache-2.0
#include "common/self_art_method_integrity.h"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>

using namespace duckdetector::common;

namespace {

    struct FakeArtMethod40 {
        std::uint32_t declaring_class = 0x11223344U;
        std::uint32_t access_flags = 0U;
        std::uint32_t dex_method_index = 7U;
        std::uint16_t method_index = 3U;
        std::uint16_t hotness_count = 0U;
        std::uintptr_t data = 0U;
        std::uintptr_t entry_point = 0U;
    };

    static_assert(sizeof(FakeArtMethod40) >= kMinArtMethodStride);
    static_assert(sizeof(FakeArtMethod40) <= kMaxArtMethodStride);

    constexpr std::uintptr_t kLibArtTrampoline = 0x70001000ULL;
    constexpr std::uintptr_t kValidJitCache = 0x70002000ULL;
    constexpr std::uintptr_t kAppOdexCode = 0x70003000ULL;
    constexpr std::uintptr_t kSelfSoFnA = 0x71001000ULL;
    constexpr std::uintptr_t kSelfSoFnB = 0x71002000ULL;
    constexpr std::uintptr_t kSelfSoOther = 0x71003000ULL;
    constexpr std::uintptr_t kGenericJniTrampoline = 0x72001000ULL;
    constexpr std::uintptr_t kLsplantHook = 0x73001000ULL;
    constexpr std::uintptr_t kMemfdExec = 0x74001000ULL;
    constexpr std::uintptr_t kUnnamedExec = 0x75001000ULL;

    AddressClassifier make_test_classifier() {
        return [](const std::uintptr_t addr) -> CodeAddressInfo {
            switch (addr) {
                case kLibArtTrampoline:
                    return classify_mapping_and_symbol(
                            "/apex/com.android.art/lib64/libart.so",
                            "art_quick_to_interpreter_bridge", true, false);
                case kValidJitCache:
                    return classify_mapping_and_symbol(
                            "[anon:dalvik-jit-code-cache]", "", true, false);
                case kAppOdexCode:
                    return classify_mapping_and_symbol(
                            "/data/app/com.eltavine.duckdetector/oat/arm64/base.odex",
                            "", true, false);
                case kSelfSoFnA:
                case kSelfSoFnB:
                case kSelfSoOther:
                    return classify_mapping_and_symbol(
                            "/data/app/com.eltavine.duckdetector/lib/arm64/libduckdetector.so",
                            "Java_duck_fn", true, true);
                case kGenericJniTrampoline:
                    return classify_mapping_and_symbol(
                            "/apex/com.android.art/lib64/libart.so",
                            "art_quick_generic_jni_trampoline", true, false);
                case kLsplantHook:
                    return classify_mapping_and_symbol(
                            "/data/adb/lspd/liblsplant.so", "", true, false);
                case kMemfdExec:
                    return classify_mapping_and_symbol(
                            "/memfd:jit-zygote-fake (deleted)", "", true, false);
                case kUnnamedExec:
                    return classify_mapping_and_symbol("", "", true, false);
                default:
                    return classify_mapping_and_symbol("", "", false, false);
            }
        };
    }

    void test_stride_bounds() {
        assert(infer_art_method_stride({}) == 0U);
        assert(infer_art_method_stride({0x1000U}) == 0U);
        assert(infer_art_method_stride({0x1000U, 0x1000U}) == 0U);
        assert(infer_art_method_stride({0x1000U, 0x1010U}) == 0U);  // 16 < 24
        assert(infer_art_method_stride({0x1000U, 0x1050U}) == 0U);  // 80 > 64
        if constexpr (sizeof(void *) == 8U) {
            assert(infer_art_method_stride({0x1000U, 0x101CU}) == 0U);  // 28 not 8-byte aligned
        }
        assert(infer_art_method_stride({0x1000U, 0x1020U, 0x1060U, 0x1040U}) == 32U);
        assert(infer_art_method_stride({0x2000U, 0x2028U, 0x2050U}) == 40U);
        assert(infer_art_method_stride({0x3000U, 0x3040U}) == 64U);
    }

    void test_layout_inference_and_tracks() {
        const auto classifier = make_test_classifier();

        FakeArtMethod40 norm_a{};
        norm_a.access_flags = kAccPublic | kAccStatic;
        norm_a.data = 0U;
        norm_a.entry_point = kLibArtTrampoline;

        FakeArtMethod40 norm_b = norm_a;
        norm_b.dex_method_index = 8U;

        FakeArtMethod40 nat_a = norm_a;
        nat_a.access_flags = kAccPublic | kAccStatic | kAccNative;
        nat_a.data = kSelfSoFnA;
        nat_a.entry_point = kLibArtTrampoline;

        FakeArtMethod40 nat_b = norm_b;
        nat_b.access_flags = kAccPublic | kAccStatic | kAccNative;
        nat_b.data = kSelfSoFnB;
        nat_b.entry_point = kLibArtTrampoline;

        const ArtMethodLayout layout = infer_art_method_layout_from_memory(
                reinterpret_cast<const std::uint8_t *>(&norm_a),
                reinterpret_cast<const std::uint8_t *>(&norm_b),
                reinterpret_cast<const std::uint8_t *>(&nat_a),
                reinterpret_cast<const std::uint8_t *>(&nat_b),
                sizeof(FakeArtMethod40),
                kSelfSoFnA,
                kSelfSoFnB,
                classifier);
        assert(layout.is_supported());
        assert(layout.stride == sizeof(FakeArtMethod40));
        assert(layout.access_flags_offset == offsetof(FakeArtMethod40, access_flags));
        assert(layout.data_offset == offsetof(FakeArtMethod40, data));
        assert(layout.entry_point_offset == offsetof(FakeArtMethod40, entry_point));

        // Out-of-bounds stride downgrades safely.
        const auto bad_stride = infer_art_method_layout_from_memory(
                reinterpret_cast<const std::uint8_t *>(&norm_a),
                reinterpret_cast<const std::uint8_t *>(&norm_b),
                reinterpret_cast<const std::uint8_t *>(&nat_a),
                reinterpret_cast<const std::uint8_t *>(&nat_b),
                16U, kSelfSoFnA, kSelfSoFnB, classifier);
        assert(bad_stride.status == LayoutStatus::kUnsupportedStride);

        // Track A: valid exact address and own .so fallback pass.
        assert(!verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&nat_a), kSelfSoFnA, classifier)
                        .is_high_confidence_tampered());
        assert(!verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&nat_a), 0U, classifier)
                        .is_high_confidence_tampered());

        // Track A: redirected to JIT cache or LSPlant hook triggers tamper.
        FakeArtMethod40 hooked_jni = nat_a;
        hooked_jni.data = kValidJitCache;
        const auto jit_redirect = verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_jni), kSelfSoFnA, classifier);
        assert((jit_redirect.high_confidence_flags & kIntegrityFlagNativeJniRedirect) != 0U);

        hooked_jni.data = kLsplantHook;
        const auto lib_redirect = verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_jni), kSelfSoFnA, classifier);
        assert((lib_redirect.high_confidence_flags & kIntegrityFlagNativeJniRedirect) != 0U);
        assert((lib_redirect.high_confidence_flags & kIntegrityFlagHookLibraryTarget) != 0U);

        // Track B: clean JIT and AOT methods have zero false positives.
        FakeArtMethod40 clean_jit = norm_a;
        clean_jit.entry_point = kValidJitCache;
        assert(!verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&clean_jit),
                clean_jit.declaring_class, true, classifier)
                        .is_high_confidence_tampered());

        FakeArtMethod40 clean_aot = norm_a;
        clean_aot.entry_point = kAppOdexCode;
        assert(!verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&clean_aot),
                clean_aot.declaring_class, true, classifier)
                        .is_high_confidence_tampered());

        // Track B: isolated weak signal (kAccCompileDontBother) must not trigger alone.
        FakeArtMethod40 deopt_method = norm_a;
        deopt_method.access_flags |= kAccCompileDontBother;
        const auto deopt_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&deopt_method),
                deopt_method.declaring_class, true, classifier);
        assert(!deopt_res.is_high_confidence_tampered());
        assert(deopt_res.weak_signal_score == 1);
        assert(finalize_audit_flags(deopt_res.high_confidence_flags, deopt_res.weak_signal_score) ==
               kIntegrityFlagNone);

        // Track B: unexpected kAccNative + generic JNI trampoline + memfd/unnamed exec.
        FakeArtMethod40 hooked_managed = norm_a;
        hooked_managed.access_flags |= kAccNative;
        hooked_managed.entry_point = kGenericJniTrampoline;
        hooked_managed.data = kMemfdExec;
        const auto hooked_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_managed),
                hooked_managed.declaring_class, true, classifier);
        assert((hooked_res.high_confidence_flags & kIntegrityFlagUnexpectedNative) != 0U);
        assert((hooked_res.high_confidence_flags & kIntegrityFlagGenericJniTrampoline) != 0U);
        assert((hooked_res.high_confidence_flags & kIntegrityFlagSuspiciousExecMapping) != 0U);

        FakeArtMethod40 anon_exec = norm_a;
        anon_exec.entry_point = kUnnamedExec;
        const auto anon_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&anon_exec),
                0U, false, classifier);
        assert((anon_res.high_confidence_flags & kIntegrityFlagSuspiciousExecMapping) != 0U);
    }

}  // namespace

int main() {
    test_stride_bounds();
    test_layout_inference_and_tracks();
    return 0;
}
