// SPDX-License-Identifier: Apache-2.0
#include "common/self_art_method_integrity.h"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <vector>

using namespace duckdetector::common;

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

    static_assert(sizeof(FakeArtMethod) >= kMinArtMethodStride);
    static_assert(sizeof(FakeArtMethod) <= kMaxArtMethodStride);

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
    constexpr std::uintptr_t kJitMemfd = 0x76001000ULL;
    constexpr std::uintptr_t kNonExec = 0x77001000ULL;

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
                case kJitMemfd:
                    return classify_mapping_and_symbol("/memfd:jit-cache (deleted)", "", true, false);
                case kNonExec:
                    return classify_mapping_and_symbol("/memfd:metadata", "", false, false);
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
        assert(infer_art_method_stride({0x2000U, 0x2028U, 0x2050U, 0x2078U}) == 40U);
        assert(infer_art_method_stride({0x3000U, 0x3040U, 0x3080U, 0x30C0U}) == 64U);
        assert(infer_art_method_stride({0U, 0x1020U, 0x1040U, 0x1060U}) == 0U);
        assert(infer_art_method_stride({1U, 33U, 65U, 97U}) == 0U);
        assert(infer_art_method_stride({0x1000U, 0x1020U, 0x1020U, 0x1040U}) == 0U);
        assert(infer_art_method_stride({0x1000U, 0x1020U, 0x1040U, 0x1080U}) == 0U);
    }

    void test_mapping_snapshot() {
        const std::string path = "/data/" + std::string(1500, 'a') + " name (deleted)";
        std::istringstream maps("1000-2000 rw-p 0000 00:00 0 \n"
                                "2000-3000 r-xs 1000 0a:ff 12   " + path + "\n"
                                "4000-5000 --xp 0000 00:00 0 \n");
        const auto ranges = read_art_code_mappings(maps);
        assert(ranges.size() == 2 && ranges[0].path == path);
        assert(ranges[1].start == 0x4000 && ranges[1].end == 0x5000 && ranges[1].path.empty());
        for (auto invalid : {"malformed\n", "2000-3000 r-xp 0000 00:00 0 ",
                             "2000-3000 ??xp 0000 00:00 0 \n",
                             "1fff-3000 r-xp 0000 00:00 0 \n",
                             "2000-99999999999999999 r-xp 0000 00:00 0 \n",
                             "3000-2000 r-xp 0000 00:00 0 \n"}) {
            std::istringstream input(std::string("1000-2000 r-xp 0000 00:00 0 \n") + invalid);
            assert(read_art_code_mappings(input).empty());
        }
    }

    void test_runtime_mapping_names() {
        for (const auto name : {"/memfd:jit-cache (deleted)", "/memfd:jit-zygote-cache",
                                "/memfd:/jit-cache (deleted)", "[anon:dalvik-zygote-jit-code-cache]"}) {
            assert(classify_mapping_and_symbol(name, "", true, false).in_valid_jit_cache);
        }
        for (const auto name : {"/memfd:jit-cache-extra", "[anon:other-jit-cache]", "/data/jit-cache"}) {
            assert(!classify_mapping_and_symbol(name, "", true, false).in_valid_jit_cache);
        }
        assert(!classify_mapping_and_symbol("/data/libpine.so.bak", "", true, false).in_known_hook_library);
        assert(!classify_mapping_and_symbol("/data/libpine.so/app.odex", "", true, false).in_known_hook_library);
        assert(classify_mapping_and_symbol("/lib/libpine.so (deleted)", "", true, false).in_known_hook_library);
    }

    void test_layout_inference_and_tracks() {
        const auto classifier = make_test_classifier();

        FakeArtMethod norm_a{};
        norm_a.access_flags = kAccPublic | kAccStatic;
        norm_a.data = 0U;
        norm_a.entry_point = kLibArtTrampoline;

        FakeArtMethod norm_b = norm_a;
        norm_b.dex_method_index = 8U;

        FakeArtMethod nat_a = norm_a;
        nat_a.access_flags = kAccPublic | kAccStatic | kAccNative;
        nat_a.data = kSelfSoFnA;
        nat_a.entry_point = kLibArtTrampoline;

        FakeArtMethod nat_b = norm_b;
        nat_b.access_flags = kAccPublic | kAccStatic | kAccNative;
        nat_b.data = kSelfSoFnB;
        nat_b.entry_point = kLibArtTrampoline;

        const ArtMethodLayout layout = infer_art_method_layout_from_memory(
                reinterpret_cast<const std::uint8_t *>(&norm_a),
                reinterpret_cast<const std::uint8_t *>(&norm_b),
                reinterpret_cast<const std::uint8_t *>(&nat_a),
                reinterpret_cast<const std::uint8_t *>(&nat_b),
                sizeof(FakeArtMethod),
                kSelfSoFnA,
                kSelfSoFnB,
                classifier);
        assert(layout.is_supported());
        assert(layout.stride == sizeof(FakeArtMethod));
        assert(layout.access_flags_offset == offsetof(FakeArtMethod, access_flags));
        assert(layout.data_offset == offsetof(FakeArtMethod, data));
        assert(layout.entry_point_offset == offsetof(FakeArtMethod, entry_point));
        auto invalid_b = norm_b;
        invalid_b.entry_point = 0;
        const auto incomplete = infer_art_method_layout_from_memory(
                reinterpret_cast<const std::uint8_t *>(&norm_a),
                reinterpret_cast<const std::uint8_t *>(&invalid_b),
                reinterpret_cast<const std::uint8_t *>(&nat_a),
                reinterpret_cast<const std::uint8_t *>(&nat_b),
                sizeof(norm_a), kSelfSoFnA, kSelfSoFnB, classifier);
        assert(!incomplete.is_supported());

        auto invalid_layout = layout;
        invalid_layout.access_flags_offset = SIZE_MAX;
        assert(!invalid_layout.is_supported());
        assert(verify_managed_method(invalid_layout, reinterpret_cast<const std::uint8_t *>(&norm_a),
                                     0U, false, classifier).partial);
        invalid_layout = layout;
        invalid_layout.data_offset = layout.entry_point_offset;
        assert(!invalid_layout.is_supported());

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
                        .has_observations());
        assert(!verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&nat_a), 0U, classifier)
                        .has_observations());

        // Track A: redirected to JIT cache or LSPlant hook triggers tamper.
        FakeArtMethod hooked_jni = nat_a;
        hooked_jni.data = kValidJitCache;
        const auto jit_redirect = verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_jni), kSelfSoFnA, classifier);
        assert((jit_redirect.observations & kIntegrityFlagNativeJniRedirect) != 0U);

        hooked_jni.data = kLsplantHook;
        const auto lib_redirect = verify_native_jni_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_jni), kSelfSoFnA, classifier);
        assert((lib_redirect.observations & kIntegrityFlagNativeJniRedirect) != 0U);
        assert((lib_redirect.observations & kIntegrityFlagHookLibraryTarget) != 0U);

        // Track B: clean JIT and AOT methods have zero false positives.
        FakeArtMethod clean_jit = norm_a;
        clean_jit.entry_point = kValidJitCache;
        assert(!verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&clean_jit),
                clean_jit.declaring_class, true, classifier)
                        .has_observations());

        FakeArtMethod clean_aot = norm_a;
        clean_aot.entry_point = kAppOdexCode;
        assert(!verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&clean_aot),
                clean_aot.declaring_class, true, classifier)
                        .has_observations());

        // Track B: isolated weak signal (kAccCompileDontBother) must not trigger alone.
        FakeArtMethod deopt_method = norm_a;
        deopt_method.access_flags |= kAccCompileDontBother;
        const auto deopt_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&deopt_method),
                deopt_method.declaring_class, true, classifier);
        assert(!deopt_res.has_observations());
        assert(deopt_res.weak_signal_score == 1);
        assert(finalize_audit_flags(deopt_res.observations, deopt_res.weak_signal_score) ==
               kIntegrityFlagNone);
        assert(finalize_audit_flags(kIntegrityFlagNone, 12) == kIntegrityFlagNone);
        assert(finalize_audit_flags(kIntegrityFlagPartial, 12) == kIntegrityFlagPartial);

        for (auto alias : {kAccIntrinsic, 0x00200000U, 0x00800000U}) {
            auto method = deopt_method;
            method.access_flags |= alias;
            const auto result = verify_managed_method(layout,
                    reinterpret_cast<const std::uint8_t *>(&method), 0U, false, classifier);
            assert(result.weak_signal_score == 0);
        }
        assert(finalize_audit_flags(kIntegrityFlagUnexpectedNative, 2) ==
               (kIntegrityFlagUnexpectedNative | kIntegrityFlagWeakSignalCombo));

        // A managed method's data slot can contain ordinary metadata, not dispatch code.
        auto managed = norm_a;
        managed.entry_point = kJitMemfd;
        for (const auto data : {kNonExec, kMemfdExec, kLsplantHook}) {
            managed.data = data;
            assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&managed),
                                         0U, false, classifier).observations == 0U);
        }
        for (const auto entry : {std::uintptr_t{0}, kNonExec}) {
            managed.entry_point = entry;
            const auto result = verify_managed_method(layout,
                    reinterpret_cast<const std::uint8_t *>(&managed), 0U, false, classifier);
            assert(result.observations == 0U && result.partial);
        }

        // Track B: unexpected kAccNative + generic JNI trampoline + memfd/unnamed exec.
        FakeArtMethod hooked_managed = norm_a;
        hooked_managed.access_flags |= kAccNative;
        hooked_managed.entry_point = kGenericJniTrampoline;
        hooked_managed.data = kMemfdExec;
        const auto hooked_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_managed),
                hooked_managed.declaring_class, true, classifier);
        assert((hooked_res.observations & kIntegrityFlagUnexpectedNative) != 0U);
        assert((hooked_res.observations & kIntegrityFlagGenericJniTrampoline) != 0U);
        assert((hooked_res.observations & kIntegrityFlagSuspiciousExecMapping) != 0U);

        FakeArtMethod anon_exec = norm_a;
        anon_exec.entry_point = kUnnamedExec;
        const auto anon_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&anon_exec),
                0U, false, classifier);
        assert((anon_res.observations & kIntegrityFlagSuspiciousExecMapping) != 0U);
    }

}  // namespace

int main() {
    test_stride_bounds();
    test_mapping_snapshot();
    test_runtime_mapping_names();
    test_layout_inference_and_tracks();
    return 0;
}
