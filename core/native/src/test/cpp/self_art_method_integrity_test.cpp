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
    constexpr std::uintptr_t kRwxSpoofedJit = 0x78001000ULL;
    constexpr std::uintptr_t kLibArtLazyStub = 0x79001000ULL;

    AddressClassifier make_test_classifier() {
        return [](const std::uintptr_t addr) -> CodeAddressInfo {
            switch (addr) {
                case kLibArtTrampoline:
                    return classify_mapping_and_symbol("/apex/com.android.art/lib64/libart.so", "art_quick_to_interpreter_bridge", true, false);
                case kValidJitCache:
                    return classify_mapping_and_symbol("[anon:dalvik-jit-code-cache]", "", true, false);
                case kAppOdexCode:
                    return classify_mapping_and_symbol("/data/app/com.eltavine.duckdetector/oat/arm64/base.odex", "", true, false);
                case kSelfSoFnA:
                case kSelfSoFnB:
                case kSelfSoOther:
                    return classify_mapping_and_symbol("/data/app/com.eltavine.duckdetector/lib/arm64/libduckdetector.so", "Java_duck_fn", true, true);
                case kGenericJniTrampoline:
                    return classify_mapping_and_symbol("/apex/com.android.art/lib64/libart.so", "art_quick_generic_jni_trampoline", true, false);
                case kLsplantHook:
                    return classify_mapping_and_symbol("/data/adb/lspd/liblsplant.so", "", true, false);
                case kMemfdExec:
                    return classify_mapping_and_symbol("/memfd:jit-zygote-fake (deleted)", "", true, false);
                case kUnnamedExec:
                    return classify_mapping_and_symbol("", "", true, false);
                case kJitMemfd:
                    return classify_mapping_and_symbol("/memfd:jit-cache (deleted)", "", true, false);
                case kNonExec:
                    return classify_mapping_and_symbol("/memfd:metadata", "", false, false);
                case kRwxSpoofedJit:
                    return classify_mapping_and_symbol("/memfd:jit-cache (deleted)", "", true, false, true);
                case kLibArtLazyStub:
                    return classify_mapping_and_symbol("/apex/com.android.art/lib64/libart.so", "", true, false, false);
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
        assert(ranges.size() == 2 && ranges[0].path == path && !ranges[0].writable);
        assert(ranges[1].start == 0x4000 && ranges[1].end == 0x5000 &&
               ranges[1].path.empty() && !ranges[1].writable);
        std::istringstream rwx_maps("5000-6000 rwxp 0000 00:00 0 /memfd:jit-cache (deleted)\n");
        const auto rwx_ranges = read_art_code_mappings(rwx_maps);
        assert(rwx_ranges.size() == 1 && rwx_ranges[0].writable);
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
                                "/memfd:/jit-cache (deleted)", "[anon:dalvik-zygote-jit-code-cache]",
                                "[anon_shmem:dalvik-jit-code-cache]",
                                "[anon_shmem:dalvik-zygote-jit-code-cache]"}) {
            assert(classify_mapping_and_symbol(name, "", true, false).in_valid_jit_cache);
        }
        for (const auto name : {"/memfd:jit-cache-extra", "[anon:other-jit-cache]",
                                "[anon_shmem:other-exec]", "/data/jit-cache"}) {
            assert(!classify_mapping_and_symbol(name, "", true, false).in_valid_jit_cache);
        }
        assert(classify_mapping_and_symbol("[anon_shmem:other-exec]", "", true, false).is_unnamed_exec);
        assert(!classify_mapping_and_symbol("/data/libpine.so.bak", "", true, false).in_known_hook_library);
        assert(!classify_mapping_and_symbol("/data/libpine.so/app.odex", "", true, false).in_known_hook_library);
        assert(classify_mapping_and_symbol("/lib/libpine.so (deleted)", "", true, false).in_known_hook_library);
        const auto spoofed_rwx = classify_mapping_and_symbol(
                "/memfd:jit-cache (deleted)", "", true, false, true);
        assert(spoofed_rwx.is_writable_exec && !spoofed_rwx.in_valid_jit_cache);
        assert(classify_mapping_and_symbol(
                "/apex/com.android.art/lib64/libart.so", "", true, false, false).in_libart);
        assert(!classify_mapping_and_symbol(
                "/apex/com.android.art/lib64/libart.so", "", true, false, true).in_libart);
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
                                     classifier).partial);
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
                layout, reinterpret_cast<const std::uint8_t *>(&clean_jit), classifier)
                        .has_observations());

        FakeArtMethod clean_aot = norm_a;
        clean_aot.entry_point = kAppOdexCode;
        assert(!verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&clean_aot), classifier)
                        .has_observations());

        // Track B: isolated weak signal (kAccCompileDontBother) must not trigger alone.
        FakeArtMethod deopt_method = norm_a;
        deopt_method.access_flags |= kAccCompileDontBother;
        const auto deopt_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&deopt_method), classifier);
        assert(!deopt_res.has_observations());
        assert(deopt_res.weak_signal_score == 1);
        assert(finalize_audit_flags(deopt_res.observations, deopt_res.weak_signal_score) ==
               kIntegrityFlagNone);
        assert(finalize_audit_flags(kIntegrityFlagNone, 12) == kIntegrityFlagNone);
        assert(finalize_audit_flags(kIntegrityFlagPartial, 12) == kIntegrityFlagPartial);

        FakeArtMethod intrinsic_method = deopt_method;
        intrinsic_method.access_flags |= kAccIntrinsic;
        assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&intrinsic_method),
                                     classifier, 35).weak_signal_score == 0);
        // API 30: 0x00200000 is kAccPreCompiled; API 31+: 0x00800000 is kAccPreCompiled while
        // 0x00200000 is kAccNterpInvokeFastPathFlag on ordinary methods.
        auto with_20 = deopt_method;
        with_20.access_flags |= kAccPreCompiledApi30;
        auto with_80 = deopt_method;
        with_80.access_flags |= kAccPreCompiledApi31Plus;
        assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&with_20),
                                     classifier, 30).weak_signal_score == 0);
        assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&with_20),
                                     classifier, 31).weak_signal_score == 1);
        assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&with_80),
                                     classifier, 31).weak_signal_score == 0);
        assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&with_20),
                                     classifier, 0).weak_signal_score == 0);
        assert(finalize_audit_flags(kIntegrityFlagUnexpectedNative, 2) ==
               (kIntegrityFlagUnexpectedNative | kIntegrityFlagWeakSignalCombo));

        // A managed method's data slot can contain ordinary metadata, not dispatch code.
        auto managed = norm_a;
        managed.entry_point = kJitMemfd;
        for (const auto data : {kNonExec, kMemfdExec, kLsplantHook}) {
            managed.data = data;
            assert(verify_managed_method(layout, reinterpret_cast<const std::uint8_t *>(&managed),
                                         classifier).observations == 0U);
        }
        for (const auto entry : {std::uintptr_t{0}, kNonExec}) {
            managed.entry_point = entry;
            const auto result = verify_managed_method(layout,
                    reinterpret_cast<const std::uint8_t *>(&managed), classifier);
            assert(result.observations == 0U && result.partial);
        }

        // Track B: unexpected kAccNative + generic JNI trampoline + memfd/unnamed exec.
        FakeArtMethod hooked_managed = norm_a;
        hooked_managed.access_flags |= kAccNative;
        hooked_managed.entry_point = kGenericJniTrampoline;
        hooked_managed.data = kMemfdExec;
        const auto hooked_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&hooked_managed), classifier);
        assert((hooked_res.observations & kIntegrityFlagUnexpectedNative) != 0U);
        assert((hooked_res.observations & kIntegrityFlagGenericJniTrampoline) != 0U);
        assert((hooked_res.observations & kIntegrityFlagSuspiciousExecMapping) != 0U);

        FakeArtMethod anon_exec = norm_a;
        anon_exec.entry_point = kUnnamedExec;
        const auto anon_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&anon_exec), classifier);
        assert((anon_res.observations & kIntegrityFlagSuspiciousExecMapping) != 0U);

        // Moving GCs (CC/CMC) can expose different raw GcRoot<mirror::Class> values across
        // lock-free snapshots, so declaring_class_ differences must not trigger a flag.
        FakeArtMethod moved_dc = norm_a;
        moved_dc.declaring_class = 0xDEADBEEFU;
        const auto dc_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&moved_dc), classifier);
        assert(!dc_res.has_observations());

        // Spoofed rwx /memfd:jit-cache is flagged as writable-exec.
        FakeArtMethod rwx_managed = norm_a;
        rwx_managed.entry_point = kRwxSpoofedJit;
        const auto rwx_res = verify_managed_method(
                layout, reinterpret_cast<const std::uint8_t *>(&rwx_managed), classifier);
        assert((rwx_res.observations & kIntegrityFlagWritableExecMapping) != 0U);

        // Track A: cleared kAccNative, hooked quick entry, and lazy libart stub allowance.
        FakeArtMethod stripped_native = nat_a;
        stripped_native.access_flags &= ~kAccNative;
        assert((verify_native_jni_method(layout, reinterpret_cast<const std::uint8_t *>(&stripped_native),
                kSelfSoFnA, classifier).observations & kIntegrityFlagNativeJniRedirect) != 0U);
        FakeArtMethod hooked_native_entry = nat_a;
        hooked_native_entry.entry_point = kRwxSpoofedJit;
        assert((verify_native_jni_method(layout, reinterpret_cast<const std::uint8_t *>(&hooked_native_entry),
                kSelfSoFnA, classifier).observations & kIntegrityFlagWritableExecMapping) != 0U);
        FakeArtMethod lazy_native = nat_a;
        lazy_native.data = kLibArtLazyStub;
        assert((verify_native_jni_method(layout, reinterpret_cast<const std::uint8_t *>(&lazy_native),
                kSelfSoFnA, classifier, false).observations & kIntegrityFlagNativeJniRedirect) != 0U);
        assert(!verify_native_jni_method(layout, reinterpret_cast<const std::uint8_t *>(&lazy_native),
                kSelfSoFnA, classifier, true).has_observations());

        // Framework native method (e.g. Field.set): clean inside libart, flagged on rwx.
        FakeArtMethod fw_native = nat_a;
        fw_native.data = kLibArtLazyStub;
        fw_native.entry_point = kGenericJniTrampoline;
        assert(!verify_framework_native_method(
                layout, reinterpret_cast<const std::uint8_t *>(&fw_native), classifier).has_observations());
        fw_native.data = kLsplantHook;
        assert((verify_framework_native_method(
                layout, reinterpret_cast<const std::uint8_t *>(&fw_native), classifier).observations &
                kIntegrityFlagHookLibraryTarget) != 0U);

        // Anchor calibration tamper surfaces entry-point anomalies instead of downgrading to
        // unsupported; raw declaring_class_ differences are ignored due to moving GCs (CC/CMC).
        FakeArtMethod moved_anchor = norm_b;
        moved_anchor.declaring_class = 0x55667788U;
        const auto moved_layout = infer_art_method_layout_from_memory(
                reinterpret_cast<const std::uint8_t *>(&norm_a), reinterpret_cast<const std::uint8_t *>(&moved_anchor),
                reinterpret_cast<const std::uint8_t *>(&nat_a), reinterpret_cast<const std::uint8_t *>(&nat_b),
                sizeof(FakeArtMethod), kSelfSoFnA, kSelfSoFnB, classifier);
        assert(moved_layout.is_supported());
        assert(moved_layout.calibration_observations == kIntegrityFlagNone);

        FakeArtMethod tampered_anchor = norm_b;
        tampered_anchor.entry_point = kRwxSpoofedJit;
        tampered_anchor.declaring_class = 0x55667788U;
        const auto tampered_layout = infer_art_method_layout_from_memory(
                reinterpret_cast<const std::uint8_t *>(&norm_a), reinterpret_cast<const std::uint8_t *>(&tampered_anchor),
                reinterpret_cast<const std::uint8_t *>(&nat_a), reinterpret_cast<const std::uint8_t *>(&nat_b),
                sizeof(FakeArtMethod), kSelfSoFnA, kSelfSoFnB, classifier);
        assert(tampered_layout.is_supported());
        assert((tampered_layout.calibration_observations & kIntegrityFlagCalibrationTampered) != 0U);
        assert((tampered_layout.calibration_observations & kIntegrityFlagWritableExecMapping) != 0U);
        assert((tampered_layout.calibration_observations & kIntegrityFlagDeclaringClassMismatch) == 0U);
        assert(finalize_audit_flags(kIntegrityFlagCalibrationTampered, 2) ==
               (kIntegrityFlagCalibrationTampered | kIntegrityFlagWeakSignalCombo));

        // LSPlant-style JIT trampoline contradiction: kAccCompileDontBother + JIT cache entry.
        FakeArtMethod jit_contradiction = norm_a;
        jit_contradiction.access_flags |= kAccCompileDontBother | kAccPreCompiledApi30;
        jit_contradiction.entry_point = kJitMemfd;
        const auto jit_bytes = [&](const FakeArtMethod &m) { return reinterpret_cast<const std::uint8_t *>(&m); };
        assert((verify_managed_method(layout, jit_bytes(jit_contradiction), classifier, 35)
                .observations & kIntegrityFlagJitCompilerContradiction) != 0U);
        // Excluded for JIT-Zygote IsPreCompiled() (API 30 -> 0x00200000, API 31+ -> 0x00800000) and kAccIntrinsic.
        assert(verify_managed_method(layout, jit_bytes(jit_contradiction), classifier, 30)
               .observations == kIntegrityFlagNone);
        FakeArtMethod precompiled_35 = jit_contradiction;
        precompiled_35.access_flags |= kAccPreCompiledApi31Plus;
        assert(verify_managed_method(layout, jit_bytes(precompiled_35), classifier, 35)
               .observations == kIntegrityFlagNone);
        FakeArtMethod aliased_jit = jit_contradiction;
        aliased_jit.access_flags |= kAccIntrinsic;
        assert(verify_managed_method(layout, jit_bytes(aliased_jit), classifier, 35)
               .observations == kIntegrityFlagNone);
        assert(finalize_audit_flags(kIntegrityFlagJitCompilerContradiction, 2) ==
               (kIntegrityFlagJitCompilerContradiction | kIntegrityFlagWeakSignalCombo));
    }

}  // namespace

int main() {
    test_stride_bounds();
    test_mapping_snapshot();
    test_runtime_mapping_names();
    test_layout_inference_and_tracks();
    return 0;
}
