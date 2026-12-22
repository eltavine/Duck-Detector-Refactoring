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

#ifndef DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_H
#define DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
#include <jni.h>
#endif

namespace duckdetector::common {

    // ART libdexfile/dex/modifiers.h. Runtime flags overlap across releases.
    inline constexpr std::uint32_t kAccPublic = 0x0001U;
    inline constexpr std::uint32_t kAccPrivate = 0x0002U;
    inline constexpr std::uint32_t kAccProtected = 0x0004U;
    inline constexpr std::uint32_t kAccStatic = 0x0008U;
    inline constexpr std::uint32_t kAccFinal = 0x0010U;
    inline constexpr std::uint32_t kAccNative = 0x0100U;
    inline constexpr std::uint32_t kAccAbstract = 0x0400U;
    inline constexpr std::uint32_t kAccSynthetic = 0x1000U;
    inline constexpr std::uint32_t kAccIntrinsic = 0x80000000U;
    inline constexpr std::uint32_t kAccCompileDontBother = 0x02000000U;
    inline constexpr std::uint32_t kAccPreCompiledApi30 = 0x00200000U;
    inline constexpr std::uint32_t kAccPreCompiledApi31Plus = 0x00800000U;
    inline constexpr std::uint32_t kAccStandardMask = 0x0000FFFFU;

    inline constexpr std::size_t kMinArtMethodStride = 24U;
    inline constexpr std::size_t kMaxArtMethodStride = 64U;

    // Bitmask flags returned by self ArtMethod integrity audits.
    inline constexpr std::uint32_t kIntegrityFlagNone = 0U;
    inline constexpr std::uint32_t kIntegrityFlagUnsupported = 1U << 0;
    inline constexpr std::uint32_t kIntegrityFlagNativeJniRedirect = 1U << 1;
    inline constexpr std::uint32_t kIntegrityFlagUnexpectedNative = 1U << 2;
    inline constexpr std::uint32_t kIntegrityFlagGenericJniTrampoline = 1U << 3;
    inline constexpr std::uint32_t kIntegrityFlagHookLibraryTarget = 1U << 4;
    inline constexpr std::uint32_t kIntegrityFlagSuspiciousExecMapping = 1U << 5;
    inline constexpr std::uint32_t kIntegrityFlagWeakSignalCombo = 1U << 6;
    inline constexpr std::uint32_t kIntegrityFlagPartial = 1U << 7;
    inline constexpr std::uint32_t kIntegrityFlagUnavailable = 1U << 8;
    // Reserved bit kept stable for ABI/API compatibility; no longer emitted by the
    // lock-free audit because raw GcRoot<mirror::Class> values can legitimately
    // differ across reads under ART moving GCs (CC / CMC).
    inline constexpr std::uint32_t kIntegrityFlagDeclaringClassMismatch = 1U << 9;
    inline constexpr std::uint32_t kIntegrityFlagCalibrationTampered = 1U << 10;
    inline constexpr std::uint32_t kIntegrityFlagWritableExecMapping = 1U << 11;
    inline constexpr std::uint32_t kIntegrityFlagJitCompilerContradiction = 1U << 12;

    // Strips AArch64 TBI top-byte pointer tag while preserving ARM32 Thumb bit 0
    // for exact registered JNI function pointer equality checks.
    inline constexpr std::uintptr_t normalize_fn_pointer(const std::uintptr_t address) {
#if defined(__aarch64__)
        return address & UINT64_C(0x00FFFFFFFFFFFFFF);
#else
        return address;
#endif
    }

    // Normalizes a code pointer for /proc/self/maps binary search and dladdr lookup:
    // strips AArch64 TBI top-byte tag and ARM32 Thumb interworking bit 0.
    inline constexpr std::uintptr_t normalize_code_lookup_address(const std::uintptr_t address) {
#if defined(__aarch64__)
        return address & UINT64_C(0x00FFFFFFFFFFFFFF);
#elif defined(__arm__)
        return address & ~std::uintptr_t{1U};
#else
        return address;
#endif
    }

    enum class LayoutStatus {
        kSupported,
        kUnsupportedStride,
        kUnsupportedDataOffset,
        kUnsupportedAccessFlagsOffset,
        kUnsupportedEntryPoint,
        kUnsupportedEnvironment,
    };

    struct ArtMethodLayout {
        LayoutStatus status = LayoutStatus::kUnsupportedEnvironment;
        std::size_t stride = 0U;
        std::size_t declaring_class_offset = 0U;
        std::size_t access_flags_offset = 0U;
        std::size_t data_offset = 0U;
        std::size_t entry_point_offset = 0U;
        std::uint32_t calibration_observations = kIntegrityFlagNone;

        [[nodiscard]] bool is_supported() const {
            return status == LayoutStatus::kSupported &&
                   stride >= kMinArtMethodStride && stride <= kMaxArtMethodStride &&
                   stride % sizeof(void *) == 0 && data_offset == stride - 2 * sizeof(void *) &&
                   entry_point_offset == stride - sizeof(void *) &&
                   declaring_class_offset == 0 && access_flags_offset >= sizeof(std::uint32_t) &&
                   access_flags_offset % sizeof(std::uint32_t) == 0 &&
                   access_flags_offset <= data_offset - sizeof(std::uint32_t);
        }
    };

    struct ArtCodeMapping {
        std::uintptr_t start = 0U;
        std::uintptr_t end = 0U;
        bool writable = false;
        std::string path;
    };

    // Empty means no usable snapshot, including read failures and ambiguous address ranges.
    std::vector<ArtCodeMapping> read_art_code_mappings(std::istream &maps);

    struct CodeAddressInfo {
        bool valid_exec = false;
        bool is_writable_exec = false;
        bool in_self_so = false;
        bool in_libart = false;
        bool is_boot_oat_jni_lookup_trampoline = false;
        bool is_jit_cache_name = false;
        bool in_valid_jit_cache = false;
        bool is_unnamed_exec = false;
        bool is_memfd = false;
        bool is_generic_jni_trampoline = false;
        bool in_known_hook_library = false;
    };

    using AddressClassifier = std::function<CodeAddressInfo(std::uintptr_t)>;

    // Fresh mapping and target snapshot collected after observing a writable-executable mapping.
    struct FreshTargetSample {
        std::uintptr_t fresh_address = 0U;
        CodeAddressInfo fresh_target_info{};
        CodeAddressInfo fresh_initial_info{};
    };

    // Returns std::nullopt when a fresh mapping/target sample cannot be collected.
    using WritableExecResampler =
            std::function<std::optional<FreshTargetSample>(bool is_entry, std::uintptr_t initial_address)>;

    struct MethodCheckResult {
        std::uint32_t observations = kIntegrityFlagNone;
        int weak_signal_score = 0;
        bool partial = false;

        [[nodiscard]] bool has_observations() const {
            return observations != kIntegrityFlagNone;
        }
    };

    struct ScopedArtAuditResult {
        std::uint32_t shared_flags = kIntegrityFlagNone;
        std::uint32_t target_flags = kIntegrityFlagNone;
    };

    // Accept only four distinct, aligned, evenly spaced anchor addresses in any order.
    std::size_t infer_art_method_stride(const std::vector<std::uintptr_t> &method_addresses);

    // Infers data_, access_flags_, and entry_point_from_quick_compiled_code_ offsets
    // within [0, stride) using two normal and two native anchor ArtMethod snapshots.
    // Anomalous anchor entry points set calibration_observations instead of
    // downgrading to kUnsupportedEntryPoint. Raw declaring_class_ (GcRoot) bytes
    // are intentionally not compared across lock-free reads.
    ArtMethodLayout infer_art_method_layout_from_memory(
            const std::uint8_t *normal_a,
            const std::uint8_t *normal_b,
            const std::uint8_t *native_a,
            const std::uint8_t *native_b,
            std::size_t stride,
            std::uintptr_t expected_fn_a,
            std::uintptr_t expected_fn_b,
            const AddressClassifier &classifier
    );

    // OatWriter::InitOatCode() emits the primary boot image's JNI dlsym lookup trampoline first in
    // boot.oat's executable section: at its start (Android 10) or, since Android 11, one code
    // alignment further, after 0xFF padding. ART aligns code to 8 bytes on ARM and to 16 bytes on
    // ARM64, RISC-V and x86.
#if defined(__arm__)
    inline constexpr std::uintptr_t kBootOatCodeAlignment = 8U;
#else
    inline constexpr std::uintptr_t kBootOatCodeAlignment = 16U;
#endif
    [[nodiscard]] inline constexpr bool is_boot_oat_jni_lookup_trampoline_offset(
            const std::uintptr_t offset) {
        return offset == 0U || offset == kBootOatCodeAlignment;
    }

    // Classifies a /proc/self/maps pathname, permissions, and exact-matched dladdr symbol name.
    // MAPPING_OFFSET is the address's offset from the start of its executable mapping.
    CodeAddressInfo classify_mapping_and_symbol(
            std::string_view mapping_name,
            std::string_view symbol_name,
            bool is_executable,
            bool in_self_so,
            bool is_writable = false,
            std::uintptr_t mapping_offset = UINTPTR_MAX
    );

    // Computes target anomaly flags for an executable address, optionally re-sampling
    // writable-executable JIT-cache mappings to distinguish ART's single-view
    // RX -> RWX -> RX code-update transition from persistent RWX.
    // Name alone never suppresses a finding: persistent RWX, non-JIT mappings,
    // hook libraries, suspicious targets, or failed re-samples remain flagged.
    std::uint32_t resolve_target_anomaly_flags(
            std::uintptr_t initial_address,
            const CodeAddressInfo &initial_info,
            bool is_entry,
            const WritableExecResampler &resampler = {},
            CodeAddressInfo *resolved_target_info = nullptr,
            bool *resample_partial = nullptr
    );

    // Track A: verifies that an owned external JNI method keeps kAccNative, matches
    // expected_fn_addr (or own .so / ART lazy dlsym stub in libart.so or the boot.oat JNI lookup
    // trampoline when allowed), and uses
    // a non-rwx, non-hook, non-suspicious quick entry point.
    MethodCheckResult verify_native_jni_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            std::uintptr_t expected_fn_addr,
            const AddressClassifier &classifier,
            bool allow_uninvoked_libart_stub = false,
            const WritableExecResampler &resampler = {}
    );

    // Verifies a framework @FastNative / native method (such as Field.set) without
    // requiring data_ to reside inside DuckDetector's own .so.
    MethodCheckResult verify_framework_native_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            const AddressClassifier &classifier,
            const WritableExecResampler &resampler = {}
    );

    // Track B: collect observations for a method expected to be managed.
    // Raw declaring_class_ (GcRoot<mirror::Class>) bytes are not compared because
    // reading ArtMethod memory without Locks::mutator_lock_ or read barriers can
    // observe legitimate from-space/to-space differences during CC or CMC GC.
    MethodCheckResult verify_managed_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            const AddressClassifier &classifier,
            int api_level = 0,
            const WritableExecResampler &resampler = {}
    );

    // Compiler state can contextualize an observation but cannot produce one by itself.
    std::uint32_t finalize_audit_flags(std::uint32_t observations, int total_weak_score);

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
    // Runs the full Track A + Track B audit keeping shared/baseline and card-specific flags separate.
    ScopedArtAuditResult audit_self_art_methods_scoped(
            JNIEnv *env, jobjectArray shared_classes, jobjectArray card_classes,
            bool enforce_managed_hook_fail_stop = false);

    // Runs the full Track A + Track B ArtMethod integrity audit and returns combined flags.
    std::uint32_t audit_self_art_methods(JNIEnv *env, jobjectArray extra_card_model_classes);
#endif

}  // namespace duckdetector::common

#endif  // DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_H
