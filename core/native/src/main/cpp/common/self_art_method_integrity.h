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
    inline constexpr std::uint32_t kAccIntrinsic = 0x80000000U;
    inline constexpr std::uint32_t kAccCompileDontBother = 0x02000000U;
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
        std::uintptr_t start;
        std::uintptr_t end;
        std::string path;
    };

    // Empty means no usable snapshot, including read failures and ambiguous address ranges.
    std::vector<ArtCodeMapping> read_art_code_mappings(std::istream &maps);

    struct CodeAddressInfo {
        bool valid_exec = false;
        bool in_self_so = false;
        bool in_valid_jit_cache = false;
        bool is_unnamed_exec = false;
        bool is_memfd = false;
        bool is_generic_jni_trampoline = false;
        bool in_known_hook_library = false;
    };

    using AddressClassifier = std::function<CodeAddressInfo(std::uintptr_t)>;

    struct MethodCheckResult {
        std::uint32_t observations = kIntegrityFlagNone;
        int weak_signal_score = 0;
        bool partial = false;

        [[nodiscard]] bool has_observations() const {
            return observations != kIntegrityFlagNone;
        }
    };

    // Accept only four distinct, aligned, evenly spaced anchor addresses in any order.
    std::size_t infer_art_method_stride(const std::vector<std::uintptr_t> &method_addresses);

    // Infers data_, access_flags_, and entry_point_from_quick_compiled_code_ offsets
    // within [0, stride) using two normal and two native anchor ArtMethod snapshots.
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

    // Classifies a /proc/self/maps pathname and optional dladdr symbol name.
    CodeAddressInfo classify_mapping_and_symbol(
            std::string_view mapping_name,
            std::string_view symbol_name,
            bool is_executable,
            bool in_self_so
    );

    // Track A: verifies that an owned external JNI method's data_ pointer matches the
    // expected registered address or resolves inside DuckDetector's own .so image.
    MethodCheckResult verify_native_jni_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            std::uintptr_t expected_fn_addr,
            const AddressClassifier &classifier
    );

    // Track B: collect observations for a method expected to be managed.
    MethodCheckResult verify_managed_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            std::uint32_t expected_declaring_class,
            bool check_declaring_class,
            const AddressClassifier &classifier
    );

    // Compiler state can contextualize an observation but cannot produce one by itself.
    std::uint32_t finalize_audit_flags(std::uint32_t observations, int total_weak_score);

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
    // Runs the full Track A + Track B ArtMethod integrity audit in the live ART process.
    std::uint32_t audit_self_art_methods(JNIEnv *env, jobjectArray extra_card_model_classes);
#endif

}  // namespace duckdetector::common

#endif  // DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_H
