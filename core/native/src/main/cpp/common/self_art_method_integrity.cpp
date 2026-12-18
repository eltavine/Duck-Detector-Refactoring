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

#include "common/self_art_method_integrity.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <limits>
#include <optional>
#include <string>

namespace duckdetector::common {
    namespace {

        constexpr std::size_t kPointerSize = sizeof(void *);

        template<typename T>
        T read_unaligned(const std::uint8_t *base, const std::size_t offset) {
            T value{};
            std::memcpy(&value, base + offset, sizeof(T));
            return value;
        }

        std::string to_lower_copy(const std::string_view input) {
            std::string out(input.begin(), input.end());
            std::transform(out.begin(), out.end(), out.begin(), [](const unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            return out;
        }

        bool contains_ci(const std::string &haystack_lower, const std::string_view needle_lower) {
            return haystack_lower.find(needle_lower) != std::string::npos;
        }

        bool is_known_hook_library_name(const std::string &lower_name) {
            constexpr std::array<std::string_view, 4> kHookLibs = {
                    "liblsplant.so",
                    "libpine.so",
                    "libwhale.so",
                    "libsandhook.so",
            };
            return std::any_of(kHookLibs.begin(), kHookLibs.end(), [&](const std::string_view lib) {
                return contains_ci(lower_name, lib);
            });
        }

        bool is_valid_jit_cache_name(const std::string &lower_name) {
            return contains_ci(lower_name, "jit-cache") ||
                   contains_ci(lower_name, "dalvik-jit-code-cache");
        }

        bool is_valid_entry_point_info(const CodeAddressInfo &info) {
            return info.valid_exec && !info.in_known_hook_library && !info.is_memfd &&
                   (info.in_libart || info.in_valid_jit_cache || !info.is_unnamed_exec);
        }

        bool is_suspicious_managed_target(const CodeAddressInfo &info) {
            return info.in_known_hook_library || info.is_memfd ||
                   (info.is_unnamed_exec && !info.in_valid_jit_cache);
        }

    }  // namespace

    std::size_t infer_art_method_stride(const std::vector<std::uintptr_t> &method_addresses) {
        if (method_addresses.size() < 2U) {
            return 0U;
        }
        std::size_t min_diff = std::numeric_limits<std::size_t>::max();
        for (std::size_t i = 0; i < method_addresses.size(); ++i) {
            for (std::size_t j = i + 1; j < method_addresses.size(); ++j) {
                const auto a = method_addresses[i];
                const auto b = method_addresses[j];
                if (a == 0U || b == 0U || a == b) {
                    continue;
                }
                const std::size_t diff = static_cast<std::size_t>(a > b ? (a - b) : (b - a));
                if (diff > 0U && diff < min_diff) {
                    min_diff = diff;
                }
            }
        }
        if (min_diff < kMinArtMethodStride || min_diff > kMaxArtMethodStride ||
            (min_diff % kPointerSize) != 0U) {
            return 0U;
        }
        return min_diff;
    }

    CodeAddressInfo classify_mapping_and_symbol(
            const std::string_view mapping_name,
            const std::string_view symbol_name,
            const bool is_executable,
            const bool in_self_so
    ) {
        CodeAddressInfo info;
        info.valid_exec = is_executable;
        info.in_self_so = in_self_so;
        info.mapping_name = std::string(mapping_name);
        info.symbol_name = std::string(symbol_name);

        const std::string lower_map = to_lower_copy(mapping_name);
        const std::string lower_sym = to_lower_copy(symbol_name);

        info.in_libart = contains_ci(lower_map, "libart.so");
        info.in_valid_jit_cache = is_valid_jit_cache_name(lower_map);
        info.is_memfd = contains_ci(lower_map, "memfd:");
        info.in_known_hook_library = is_known_hook_library_name(lower_map);
        info.is_generic_jni_trampoline =
                contains_ci(lower_sym, "art_quick_generic_jni_trampoline");
        info.is_unnamed_exec =
                is_executable && (lower_map.empty() || lower_map == "[anon]" ||
                                  (lower_map.starts_with("[anon:") && !info.in_valid_jit_cache));
        return info;
    }

    ArtMethodLayout infer_art_method_layout_from_memory(
            const std::uint8_t *normal_a,
            const std::uint8_t *normal_b,
            const std::uint8_t *native_a,
            const std::uint8_t *native_b,
            const std::size_t stride,
            const std::uintptr_t expected_fn_a,
            const std::uintptr_t expected_fn_b,
            const AddressClassifier &classifier
    ) {
        ArtMethodLayout layout;
        if (normal_a == nullptr || normal_b == nullptr ||
            native_a == nullptr || native_b == nullptr ||
            expected_fn_a == 0U || expected_fn_b == 0U ||
            expected_fn_a == expected_fn_b || !classifier) {
            layout.status = LayoutStatus::kUnsupportedEnvironment;
            return layout;
        }
        if (stride < kMinArtMethodStride || stride > kMaxArtMethodStride ||
            (stride % kPointerSize) != 0U) {
            layout.status = LayoutStatus::kUnsupportedStride;
            return layout;
        }

        // 1. Locate data_ (JNI function pointer slot) within [0, stride - sizeof(void*)].
        std::optional<std::size_t> data_offset;
        for (std::size_t off = 0; off + kPointerSize <= stride; off += kPointerSize) {
            const auto ptr_a = read_unaligned<std::uintptr_t>(native_a, off);
            const auto ptr_b = read_unaligned<std::uintptr_t>(native_b, off);
            const auto norm_a = read_unaligned<std::uintptr_t>(normal_a, off);
            if (ptr_a == expected_fn_a && ptr_b == expected_fn_b && norm_a != expected_fn_a) {
                if (data_offset.has_value()) {
                    layout.status = LayoutStatus::kUnsupportedDataOffset;
                    return layout;
                }
                data_offset = off;
            }
        }
        if (!data_offset.has_value()) {
            layout.status = LayoutStatus::kUnsupportedDataOffset;
            return layout;
        }

        // 2. Locate access_flags_ (uint32_t) by comparing kAccNative across normal/native anchors.
        std::optional<std::size_t> access_flags_offset;
        for (std::size_t off = 0; off + sizeof(std::uint32_t) <= stride; off += sizeof(std::uint32_t)) {
            if (off >= *data_offset && off < *data_offset + kPointerSize) {
                continue;
            }
            const auto fl_na = read_unaligned<std::uint32_t>(native_a, off);
            const auto fl_nb = read_unaligned<std::uint32_t>(native_b, off);
            const auto fl_ma = read_unaligned<std::uint32_t>(normal_a, off);
            const auto fl_mb = read_unaligned<std::uint32_t>(normal_b, off);
            const bool native_has_bit = (fl_na & kAccNative) != 0U && (fl_nb & kAccNative) != 0U;
            const bool normal_lacks_bit = (fl_ma & kAccNative) == 0U && (fl_mb & kAccNative) == 0U;
            const auto diff_a = (fl_na ^ fl_ma) & kAccStandardMask;
            const auto diff_b = (fl_nb ^ fl_mb) & kAccStandardMask;
            if (native_has_bit && normal_lacks_bit &&
                diff_a == kAccNative && diff_b == kAccNative) {
                if (access_flags_offset.has_value()) {
                    layout.status = LayoutStatus::kUnsupportedAccessFlagsOffset;
                    return layout;
                }
                access_flags_offset = off;
            }
        }
        if (!access_flags_offset.has_value()) {
            layout.status = LayoutStatus::kUnsupportedAccessFlagsOffset;
            return layout;
        }

        // 3. entry_point_from_quick_compiled_code_ sits at the tail: stride - sizeof(void*).
        const std::size_t entry_offset = stride - kPointerSize;
        if (entry_offset == *data_offset) {
            layout.status = LayoutStatus::kUnsupportedEntryPoint;
            return layout;
        }
        const auto ep_norm_a = read_unaligned<std::uintptr_t>(normal_a, entry_offset);
        const auto ep_nat_a = read_unaligned<std::uintptr_t>(native_a, entry_offset);
        if (ep_norm_a == 0U || ep_nat_a == 0U ||
            !is_valid_entry_point_info(classifier(ep_norm_a)) ||
            !is_valid_entry_point_info(classifier(ep_nat_a))) {
            layout.status = LayoutStatus::kUnsupportedEntryPoint;
            return layout;
        }

        layout.status = LayoutStatus::kSupported;
        layout.stride = stride;
        layout.declaring_class_offset = 0U;
        layout.access_flags_offset = *access_flags_offset;
        layout.data_offset = *data_offset;
        layout.entry_point_offset = entry_offset;
        return layout;
    }

    MethodCheckResult verify_native_jni_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            const std::uintptr_t expected_fn_addr,
            const AddressClassifier &classifier
    ) {
        MethodCheckResult result;
        if (!layout.is_supported() || art_method_bytes == nullptr || !classifier) {
            return result;
        }
        const auto data_ptr = read_unaligned<std::uintptr_t>(art_method_bytes, layout.data_offset);
        if (data_ptr == 0U) {
            result.high_confidence_flags |= kIntegrityFlagNativeJniRedirect;
            return result;
        }
        if (expected_fn_addr != 0U && data_ptr == expected_fn_addr) {
            return result;
        }
        const CodeAddressInfo info = classifier(data_ptr);
        if (expected_fn_addr == 0U && info.in_self_so && info.valid_exec) {
            return result;
        }
        result.high_confidence_flags |= kIntegrityFlagNativeJniRedirect;
        if (info.in_known_hook_library) {
            result.high_confidence_flags |= kIntegrityFlagHookLibraryTarget;
        }
        return result;
    }

    MethodCheckResult verify_managed_method(
            const ArtMethodLayout &layout,
            const std::uint8_t *art_method_bytes,
            const std::uint32_t expected_declaring_class,
            const bool check_declaring_class,
            const AddressClassifier &classifier
    ) {
        MethodCheckResult result;
        if (!layout.is_supported() || art_method_bytes == nullptr || !classifier) {
            return result;
        }

        const auto flags = read_unaligned<std::uint32_t>(art_method_bytes, layout.access_flags_offset);
        if ((flags & kAccNative) != 0U) {
            result.high_confidence_flags |= kIntegrityFlagUnexpectedNative;
        }
        if ((flags & kAccCompileDontBother) != 0U) {
            result.weak_signal_score += 1;
        }
        if (check_declaring_class) {
            const auto declaring = read_unaligned<std::uint32_t>(
                    art_method_bytes, layout.declaring_class_offset);
            if (declaring != expected_declaring_class) {
                result.weak_signal_score += 1;
            }
        }

        const auto entry_ptr = read_unaligned<std::uintptr_t>(
                art_method_bytes, layout.entry_point_offset);
        if (entry_ptr != 0U) {
            const CodeAddressInfo ep_info = classifier(entry_ptr);
            if (ep_info.is_generic_jni_trampoline) {
                result.high_confidence_flags |= kIntegrityFlagGenericJniTrampoline;
            }
            if (ep_info.in_known_hook_library) {
                result.high_confidence_flags |= kIntegrityFlagHookLibraryTarget;
            } else if (is_suspicious_managed_target(ep_info)) {
                result.high_confidence_flags |= kIntegrityFlagSuspiciousExecMapping;
            }
        }

        const auto data_ptr = read_unaligned<std::uintptr_t>(art_method_bytes, layout.data_offset);
        if (data_ptr != 0U) {
            const CodeAddressInfo data_info = classifier(data_ptr);
            if (data_info.in_known_hook_library) {
                result.high_confidence_flags |= kIntegrityFlagHookLibraryTarget;
            } else if (is_suspicious_managed_target(data_info)) {
                result.high_confidence_flags |= kIntegrityFlagSuspiciousExecMapping;
            }
        }

        return result;
    }

    std::uint32_t finalize_audit_flags(
            const std::uint32_t high_confidence_flags,
            const int total_weak_score
    ) {
        std::uint32_t flags = high_confidence_flags;
        // Weak signals never trigger on a single isolated hit (avoids normal deoptimization FPs).
        if (total_weak_score >= 2 && (high_confidence_flags != kIntegrityFlagNone || total_weak_score >= 3)) {
            flags |= kIntegrityFlagWeakSignalCombo;
        }
        return flags;
    }

}  // namespace duckdetector::common
