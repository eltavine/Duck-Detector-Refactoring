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
#include <charconv>
#include <cstring>
#include <istream>
#include <optional>

namespace duckdetector::common {
    namespace {

        constexpr std::size_t kPointerSize = sizeof(void *);

        template<typename T>
        T read_unaligned(const std::uint8_t *base, const std::size_t offset) {
            T value{};
            std::memcpy(&value, base + offset, sizeof(T));
            return value;
        }

        std::string_view mapping_path(std::string_view name) {
            constexpr std::string_view deleted = " (deleted)";
            if (name.ends_with(deleted)) name.remove_suffix(deleted.size());
            return name;
        }

        // ART JitMemoryRegion uses dual-view memfd mappings. A matching name is
        // consistent with JIT use, but cannot prove the origin of executable code.
        bool is_jit_cache_name(const std::string_view path) {
            return path == "/memfd:jit-cache" || path == "/memfd:/jit-cache" ||
                   path == "/memfd:jit-zygote-cache" || path == "/memfd:/jit-zygote-cache" ||
                   path == "[anon:dalvik-jit-code-cache]" ||
                   path == "[anon:dalvik-zygote-jit-code-cache]";
        }

        bool is_suspicious_managed_target(const CodeAddressInfo &info) {
            return info.valid_exec && !info.in_valid_jit_cache && (info.is_memfd || info.is_unnamed_exec);
        }

        bool is_valid_entry_point_info(const CodeAddressInfo &info) {
            return info.valid_exec && !info.in_known_hook_library && !is_suspicious_managed_target(info);
        }

    }  // namespace

    std::size_t infer_art_method_stride(const std::vector<std::uintptr_t> &method_addresses) {
        if (method_addresses.size() != 4U) return 0U;
        auto sorted = method_addresses;
        std::sort(sorted.begin(), sorted.end());
        const auto stride = sorted[1] - sorted[0];
        if (sorted[0] == 0U || sorted[0] % kPointerSize != 0U ||
            stride < kMinArtMethodStride || stride > kMaxArtMethodStride ||
            stride % kPointerSize != 0U || sorted[2] - sorted[1] != stride ||
            sorted[3] - sorted[2] != stride) return 0U;
        return stride;
    }

    std::vector<ArtCodeMapping> read_art_code_mappings(std::istream &maps) {
        std::vector<ArtCodeMapping> ranges;
        std::string line;
        while (std::getline(maps, line)) {
            // ACK show_map_vma emits a complete newline-terminated record. Read
            // the full path, including spaces and the optional deleted suffix.
            if (maps.eof()) return {};
            const char *cursor = line.data();
            const char *end = cursor + line.size();
            const auto number = [&](auto &out, int base, char separator) {
                auto [next, error] = std::from_chars(cursor, end, out, base);
                if (error != std::errc{} || next == end || *next != separator) return false;
                cursor = next + 1;
                return true;
            };
            std::uintptr_t start = 0, limit = 0;
            if (!number(start, 16, '-') || !number(limit, 16, ' ') || start >= limit ||
                end - cursor < 5 || cursor[4] != ' ') return {};
            const bool executable = cursor[2] == 'x';
            if ((cursor[0] != 'r' && cursor[0] != '-') || (cursor[1] != 'w' && cursor[1] != '-') ||
                (!executable && cursor[2] != '-') || (cursor[3] != 'p' && cursor[3] != 's')) return {};
            cursor += 5;
            std::uint64_t ignored = 0;
            if (!number(ignored, 16, ' ') || !number(ignored, 16, ':') ||
                !number(ignored, 16, ' ') || !number(ignored, 10, ' ')) return {};
            if (!executable) continue;
            if (!ranges.empty() && start < ranges.back().end) return {};
            while (cursor != end && *cursor == ' ') ++cursor;
            ranges.push_back({start, limit, std::string(cursor, end)});
        }
        if (!maps.eof() || maps.bad()) return {};
        return ranges;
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

        const auto path = mapping_path(mapping_name);
        const auto file = path.substr(path.find_last_of('/') + 1);
        info.in_valid_jit_cache = is_executable && is_jit_cache_name(path);
        info.is_memfd = path.starts_with("/memfd:");
        info.in_known_hook_library = file == "liblsplant.so" || file == "libpine.so" ||
                                     file == "libwhale.so" || file == "libsandhook.so";
        info.is_generic_jni_trampoline = symbol_name == "art_quick_generic_jni_trampoline";
        info.is_unnamed_exec = is_executable &&
                (path.empty() || path == "[anon]" || path.starts_with("[anon:"));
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
            const auto norm_b = read_unaligned<std::uintptr_t>(normal_b, off);
            if (ptr_a == expected_fn_a && ptr_b == expected_fn_b &&
                norm_a != expected_fn_a && norm_b != expected_fn_b) {
                if (data_offset.has_value()) {
                    layout.status = LayoutStatus::kUnsupportedDataOffset;
                    return layout;
                }
                data_offset = off;
            }
        }
        if (!data_offset.has_value() || *data_offset != stride - 2 * kPointerSize) {
            layout.status = LayoutStatus::kUnsupportedDataOffset;
            return layout;
        }

        // 2. Locate access_flags_ (uint32_t) by comparing kAccNative across normal/native anchors.
        std::optional<std::size_t> access_flags_offset;
        for (std::size_t off = 0; off + sizeof(std::uint32_t) <= *data_offset; off += sizeof(std::uint32_t)) {
            const auto fl_na = read_unaligned<std::uint32_t>(native_a, off);
            const auto fl_nb = read_unaligned<std::uint32_t>(native_b, off);
            const auto fl_ma = read_unaligned<std::uint32_t>(normal_a, off);
            const auto fl_mb = read_unaligned<std::uint32_t>(normal_b, off);
            const bool native_has_bit = (fl_na & kAccNative) != 0U && (fl_nb & kAccNative) != 0U;
            const bool normal_lacks_bit = (fl_ma & kAccNative) == 0U && (fl_mb & kAccNative) == 0U;
            const auto diff_a = (fl_na ^ fl_ma) & kAccStandardMask;
            const auto diff_b = (fl_nb ^ fl_mb) & kAccStandardMask;
            if (native_has_bit && normal_lacks_bit &&
                (fl_na & (kAccPublic | kAccStatic)) == (kAccPublic | kAccStatic) &&
                (fl_nb & (kAccPublic | kAccStatic)) == (kAccPublic | kAccStatic) &&
                diff_a == kAccNative && diff_b == kAccNative) {
                if (access_flags_offset.has_value()) {
                    layout.status = LayoutStatus::kUnsupportedAccessFlagsOffset;
                    return layout;
                }
                access_flags_offset = off;
            }
        }
        if (!access_flags_offset.has_value() || *access_flags_offset == 0) {
            layout.status = LayoutStatus::kUnsupportedAccessFlagsOffset;
            return layout;
        }

        // 3. entry_point_from_quick_compiled_code_ sits at the tail: stride - sizeof(void*).
        const std::size_t entry_offset = stride - kPointerSize;
        for (const auto *snapshot : {normal_a, normal_b, native_a, native_b}) {
            const auto entry = read_unaligned<std::uintptr_t>(snapshot, entry_offset);
            if (!entry || !is_valid_entry_point_info(classifier(entry))) {
                layout.status = LayoutStatus::kUnsupportedEntryPoint;
                return layout;
            }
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
            result.partial = true;
            return result;
        }
        const auto data_ptr = read_unaligned<std::uintptr_t>(art_method_bytes, layout.data_offset);
        if (data_ptr == 0U) {
            result.observations |= kIntegrityFlagNativeJniRedirect;
            return result;
        }
        if (expected_fn_addr != 0U && data_ptr == expected_fn_addr) {
            return result;
        }
        const CodeAddressInfo info = classifier(data_ptr);
        if (!info.valid_exec && expected_fn_addr == 0U) {
            result.partial = true;
            return result;
        }
        if (expected_fn_addr == 0U && info.in_self_so) {
            return result;
        }
        result.observations |= kIntegrityFlagNativeJniRedirect;
        if (info.in_known_hook_library) {
            result.observations |= kIntegrityFlagHookLibraryTarget;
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
            result.partial = true;
            return result;
        }

        const auto flags = read_unaligned<std::uint32_t>(art_method_bytes, layout.access_flags_offset);
        if ((flags & kAccNative) != 0U) {
            result.observations |= kIntegrityFlagUnexpectedNative;
        }
        // ART reuses compiler bits for intrinsics. The precompiled marker changed
        // between Android 11 and 14. Exclude both aliases when the version is unknown.
        constexpr std::uint32_t precompiled_aliases = 0x00200000U | 0x00800000U;
        if ((flags & (kAccCompileDontBother | kAccIntrinsic | precompiled_aliases)) == kAccCompileDontBother) {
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
        const auto inspect_target = [&](std::uintptr_t address, bool entry) {
            const auto info = address ? classifier(address) : CodeAddressInfo{};
            if (!info.valid_exec) {
                result.partial = true;
                return;
            }
            if (entry && info.is_generic_jni_trampoline) {
                result.observations |= kIntegrityFlagGenericJniTrampoline;
            }
            if (info.in_known_hook_library) {
                result.observations |= kIntegrityFlagHookLibraryTarget;
            } else if (is_suspicious_managed_target(info)) {
                result.observations |= kIntegrityFlagSuspiciousExecMapping;
            }
        };
        inspect_target(entry_ptr, true);
        // ART ArtMethod::PtrSizedFields::data_ is not a dispatch target for ordinary
        // managed methods. It can hold a code item, profiling data or another method.
        if ((flags & kAccNative) != 0U) {
            inspect_target(read_unaligned<std::uintptr_t>(art_method_bytes, layout.data_offset), false);
        }

        return result;
    }

    std::uint32_t finalize_audit_flags(
            const std::uint32_t observations,
            const int total_weak_score
    ) {
        std::uint32_t flags = observations;
        // The verifier and JIT can set kAccCompileDontBother on many methods together.
        constexpr auto evidence = kIntegrityFlagNativeJniRedirect | kIntegrityFlagUnexpectedNative |
                kIntegrityFlagGenericJniTrampoline | kIntegrityFlagHookLibraryTarget |
                kIntegrityFlagSuspiciousExecMapping;
        if (total_weak_score >= 2 && (flags & evidence) != 0U) {
            flags |= kIntegrityFlagWeakSignalCombo;
        }
        return flags;
    }

}  // namespace duckdetector::common
