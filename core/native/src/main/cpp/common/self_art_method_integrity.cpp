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

        // ART JitMemoryRegion prefers dual-view memfd mappings, but on configurations
        // where memfd creation fails and RWX is permitted, single-view mappings (e.g.
        // [anon:dalvik-jit-code-cache]) transition RX -> RWX -> RX during code updates
        // (art/runtime/jit/jit_memory_region.cc). Linux 6.2+ / Android 15+ GKI kernels
        // report named memfd/shmem VMAs as [anon_shmem:...]. Name alone never trusts a
        // writable mapping; transient updates require a fresh RX re-sample.
        bool is_jit_cache_name(const std::string_view path) {
            return path == "/memfd:jit-cache" || path == "/memfd:/jit-cache" ||
                   path == "/memfd:jit-zygote-cache" || path == "/memfd:/jit-zygote-cache" ||
                   path == "[anon:dalvik-jit-code-cache]" ||
                   path == "[anon:dalvik-zygote-jit-code-cache]" ||
                   path == "[anon_shmem:dalvik-jit-code-cache]" ||
                   path == "[anon_shmem:dalvik-zygote-jit-code-cache]";
        }

        bool is_suspicious_managed_target(const CodeAddressInfo &info) {
            return info.valid_exec && !info.in_valid_jit_cache &&
                   (info.is_memfd || info.is_unnamed_exec);
        }

        std::uint32_t precompiled_flag_mask(const int api_level) {
            if (api_level >= 31) return kAccPreCompiledApi31Plus;
            if (api_level == 30) return kAccPreCompiledApi30;
            if (api_level > 0) return 0U;
            return kAccPreCompiledApi30 | kAccPreCompiledApi31Plus;
        }

        std::uint32_t target_anomaly_flags(const CodeAddressInfo &info) {
            std::uint32_t flags = kIntegrityFlagNone;
            if (info.is_writable_exec) flags |= kIntegrityFlagWritableExecMapping;
            if (info.in_known_hook_library) flags |= kIntegrityFlagHookLibraryTarget;
            else if (is_suspicious_managed_target(info)) flags |= kIntegrityFlagSuspiciousExecMapping;
            return flags;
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
            const bool writable = cursor[1] == 'w';
            const bool executable = cursor[2] == 'x';
            if ((cursor[0] != 'r' && cursor[0] != '-') || (!writable && cursor[1] != '-') ||
                (!executable && cursor[2] != '-') || (cursor[3] != 'p' && cursor[3] != 's')) return {};
            cursor += 5;
            std::uint64_t ignored = 0;
            if (!number(ignored, 16, ' ') || !number(ignored, 16, ':') ||
                !number(ignored, 16, ' ') || !number(ignored, 10, ' ')) return {};
            if (!executable) continue;
            if (!ranges.empty() && start < ranges.back().end) return {};
            while (cursor != end && *cursor == ' ') ++cursor;
            ranges.push_back({start, limit, writable, std::string(cursor, end)});
        }
        if (!maps.eof() || maps.bad()) return {};
        return ranges;
    }

    CodeAddressInfo classify_mapping_and_symbol(
            std::string_view mapping_name, std::string_view symbol_name,
            bool is_executable, bool in_self_so, bool is_writable,
            std::uintptr_t mapping_offset) {
        CodeAddressInfo info;
        info.valid_exec = is_executable;
        info.is_writable_exec = is_executable && is_writable;
        info.in_self_so = in_self_so;

        const auto path = mapping_path(mapping_name);
        const auto slash = path.find_last_of('/');
        const auto file = slash == std::string_view::npos ? path : path.substr(slash + 1U);
        info.in_libart = is_executable && !is_writable && file == "libart.so";
        // Primary boot image oat file; "system@framework@boot.oat" is its legacy dalvik-cache name.
        info.is_boot_oat_jni_lookup_trampoline = is_executable && !is_writable &&
                (file == "boot.oat" || file.ends_with("@boot.oat")) &&
                is_boot_oat_jni_lookup_trampoline_offset(mapping_offset);
        info.is_jit_cache_name = is_jit_cache_name(path);
        info.in_valid_jit_cache = is_executable && !is_writable && info.is_jit_cache_name;
        info.is_memfd = path.starts_with("/memfd:");
        info.in_known_hook_library = file == "liblsplant.so" || file == "libpine.so" ||
                                     file == "libwhale.so" || file == "libsandhook.so";
        info.is_generic_jni_trampoline = symbol_name == "art_quick_generic_jni_trampoline";
        info.is_unnamed_exec = is_executable &&
                (path.empty() || path == "[anon]" || path.starts_with("[anon:") ||
                 path.starts_with("[anon_shmem:"));
        return info;
    }

    std::uint32_t resolve_target_anomaly_flags(
            std::uintptr_t initial_address, const CodeAddressInfo &initial_info, bool is_entry,
            const WritableExecResampler &resampler, CodeAddressInfo *resolved_target_info,
            bool *resample_partial) {
        if (resolved_target_info) *resolved_target_info = initial_info;
        const auto initial_flags = target_anomaly_flags(initial_info);
        if (!initial_info.is_writable_exec || !initial_info.is_jit_cache_name ||
            initial_info.in_known_hook_library || !resampler) {
            return initial_flags;
        }
        const auto fresh = resampler(is_entry, initial_address);
        if (!fresh.has_value()) {
            if (resample_partial) *resample_partial = true;
            return initial_flags;
        }
        const auto &fresh_init = fresh->fresh_initial_info;
        const auto &fresh_target = fresh->fresh_target_info;
        const auto fresh_target_flags = target_anomaly_flags(fresh_target);
        const bool transient_jit_rx = fresh_init.in_valid_jit_cache &&
                !fresh_init.in_known_hook_library && fresh_target.valid_exec &&
                fresh_target_flags == kIntegrityFlagNone;
        if (transient_jit_rx) {
            if (resolved_target_info) *resolved_target_info = fresh_target;
            return kIntegrityFlagNone;
        }
        if (resample_partial && (!fresh_init.valid_exec || !fresh_target.valid_exec)) {
            *resample_partial = true;
        }
        if (resolved_target_info && fresh_target.valid_exec) *resolved_target_info = fresh_target;
        return initial_flags | target_anomaly_flags(fresh_init) | fresh_target_flags;
    }

    ArtMethodLayout infer_art_method_layout_from_memory(
            const std::uint8_t *normal_a, const std::uint8_t *normal_b,
            const std::uint8_t *native_a, const std::uint8_t *native_b,
            std::size_t stride, std::uintptr_t expected_fn_a,
            std::uintptr_t expected_fn_b, const AddressClassifier &classifier) {
        ArtMethodLayout layout;
        if (!normal_a || !normal_b || !native_a || !native_b ||
            !expected_fn_a || !expected_fn_b || expected_fn_a == expected_fn_b || !classifier) {
            layout.status = LayoutStatus::kUnsupportedEnvironment;
            return layout;
        }
        if (stride < kMinArtMethodStride || stride > kMaxArtMethodStride ||
            (stride % kPointerSize) != 0U) {
            layout.status = LayoutStatus::kUnsupportedStride;
            return layout;
        }

        const auto norm_fn_a = normalize_fn_pointer(expected_fn_a);
        const auto norm_fn_b = normalize_fn_pointer(expected_fn_b);

        std::optional<std::size_t> data_offset;
        for (std::size_t off = 0; off + kPointerSize <= stride; off += kPointerSize) {
            const auto ptr_a = normalize_fn_pointer(read_unaligned<std::uintptr_t>(native_a, off));
            const auto ptr_b = normalize_fn_pointer(read_unaligned<std::uintptr_t>(native_b, off));
            const auto norm_a = normalize_fn_pointer(read_unaligned<std::uintptr_t>(normal_a, off));
            const auto norm_b = normalize_fn_pointer(read_unaligned<std::uintptr_t>(normal_b, off));
            if (ptr_a == norm_fn_a && ptr_b == norm_fn_b &&
                norm_a != norm_fn_a && norm_b != norm_fn_b) {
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

        // Unmapped/zero entries mean unsupported layout; valid exec entries in rwx, hook libs,
        // or non-JIT anon/memfd regions are reported as calibration tampering instead.
        // Do not compare raw declaring_class_ (GcRoot<mirror::Class>) bytes across separate
        // lock-free snapshots: ART Concurrent Copying (CC) and Concurrent Mark-Compact (CMC)
        // GCs can relocate mirror::Class or lazily update LinearAlloc pages per 4KB page
        // without holding Locks::mutator_lock_ or executing a read barrier.
        const std::size_t entry_offset = stride - kPointerSize;
        std::uint32_t calibration_obs = kIntegrityFlagNone;
        for (const auto *snapshot : {normal_a, normal_b, native_a, native_b}) {
            const auto entry = read_unaligned<std::uintptr_t>(snapshot, entry_offset);
            const auto info = entry ? classifier(entry) : CodeAddressInfo{};
            if (!entry || !info.valid_exec) {
                layout.status = LayoutStatus::kUnsupportedEntryPoint;
                return layout;
            }
            if (const auto anomalies = target_anomaly_flags(info); anomalies != kIntegrityFlagNone) {
                calibration_obs |= kIntegrityFlagCalibrationTampered | anomalies;
            }
        }

        layout.status = LayoutStatus::kSupported;
        layout.stride = stride;
        layout.declaring_class_offset = 0U;
        layout.access_flags_offset = *access_flags_offset;
        layout.data_offset = *data_offset;
        layout.entry_point_offset = entry_offset;
        layout.calibration_observations = calibration_obs;
        return layout;
    }

    MethodCheckResult verify_native_jni_method(
            const ArtMethodLayout &layout, const std::uint8_t *art_method_bytes,
            std::uintptr_t expected_fn_addr, const AddressClassifier &classifier,
            bool allow_uninvoked_libart_stub, const WritableExecResampler &resampler) {
        MethodCheckResult result;
        if (!layout.is_supported() || !art_method_bytes || !classifier) { result.partial = true; return result; }
        const auto flags = read_unaligned<std::uint32_t>(art_method_bytes, layout.access_flags_offset);
        if ((flags & kAccNative) == 0U) result.observations |= kIntegrityFlagNativeJniRedirect;
        const auto data_ptr = read_unaligned<std::uintptr_t>(art_method_bytes, layout.data_offset);
        if (data_ptr == 0U) {
            result.observations |= kIntegrityFlagNativeJniRedirect;
        } else if (expected_fn_addr == 0U ||
                   normalize_fn_pointer(data_ptr) != normalize_fn_pointer(expected_fn_addr)) {
            const CodeAddressInfo info = classifier(data_ptr);
            if (!info.valid_exec && expected_fn_addr == 0U) result.partial = true;
            else if (expected_fn_addr == 0U && info.in_self_so) {}
            // An uninvoked native holds libart's art_jni_dlsym_lookup_stub, or, in a class loaded from an
            // app image, the primary boot image's JNI dlsym lookup trampoline in boot.oat.
            else if (allow_uninvoked_libart_stub && !info.is_writable_exec &&
                     (info.in_libart || info.is_boot_oat_jni_lookup_trampoline)) {}
            else result.observations |= kIntegrityFlagNativeJniRedirect |
                    resolve_target_anomaly_flags(data_ptr, info, false, resampler, nullptr, &result.partial);
        }
        const auto entry_ptr = read_unaligned<std::uintptr_t>(art_method_bytes, layout.entry_point_offset);
        const auto entry_info = entry_ptr ? classifier(entry_ptr) : CodeAddressInfo{};
        if (!entry_info.valid_exec) result.partial = true;
        else result.observations |= resolve_target_anomaly_flags(
                entry_ptr, entry_info, true, resampler, nullptr, &result.partial);
        return result;
    }

    MethodCheckResult verify_framework_native_method(
            const ArtMethodLayout &layout, const std::uint8_t *art_method_bytes,
            const AddressClassifier &classifier, const WritableExecResampler &resampler) {
        MethodCheckResult result;
        if (!layout.is_supported() || !art_method_bytes || !classifier) { result.partial = true; return result; }
        if ((read_unaligned<std::uint32_t>(art_method_bytes, layout.access_flags_offset) & kAccNative) == 0U) {
            result.observations |= kIntegrityFlagNativeJniRedirect;
        }
        for (const std::size_t off : {layout.entry_point_offset, layout.data_offset}) {
            const auto ptr = read_unaligned<std::uintptr_t>(art_method_bytes, off);
            const auto info = ptr ? classifier(ptr) : CodeAddressInfo{};
            if (!info.valid_exec) result.partial = true;
            else result.observations |= resolve_target_anomaly_flags(
                    ptr, info, off == layout.entry_point_offset, resampler, nullptr, &result.partial);
        }
        return result;
    }

    MethodCheckResult verify_managed_method(
            const ArtMethodLayout &layout, const std::uint8_t *art_method_bytes,
            const AddressClassifier &classifier, const int api_level,
            const WritableExecResampler &resampler) {
        MethodCheckResult result;
        if (!layout.is_supported() || !art_method_bytes || !classifier) { result.partial = true; return result; }
        const auto flags = read_unaligned<std::uint32_t>(art_method_bytes, layout.access_flags_offset);
        if ((flags & kAccNative) != 0U) result.observations |= kIntegrityFlagUnexpectedNative;
        // Matches AOSP art/runtime/art_method.h ArtMethod::IsCompilable(): intrinsics
        // overload upper bits, and JIT-Zygote SetPreCompiled() sets (kAccPreCompiled |
        // kAccCompileDontBother). kAccPreCompiled moved from 0x00200000 (API 30) to 0x00800000 (API 31+).
        const std::uint32_t precompiled_mask = precompiled_flag_mask(api_level);
        const bool compile_dont_bother =
                (flags & (kAccCompileDontBother | kAccIntrinsic | precompiled_mask)) == kAccCompileDontBother;
        if (compile_dont_bother) result.weak_signal_score += 1;
        const auto inspect_target = [&](std::uintptr_t address, bool entry) {
            const auto initial = address ? classifier(address) : CodeAddressInfo{};
            if (!initial.valid_exec) { result.partial = true; return; }
            CodeAddressInfo effective{};
            result.observations |= resolve_target_anomaly_flags(
                    address, initial, entry, resampler, &effective, &result.partial);
            if (entry && effective.is_generic_jni_trampoline) {
                result.observations |= kIntegrityFlagGenericJniTrampoline;
            }
            // AOSP art/runtime/jit/jit.cc: Jit::CompileMethod() skips !IsCompilable() methods.
            if (entry && compile_dont_bother && effective.in_valid_jit_cache) {
                result.observations |= kIntegrityFlagJitCompilerContradiction;
            }
        };
        inspect_target(read_unaligned<std::uintptr_t>(art_method_bytes, layout.entry_point_offset), true);
        // ART ArtMethod::PtrSizedFields::data_ is not a dispatch target for ordinary managed methods.
        if ((flags & kAccNative) != 0U) {
            inspect_target(read_unaligned<std::uintptr_t>(art_method_bytes, layout.data_offset), false);
        }
        return result;
    }

    std::uint32_t finalize_audit_flags(std::uint32_t observations, int total_weak_score) {
        std::uint32_t flags = observations;
        constexpr auto evidence = kIntegrityFlagNativeJniRedirect | kIntegrityFlagUnexpectedNative |
                kIntegrityFlagGenericJniTrampoline | kIntegrityFlagHookLibraryTarget |
                kIntegrityFlagSuspiciousExecMapping | kIntegrityFlagDeclaringClassMismatch |
                kIntegrityFlagCalibrationTampered | kIntegrityFlagWritableExecMapping |
                kIntegrityFlagJitCompilerContradiction;
        if (total_weak_score >= 2 && (flags & evidence) != 0U) {
            flags |= kIntegrityFlagWeakSignalCombo;
        }
        return flags;
    }

}  // namespace duckdetector::common
