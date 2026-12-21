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

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)

#include "common/pipe_memory_reader.h"
#include "common/witness_jni.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <initializer_list>
#include <sstream>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>

namespace duckdetector::common {
    namespace {
        using Snapshot = std::array<std::uint8_t, kMaxArtMethodStride>;
        constexpr std::size_t kMaxMapsBytes = 8U * 1024U * 1024U;

        std::uint32_t read_u32(const Snapshot &bytes, const std::size_t offset) {
            std::uint32_t value = 0U;
            std::memcpy(&value, bytes.data() + offset, sizeof(value));
            return value;
        }

        std::string read_proc_self_maps_syscall() {
            const int fd = static_cast<int>(::syscall(
                    __NR_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
            if (fd < 0) return {};
            std::string content;
            char buffer[4096];
            while (content.size() < kMaxMapsBytes) {
                const ssize_t got = ::syscall(__NR_read, fd, buffer, sizeof(buffer));
                if (got < 0) {
                    if (errno == EINTR) continue;
                    (void) ::syscall(__NR_close, fd);
                    return {};
                }
                if (got == 0) break;
                content.append(buffer, static_cast<std::size_t>(got));
            }
            (void) ::syscall(__NR_close, fd);
            return content.size() < kMaxMapsBytes ? content : std::string{};
        }

        AddressClassifier classifier_for(const std::vector<ArtCodeMapping> &ranges) {
            Dl_info self{};
            dladdr(reinterpret_cast<void *>(&audit_self_art_methods), &self);
            return [&ranges, base = self.dli_fbase](std::uintptr_t address) -> CodeAddressInfo {
                const auto lookup = normalize_code_lookup_address(address);
                const auto it = std::lower_bound(ranges.begin(), ranges.end(), lookup,
                        [](const ArtCodeMapping &r, std::uintptr_t v) { return r.end <= v; });
                if (it == ranges.end() || lookup < it->start) return {};
                Dl_info info{};
                const bool resolved = dladdr(reinterpret_cast<void *>(lookup), &info) != 0;
                // Only accept dli_sname when dladdr resolved the exact entry point address.
                const bool exact = resolved && info.dli_sname && info.dli_saddr &&
                        normalize_code_lookup_address(reinterpret_cast<std::uintptr_t>(info.dli_saddr)) == lookup;
                return classify_mapping_and_symbol(
                        it->path, exact ? info.dli_sname : "", true,
                        resolved && base && info.dli_fbase == base, it->writable);
            };
        }

        bool failed(JNIEnv *env) {
            if (!env->ExceptionCheck()) return false;
            env->ExceptionClear();
            return true;
        }

        struct MethodReader {
            JNIEnv *env;
            jfieldID field;
            PipeMemoryReader memory{};

            std::uintptr_t address(jobject reflected) const {
                if (!reflected) return 0;
                const auto raw = static_cast<std::uint64_t>(env->GetLongField(reflected, field));
                if (failed(env) || raw > UINTPTR_MAX || raw % sizeof(void *) != 0) return 0;
                return static_cast<std::uintptr_t>(raw);
            }

            std::uintptr_t lookup(jclass cls, jmethodID id, bool is_static) const {
                if (!id) return 0;
                jobject obj = env->ToReflectedMethod(cls, id, is_static ? JNI_TRUE : JNI_FALSE);
                if (failed(env) || !obj) return 0;
                const auto result = address(obj);
                env->DeleteLocalRef(obj);
                return result;
            }

            bool read(std::uintptr_t addr, std::size_t stride, Snapshot &out) {
                return addr != 0 && stride >= kMinArtMethodStride && stride <= out.size() &&
                       addr <= UINTPTR_MAX - (stride - 1) && memory.read(addr, stride, out.data());
            }
        };

        struct Audit {
            MethodReader &reader;
            const ArtMethodLayout &layout;
            const AddressClassifier &classify;
            jmethodID get_declared_constructors;
            jmethodID get_declared_methods;
            std::unordered_set<std::uintptr_t> known_native_addrs{};
            std::uint32_t flags = 0;
            int weak = 0;

            void merge(const MethodCheckResult &r) {
                flags |= r.observations;
                if (r.partial) flags |= kIntegrityFlagPartial;
                weak += r.weak_signal_score;
            }

            void check_native(std::uintptr_t addr, std::uintptr_t target, bool allow_stub = false) {
                if (addr != 0U) known_native_addrs.insert(addr);
                Snapshot s{};
                if (!reader.read(addr, layout.stride, s)) { flags |= kIntegrityFlagPartial; return; }
                merge(verify_native_jni_method(layout, s.data(), target, classify, allow_stub));
            }

            void check_framework_native(std::uintptr_t addr) {
                Snapshot s{};
                if (!reader.read(addr, layout.stride, s)) { flags |= kIntegrityFlagPartial; return; }
                merge(verify_framework_native_method(layout, s.data(), classify));
            }

            void check_managed(std::uintptr_t addr, std::uint32_t dc = 0U, bool check_dc = false) {
                Snapshot s{};
                if (!reader.read(addr, layout.stride, s)) { flags |= kIntegrityFlagPartial; return; }
                merge(verify_managed_method(layout, s.data(), dc, check_dc, classify));
            }

            void check_static_native_spec(jclass cls, const char *name, const char *sig,
                                          std::uintptr_t target, bool allow_stub) {
                const auto id = cls ? reader.env->GetStaticMethodID(cls, name, sig) : nullptr;
                if (!cls || failed(reader.env) || !id) { flags |= kIntegrityFlagPartial; return; }
                check_native(reader.lookup(cls, id, true), target, allow_stub);
            }

            int audit_array(jmethodID getter, jclass cls, bool &has_dc, std::uint32_t &expected_dc) {
                auto *env = reader.env;
                if (!getter) { flags |= kIntegrityFlagPartial; return 0; }
                auto array = static_cast<jobjectArray>(env->CallObjectMethod(cls, getter));
                if (failed(env) || !array) { flags |= kIntegrityFlagPartial; return 0; }
                const auto count = env->GetArrayLength(array);
                for (jsize i = 0; i < count; ++i) {
                    jobject elem = env->GetObjectArrayElement(array, i);
                    if (failed(env) || !elem) { flags |= kIntegrityFlagPartial; continue; }
                    const auto addr = reader.address(elem);
                    env->DeleteLocalRef(elem);
                    if (!addr) { flags |= kIntegrityFlagPartial; continue; }
                    if (known_native_addrs.contains(addr)) continue;
                    Snapshot s{};
                    if (!reader.read(addr, layout.stride, s)) { flags |= kIntegrityFlagPartial; continue; }
                    const auto acc = read_u32(s, layout.access_flags_offset);
                    if ((acc & kAccAbstract) != 0U) continue;
                    const bool check_dc = (acc & kAccSynthetic) == 0U && has_dc;
                    if ((acc & kAccSynthetic) == 0U && !has_dc) {
                        expected_dc = read_u32(s, layout.declaring_class_offset);
                        has_dc = true;
                    }
                    merge(verify_managed_method(layout, s.data(), expected_dc, check_dc, classify));
                }
                env->DeleteLocalRef(array);
                return count;
            }

            void audit_class_executables(jclass cls) {
                if (failed(reader.env) || !cls) { flags |= kIntegrityFlagPartial; return; }
                bool has_dc = false;
                std::uint32_t expected_dc = 0U;
                const int ctors = audit_array(get_declared_constructors, cls, has_dc, expected_dc);
                const int methods = audit_array(get_declared_methods, cls, has_dc, expected_dc);
                if (ctors == 0 && methods == 0) flags |= kIntegrityFlagPartial;
            }

            void audit_named_managed(jclass cls, bool is_static,
                                     std::initializer_list<std::pair<const char *, const char *>> specs) {
                auto *env = reader.env;
                if (failed(env) || !cls) { flags |= kIntegrityFlagPartial; return; }
                for (auto [name, sig] : specs) {
                    const auto id = is_static ? env->GetStaticMethodID(cls, name, sig)
                                              : env->GetMethodID(cls, name, sig);
                    if (failed(env) || !id) { flags |= kIntegrityFlagPartial; continue; }
                    check_managed(reader.lookup(cls, id, is_static));
                }
                env->DeleteLocalRef(cls);
            }
        };
    }  // namespace

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeA(JNIEnv *, jclass) {
        return 101;
    }

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeB(JNIEnv *, jclass) {
        return 202;
    }

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods(
            JNIEnv *env, jclass, jobjectArray cards);

    std::uint32_t audit_self_art_methods(JNIEnv *env, jobjectArray cards) {
        if (!env) return kIntegrityFlagUnavailable;
        const auto executable = env->FindClass("java/lang/reflect/Executable");
        if (failed(env) || !executable) return kIntegrityFlagUnsupported;
        const auto field = env->GetFieldID(executable, "artMethod", "J");
        if (failed(env) || !field) return kIntegrityFlagUnsupported;
        MethodReader reader{env, field};
        if (!reader.memory.available()) return kIntegrityFlagUnavailable;

        const auto anchor = env->FindClass("com/eltavine/duckdetector/core/native/ArtMethodAnchor");
        if (failed(env) || !anchor) return kIntegrityFlagUnavailable;
        constexpr std::array names{"anchorNormalA", "anchorNormalB", "anchorNativeA", "anchorNativeB"};
        constexpr std::array expected_vals{1, 2, 101, 202};
        std::vector<std::uintptr_t> addresses;
        std::uint32_t calibration_flags = kIntegrityFlagNone;
        for (std::size_t i = 0; i < names.size(); ++i) {
            const auto id = env->GetStaticMethodID(anchor, names[i], "()I");
            if (failed(env) || !id) return kIntegrityFlagUnavailable;
            const jint value = env->CallStaticIntMethod(anchor, id);
            if (failed(env) || value != expected_vals[i]) calibration_flags |= kIntegrityFlagCalibrationTampered;
            addresses.push_back(reader.lookup(anchor, id, true));
        }
        const auto stride = infer_art_method_stride(addresses);
        if (!stride) return kIntegrityFlagUnsupported | calibration_flags;
        std::array<Snapshot, names.size()> samples{};
        for (std::size_t i = 0; i < samples.size(); ++i) {
            if (!reader.read(addresses[i], stride, samples[i])) return kIntegrityFlagUnavailable | calibration_flags;
        }
        const std::string maps_text = read_proc_self_maps_syscall();
        if (maps_text.empty()) return kIntegrityFlagUnavailable | calibration_flags;
        std::istringstream maps_stream(maps_text);
        const auto mappings = read_art_code_mappings(maps_stream);
        if (mappings.empty()) return kIntegrityFlagUnavailable | calibration_flags;
        const auto classify = classifier_for(mappings);
        const auto fn_a = reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeA);
        const auto fn_b = reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeB);
        const auto layout = infer_art_method_layout_from_memory(
                samples[0].data(), samples[1].data(), samples[2].data(), samples[3].data(),
                stride, fn_a, fn_b, classify);
        if (!layout.is_supported()) return kIntegrityFlagUnsupported | calibration_flags | layout.calibration_observations;

        const auto cls_class = env->FindClass("java/lang/Class");
        if (failed(env) || !cls_class) return kIntegrityFlagUnavailable | calibration_flags;
        auto ctors_id = env->GetMethodID(cls_class, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;");
        if (failed(env)) ctors_id = nullptr;
        auto methods_id = env->GetMethodID(cls_class, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
        if (failed(env)) methods_id = nullptr;

        Audit audit{reader, layout, classify, ctors_id, methods_id, {}, 0, 0};
        audit.flags |= calibration_flags | layout.calibration_observations;
        const auto anchor_dc = read_u32(samples[0], layout.declaring_class_offset);
        audit.check_managed(addresses[0], anchor_dc, true);
        audit.check_managed(addresses[1], anchor_dc, true);
        audit.check_native(addresses[2], fn_a);
        audit.check_native(addresses[3], fn_b);

        if (const auto bridge = env->FindClass("com/eltavine/duckdetector/core/native/NativeArtMethodIntegrityBridge");
            !failed(env) && bridge) {
            audit.check_static_native_spec(bridge, "nativeAuditSelfArtMethods", "([Ljava/lang/Class;)I",
                    reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods), false);
            env->DeleteLocalRef(bridge);
        } else audit.flags |= kIntegrityFlagPartial;

        if (const auto w = env->FindClass("com/eltavine/duckdetector/core/native/NativeWitnessBridge"); !failed(env) && w) {
            audit.check_static_native_spec(w, "nativeBeginEpoch", "(J)V", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeBeginEpoch), true);
            audit.check_static_native_spec(w, "nativeSessionId", "()J", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSessionId), true);
            audit.check_static_native_spec(w, "nativeSignClaim", "([B)[B", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSignClaim), true);
            audit.check_static_native_spec(w, "nativeVerifyClaim", "([B[B)I", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeVerifyClaim), true);
            audit.check_static_native_spec(w, "nativeReconcileClaim", "(Ljava/lang/String;JI)I", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeReconcileClaim), true);
            audit.check_static_native_spec(w, "nativeRenderSealPixels", "(JIIII)[B", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeRenderSealPixels), true);
            audit.check_static_native_spec(w, "nativeSealExportEnvelope", "([BJII)Ljava/lang/String;", reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSealExportEnvelope), true);
            env->DeleteLocalRef(w);
        } else audit.flags |= kIntegrityFlagPartial;

        audit.audit_named_managed(env->FindClass("java/lang/ClassLoader"), false, {
                {"loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"},
                {"loadClass", "(Ljava/lang/String;Z)Ljava/lang/Class;"},
        });
        audit.audit_named_managed(cls_class, false, {
                {"getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;"},
                {"getDeclaredMethods", "()[Ljava/lang/reflect/Method;"},
        });
        audit.audit_named_managed(env->FindClass("java/lang/Thread"), true, {
                {"getAllStackTraces", "()Ljava/util/Map;"},
        });
        if (const auto field_cls = env->FindClass("java/lang/reflect/Field"); !failed(env) && field_cls) {
            const auto set_id = env->GetMethodID(field_cls, "set", "(Ljava/lang/Object;Ljava/lang/Object;)V");
            if (failed(env) || !set_id) audit.flags |= kIntegrityFlagPartial;
            else audit.check_framework_native(reader.lookup(field_cls, set_id, false));
            env->DeleteLocalRef(field_cls);
        } else audit.flags |= kIntegrityFlagPartial;

        const jsize count = cards ? env->GetArrayLength(cards) : 0;
        std::vector<jclass> seen;
        for (jsize i = 0; i < count; ++i) {
            auto target = static_cast<jclass>(env->GetObjectArrayElement(cards, i));
            if (failed(env) || !target) { audit.flags |= kIntegrityFlagPartial; continue; }
            const bool dup = std::any_of(seen.begin(), seen.end(),
                    [env, target](jclass prev) { return env->IsSameObject(prev, target) == JNI_TRUE; });
            if (dup) { env->DeleteLocalRef(target); continue; }
            seen.push_back(target);
            audit.audit_class_executables(target);
        }
        for (jclass ref : seen) env->DeleteLocalRef(ref);
        return finalize_audit_flags(audit.flags, audit.weak);
    }

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods(
            JNIEnv *env, jclass, jobjectArray cards) {
        try {
            return static_cast<jint>(audit_self_art_methods(env, cards));
        } catch (...) {
            return kIntegrityFlagUnavailable;
        }
    }
}  // namespace duckdetector::common

#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
