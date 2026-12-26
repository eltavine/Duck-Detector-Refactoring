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
#include "common/fail_stop.h"
#include "common/self_art_method_integrity_maps.h"

#include <algorithm>
#if defined(__ANDROID__)
#include <android/api-level.h>
#endif
#include <array>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <sstream>
#include <string>
#include <unordered_set>
#include <utility>

namespace duckdetector::common {
    namespace {
        using Snapshot = std::array<std::uint8_t, kMaxArtMethodStride>;

        std::uint32_t read_u32(const Snapshot &bytes, const std::size_t offset) {
            std::uint32_t value = 0U;
            std::memcpy(&value, bytes.data() + offset, sizeof(value));
            return value;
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
            int api_level;
            jmethodID get_declared_constructors;
            jmethodID get_declared_methods;
            bool enforce_managed_hook_fail_stop;
            std::unordered_set<std::uintptr_t> known_native_addrs{};
            std::vector<ArtCodeMapping> fresh_mappings{};
            AddressClassifier fresh_classify{};
            bool fresh_attempted = false;
            std::uint32_t flags = 0, target_flags = 0;
            int weak = 0, target_weak = 0;

            void merge(const MethodCheckResult &r, bool card_scope = false) {
                auto &dst = card_scope ? target_flags : flags;
                auto &dst_weak = card_scope ? target_weak : weak;
                dst |= r.observations;
                if (r.partial) dst |= kIntegrityFlagPartial;
                dst_weak += r.weak_signal_score;
            }

            const AddressClassifier *ensure_fresh_classifier() {
                if (!fresh_attempted) {
                    fresh_attempted = true;
                    // Brief pause lets ART's single-view JIT RX->RWX->RX update finish.
                    const timespec pause{0, 2'000'000L};
                    nanosleep(&pause, nullptr);
                    const std::string text = read_art_proc_self_maps_syscall();
                    if (!text.empty()) {
                        std::istringstream stream(text);
                        fresh_mappings = read_art_code_mappings(stream);
                        if (!fresh_mappings.empty()) fresh_classify = make_art_address_classifier(fresh_mappings);
                    }
                }
                return fresh_classify ? &fresh_classify : nullptr;
            }

            WritableExecResampler resampler_for(std::uintptr_t method_addr) {
                return [this, method_addr](bool is_entry, std::uintptr_t initial_addr)
                        -> std::optional<FreshTargetSample> {
                    const auto *fc = ensure_fresh_classifier();
                    if (!fc) return std::nullopt;
                    Snapshot fresh_bytes{};
                    if (!reader.read(method_addr, layout.stride, fresh_bytes)) return std::nullopt;
                    const auto off = is_entry ? layout.entry_point_offset : layout.data_offset;
                    std::uintptr_t fresh_addr = 0U;
                    std::memcpy(&fresh_addr, fresh_bytes.data() + off, sizeof(fresh_addr));
                    const auto fresh_init = (*fc)(initial_addr);
                    const auto fresh_target = fresh_addr == initial_addr ? fresh_init
                            : (fresh_addr ? (*fc)(fresh_addr) : CodeAddressInfo{});
                    return FreshTargetSample{fresh_addr, fresh_target, fresh_init};
                };
            }

            void check_native(std::uintptr_t addr, std::uintptr_t target, bool allow_stub = false) {
                if (addr != 0U) known_native_addrs.insert(addr);
                Snapshot s{};
                if (!reader.read(addr, layout.stride, s)) { flags |= kIntegrityFlagPartial; return; }
                merge(verify_native_jni_method(layout, s.data(), target, classify, allow_stub, resampler_for(addr)));
            }

            void check_framework_native(std::uintptr_t addr) {
                Snapshot s{};
                if (!reader.read(addr, layout.stride, s)) { flags |= kIntegrityFlagPartial; return; }
                merge(verify_framework_native_method(layout, s.data(), classify, resampler_for(addr)));
            }

            void check_managed(std::uintptr_t addr, bool card_scope = false) {
                Snapshot s{};
                if (!reader.read(addr, layout.stride, s)) {
                    (card_scope ? target_flags : flags) |= kIntegrityFlagPartial;
                    return;
                }
                merge(verify_managed_method(layout, s.data(), classify, api_level, resampler_for(addr)), card_scope);
            }

            void check_static_native_spec(jclass cls, const char *name, const char *sig,
                                          std::uintptr_t target, bool allow_stub) {
                const auto id = cls ? reader.env->GetStaticMethodID(cls, name, sig) : nullptr;
                if (!cls || failed(reader.env) || !id) { flags |= kIntegrityFlagPartial; return; }
                check_native(reader.lookup(cls, id, true), target, allow_stub);
            }

            int audit_array(jmethodID getter, jclass cls, bool card_scope) {
                auto *env = reader.env;
                auto &dst = card_scope ? target_flags : flags;
                if (!getter) { dst |= kIntegrityFlagPartial; return 0; }
                auto array = static_cast<jobjectArray>(env->CallObjectMethod(cls, getter));
                if (failed(env) || !array) { dst |= kIntegrityFlagPartial; return 0; }
                const auto count = env->GetArrayLength(array);
                for (jsize i = 0; i < count; ++i) {
                    jobject elem = env->GetObjectArrayElement(array, i);
                    if (failed(env) || !elem) { dst |= kIntegrityFlagPartial; continue; }
                    const auto addr = reader.address(elem);
                    env->DeleteLocalRef(elem);
                    if (!addr) { dst |= kIntegrityFlagPartial; continue; }
                    if (!card_scope && known_native_addrs.contains(addr)) continue;
                    Snapshot s{};
                    if (!reader.read(addr, layout.stride, s)) { dst |= kIntegrityFlagPartial; continue; }
                    if ((read_u32(s, layout.access_flags_offset) & kAccAbstract) != 0U) continue;
                    const auto result = verify_managed_method(layout, s.data(), classify, api_level, resampler_for(addr));
                    // Only app-owned classes passed to the scoped audit reach this path.
                    // Their managed methods cannot legitimately become JNI methods.
                    if (enforce_managed_hook_fail_stop && fail_stop_enabled() &&
                        (result.observations & (kIntegrityFlagUnexpectedNative | kIntegrityFlagGenericJniTrampoline)) != 0U) {
                        fail_stop();
                    }
                    merge(result, card_scope);
                }
                env->DeleteLocalRef(array);
                return count;
            }

            void audit_class_executables(jclass cls, bool card_scope) {
                if (failed(reader.env) || !cls) {
                    (card_scope ? target_flags : flags) |= kIntegrityFlagPartial;
                    return;
                }
                const int ctors = audit_array(get_declared_constructors, cls, card_scope);
                const int methods = audit_array(get_declared_methods, cls, card_scope);
                if (ctors == 0 && methods == 0) (card_scope ? target_flags : flags) |= kIntegrityFlagPartial;
            }

            void audit_class_list(jobjectArray array, bool card_scope) {
                auto *env = reader.env;
                const jsize count = array ? env->GetArrayLength(array) : 0;
                std::vector<jclass> seen;
                for (jsize i = 0; i < count; ++i) {
                    auto target = static_cast<jclass>(env->GetObjectArrayElement(array, i));
                    if (failed(env) || !target) {
                        (card_scope ? target_flags : flags) |= kIntegrityFlagPartial;
                        continue;
                    }
                    const bool dup = std::any_of(seen.begin(), seen.end(),
                            [env, target](jclass prev) { return env->IsSameObject(prev, target) == JNI_TRUE; });
                    if (dup) { env->DeleteLocalRef(target); continue; }
                    seen.push_back(target);
                    audit_class_executables(target, card_scope);
                }
                for (jclass ref : seen) env->DeleteLocalRef(ref);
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
    extern "C" JNIEXPORT jlong JNICALL
    Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethodsScoped(
            JNIEnv *env, jclass, jobjectArray shared_classes, jobjectArray card_classes);

    ScopedArtAuditResult audit_self_art_methods_scoped(
            JNIEnv *env, jobjectArray shared_classes, jobjectArray card_classes,
            bool enforce_managed_hook_fail_stop) {
        const auto both = [](std::uint32_t f) { return ScopedArtAuditResult{f, f}; };
        if (!env) return both(kIntegrityFlagUnavailable);
        const auto executable = env->FindClass("java/lang/reflect/Executable");
        if (failed(env) || !executable) return both(kIntegrityFlagUnsupported);
        const auto field = env->GetFieldID(executable, "artMethod", "J");
        if (failed(env) || !field) return both(kIntegrityFlagUnsupported);
        MethodReader reader{env, field};
        if (!reader.memory.available()) return both(kIntegrityFlagUnavailable);

        const auto anchor = env->FindClass("com/eltavine/duckdetector/core/native/ArtMethodAnchor");
        if (failed(env) || !anchor) return both(kIntegrityFlagUnavailable);
        constexpr std::array names{"anchorNormalA", "anchorNormalB", "anchorNativeA", "anchorNativeB"};
        constexpr std::array expected_vals{1, 2, 101, 202};
        std::vector<std::uintptr_t> addresses;
        std::uint32_t calibration_flags = kIntegrityFlagNone;
        for (std::size_t i = 0; i < names.size(); ++i) {
            const auto id = env->GetStaticMethodID(anchor, names[i], "()I");
            if (failed(env) || !id) return both(kIntegrityFlagUnavailable);
            if (env->CallStaticIntMethod(anchor, id) != expected_vals[i] || failed(env)) {
                calibration_flags |= kIntegrityFlagCalibrationTampered;
            }
            addresses.push_back(reader.lookup(anchor, id, true));
        }
        const auto stride = infer_art_method_stride(addresses);
        if (!stride) return both(kIntegrityFlagUnsupported | calibration_flags);
        std::array<Snapshot, names.size()> samples{};
        for (std::size_t i = 0; i < samples.size(); ++i) {
            if (!reader.read(addresses[i], stride, samples[i])) return both(kIntegrityFlagUnavailable | calibration_flags);
        }
        const std::string maps_text = read_art_proc_self_maps_syscall();
        if (maps_text.empty()) return both(kIntegrityFlagUnavailable | calibration_flags);
        std::istringstream maps_stream(maps_text);
        const auto mappings = read_art_code_mappings(maps_stream);
        if (mappings.empty()) return both(kIntegrityFlagUnavailable | calibration_flags);
        const auto classify = make_art_address_classifier(mappings);
        const auto fn_a = reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeA);
        const auto fn_b = reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeB);
        const auto layout = infer_art_method_layout_from_memory(
                samples[0].data(), samples[1].data(), samples[2].data(), samples[3].data(),
                stride, fn_a, fn_b, classify);
        if (!layout.is_supported()) return both(kIntegrityFlagUnsupported | calibration_flags | layout.calibration_observations);

        const auto cls_class = env->FindClass("java/lang/Class");
        if (failed(env) || !cls_class) return both(kIntegrityFlagUnavailable | calibration_flags);
        auto ctors_id = env->GetMethodID(cls_class, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;");
        if (failed(env)) ctors_id = nullptr;
        auto methods_id = env->GetMethodID(cls_class, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
        if (failed(env)) methods_id = nullptr;

#if defined(__ANDROID__)
        const int api_level = android_get_device_api_level();
#else
        const int api_level = 0;
#endif
        Audit audit{reader, layout, classify, api_level, ctors_id, methods_id, enforce_managed_hook_fail_stop};
        std::uint32_t refreshed_cal = layout.calibration_observations;
        if ((refreshed_cal & kIntegrityFlagWritableExecMapping) != 0U) {
            refreshed_cal = kIntegrityFlagNone;
            for (std::size_t i = 0; i < samples.size(); ++i) {
                std::uintptr_t entry = 0U;
                std::memcpy(&entry, samples[i].data() + layout.entry_point_offset, sizeof(entry));
                bool partial = false;
                const auto anomalies = resolve_target_anomaly_flags(
                        entry, entry ? classify(entry) : CodeAddressInfo{}, true,
                        audit.resampler_for(addresses[i]), nullptr, &partial);
                if (partial) audit.flags |= kIntegrityFlagPartial;
                if (anomalies != kIntegrityFlagNone) refreshed_cal |= kIntegrityFlagCalibrationTampered | anomalies;
            }
        }
        audit.flags |= calibration_flags | refreshed_cal;
        audit.check_managed(addresses[0]);
        audit.check_managed(addresses[1]);
        audit.check_native(addresses[2], fn_a);
        audit.check_native(addresses[3], fn_b);

        if (const auto bridge = env->FindClass("com/eltavine/duckdetector/core/native/NativeArtMethodIntegrityBridge");
            !failed(env) && bridge) {
            audit.check_static_native_spec(bridge, "nativeAuditSelfArtMethods", "([Ljava/lang/Class;)I",
                    reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods), true);
            audit.check_static_native_spec(bridge, "nativeAuditSelfArtMethodsScoped", "([Ljava/lang/Class;[Ljava/lang/Class;)J",
                    reinterpret_cast<std::uintptr_t>(&Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethodsScoped), true);
            env->DeleteLocalRef(bridge);
        } else audit.flags |= kIntegrityFlagPartial;

        audit.audit_named_managed(env->FindClass("java/lang/ClassLoader"), false, {
                {"loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"},
                {"loadClass", "(Ljava/lang/String;Z)Ljava/lang/Class;"},
        });
        audit.audit_named_managed(cls_class, false, {
                {"getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;"},
                {"getDeclaredMethods", "()[Ljava/lang/reflect/Method;"},
        });
        audit.audit_named_managed(env->FindClass("java/lang/Thread"), true, {{"getAllStackTraces", "()Ljava/util/Map;"}});
        if (const auto field_cls = env->FindClass("java/lang/reflect/Field"); !failed(env) && field_cls) {
            const auto set_id = env->GetMethodID(field_cls, "set", "(Ljava/lang/Object;Ljava/lang/Object;)V");
            if (failed(env) || !set_id) audit.flags |= kIntegrityFlagPartial;
            else audit.check_framework_native(reader.lookup(field_cls, set_id, false));
            env->DeleteLocalRef(field_cls);
        } else audit.flags |= kIntegrityFlagPartial;

        audit.audit_class_list(shared_classes, false);
        audit.audit_class_list(card_classes, true);
        return {finalize_audit_flags(audit.flags, audit.weak),
                finalize_audit_flags(audit.target_flags, audit.target_weak)};
    }

    std::uint32_t audit_self_art_methods(JNIEnv *env, jobjectArray cards) {
        const auto scoped = audit_self_art_methods_scoped(env, nullptr, cards);
        return scoped.shared_flags | scoped.target_flags;
    }

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods(
            JNIEnv *env, jclass, jobjectArray cards) {
        try { return static_cast<jint>(audit_self_art_methods(env, cards)); }
        catch (...) { return kIntegrityFlagUnavailable; }
    }

    extern "C" JNIEXPORT jlong JNICALL
    Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethodsScoped(
            JNIEnv *env, jclass, jobjectArray shared_classes, jobjectArray card_classes) {
        try {
            const auto r = audit_self_art_methods_scoped(env, shared_classes, card_classes, true);
            return static_cast<jlong>((static_cast<std::uint64_t>(r.target_flags) << 32U) | r.shared_flags);
        } catch (...) {
            constexpr auto u = static_cast<std::uint64_t>(kIntegrityFlagUnavailable);
            return static_cast<jlong>((u << 32U) | u);
        }
    }
}  // namespace duckdetector::common
#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
