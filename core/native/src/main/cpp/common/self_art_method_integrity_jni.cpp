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

#include <cstdio>
#include <dlfcn.h>
#include <string>
#include <utility>
#include <vector>

namespace duckdetector::common {
    namespace {

        struct MapsRegion {
            std::uintptr_t start = 0U;
            std::uintptr_t end = 0U;
            bool executable = false;
            std::string name;
        };

        std::vector<MapsRegion> read_self_maps() {
            std::vector<MapsRegion> regions;
            FILE *maps = std::fopen("/proc/self/maps", "r");
            if (maps == nullptr) {
                return regions;
            }
            char line[1024];
            while (std::fgets(line, sizeof(line), maps) != nullptr) {
                unsigned long long start = 0;
                unsigned long long end = 0;
                char perms[5] = {};
                char name[512] = {};
                const int parsed = std::sscanf(
                        line, "%llx-%llx %4s %*s %*s %*s %511[^\n]",
                        &start, &end, perms, name);
                if (parsed < 3) {
                    continue;
                }
                regions.push_back(MapsRegion{
                        .start = static_cast<std::uintptr_t>(start),
                        .end = static_cast<std::uintptr_t>(end),
                        .executable = perms[2] == 'x',
                        .name = parsed >= 4 ? std::string(name) : std::string(),
                });
            }
            std::fclose(maps);
            return regions;
        }

        void *self_so_base_address() {
            Dl_info info{};
            if (dladdr(reinterpret_cast<void *>(&audit_self_art_methods), &info) != 0) {
                return info.dli_fbase;
            }
            return nullptr;
        }

        AddressClassifier make_live_classifier(const std::vector<MapsRegion> &regions, void *self_base) {
            return [&regions, self_base](const std::uintptr_t address) -> CodeAddressInfo {
                Dl_info dl{};
                const bool has_dl = dladdr(reinterpret_cast<void *>(address), &dl) != 0;
                const bool in_self = has_dl && self_base != nullptr && dl.dli_fbase == self_base;
                std::string_view sym = (has_dl && dl.dli_sname != nullptr) ? dl.dli_sname : "";
                for (const auto &region: regions) {
                    if (address >= region.start && address < region.end) {
                        return classify_mapping_and_symbol(
                                region.name, sym, region.executable, in_self);
                    }
                }
                const std::string_view fname =
                        (has_dl && dl.dli_fname != nullptr) ? dl.dli_fname : "";
                return classify_mapping_and_symbol(fname, sym, false, in_self);
            };
        }

        void clear_exception(JNIEnv *env) {
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        }

        const std::uint8_t *resolve_reflected_art_method_bytes(
                JNIEnv *env, jobject reflected, jfieldID art_method_fid) {
            if (reflected == nullptr) return nullptr;
            if (art_method_fid != nullptr) {
                const jlong addr = env->GetLongField(reflected, art_method_fid);
                clear_exception(env);
                if (addr != 0) {
                    return reinterpret_cast<const std::uint8_t *>(static_cast<std::uintptr_t>(addr));
                }
            }
            jmethodID mid = env->FromReflectedMethod(reflected);
            clear_exception(env);
            return mid != nullptr ? reinterpret_cast<const std::uint8_t *>(mid) : nullptr;
        }

        const std::uint8_t *resolve_method_bytes(
                JNIEnv *env, jclass clazz, jmethodID mid,
                const bool is_static, jfieldID art_method_fid) {
            if (mid == nullptr) return nullptr;
            if (clazz != nullptr && art_method_fid != nullptr) {
                jobject reflected = env->ToReflectedMethod(
                        clazz, mid, is_static ? JNI_TRUE : JNI_FALSE);
                clear_exception(env);
                if (reflected != nullptr) {
                    const std::uint8_t *resolved =
                            resolve_reflected_art_method_bytes(env, reflected, art_method_fid);
                    env->DeleteLocalRef(reflected);
                    if (resolved != nullptr) return resolved;
                }
            }
            return reinterpret_cast<const std::uint8_t *>(mid);
        }

        void audit_managed_class_methods(
                JNIEnv *env, jclass clazz, jfieldID art_method_fid,
                const ArtMethodLayout &layout, const AddressClassifier &classifier,
                const std::vector<std::pair<const char *, const char *>> &methods,
                std::uint32_t &high_flags, int &weak_score) {
            if (clazz == nullptr) return;
            for (const auto &[name, sig]: methods) {
                jmethodID mid = env->GetMethodID(clazz, name, sig);
                clear_exception(env);
                if (mid == nullptr) continue;
                const auto res = verify_managed_method(
                        layout, resolve_method_bytes(env, clazz, mid, false, art_method_fid),
                        0U, false, classifier);
                high_flags |= res.high_confidence_flags;
                weak_score += res.weak_signal_score;
            }
        }

        void audit_managed_class_constructors(
                JNIEnv *env, jclass clazz, jmethodID get_declared_ctors, jfieldID art_method_fid,
                const ArtMethodLayout &layout, const AddressClassifier &classifier,
                std::uint32_t &high_flags, int &weak_score) {
            if (clazz == nullptr || get_declared_ctors == nullptr) return;
            auto ctors_arr = static_cast<jobjectArray>(
                    env->CallObjectMethod(clazz, get_declared_ctors));
            clear_exception(env);
            if (ctors_arr == nullptr) return;
            const jsize count = env->GetArrayLength(ctors_arr);
            for (jsize i = 0; i < count; ++i) {
                jobject ctor = env->GetObjectArrayElement(ctors_arr, i);
                if (ctor != nullptr) {
                    const std::uint8_t *bytes =
                            resolve_reflected_art_method_bytes(env, ctor, art_method_fid);
                    const auto res = verify_managed_method(layout, bytes, 0U, false, classifier);
                    high_flags |= res.high_confidence_flags;
                    weak_score += res.weak_signal_score;
                    env->DeleteLocalRef(ctor);
                }
            }
            env->DeleteLocalRef(ctors_arr);
        }

    }  // namespace

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeA(
            JNIEnv *,
            jclass
    ) {
        return 101;
    }

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeB(
            JNIEnv *,
            jclass
    ) {
        return 202;
    }

    std::uint32_t audit_self_art_methods(JNIEnv *env, jobjectArray extra_card_model_classes) {
        if (env == nullptr) {
            return kIntegrityFlagUnsupported;
        }
        jfieldID art_method_fid = nullptr;
        if (jclass exec_cls = env->FindClass("java/lang/reflect/Executable")) {
            art_method_fid = env->GetFieldID(exec_cls, "artMethod", "J");
            clear_exception(env);
            env->DeleteLocalRef(exec_cls);
        }
        clear_exception(env);

        jclass anchor_cls = env->FindClass("com/eltavine/duckdetector/core/native/ArtMethodAnchor");
        clear_exception(env);
        if (anchor_cls == nullptr) {
            return kIntegrityFlagUnsupported;
        }

        jmethodID m_norm_a = env->GetStaticMethodID(anchor_cls, "anchorNormalA", "()I");
        jmethodID m_norm_b = env->GetStaticMethodID(anchor_cls, "anchorNormalB", "()I");
        jmethodID m_nat_a = env->GetStaticMethodID(anchor_cls, "anchorNativeA", "()I");
        jmethodID m_nat_b = env->GetStaticMethodID(anchor_cls, "anchorNativeB", "()I");
        clear_exception(env);
        if (m_norm_a == nullptr || m_norm_b == nullptr || m_nat_a == nullptr || m_nat_b == nullptr) {
            env->DeleteLocalRef(anchor_cls);
            return kIntegrityFlagUnsupported;
        }

        // Invoke both static JNI anchors once so ART resolves and populates their data_ pointers
        // via static JNI binding without requiring dynamic RegisterNatives.
        (void) env->CallStaticIntMethod(anchor_cls, m_nat_a);
        clear_exception(env);
        (void) env->CallStaticIntMethod(anchor_cls, m_nat_b);
        clear_exception(env);

        jclass cls_class = env->FindClass("java/lang/Class");
        jmethodID get_declared = cls_class != nullptr
                ? env->GetMethodID(cls_class, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;")
                : nullptr;
        jmethodID get_declared_ctors = cls_class != nullptr
                ? env->GetMethodID(cls_class, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;")
                : nullptr;
        clear_exception(env);
        std::vector<std::uintptr_t> anchor_addrs;
        if (get_declared != nullptr) {
            auto methods_arr = static_cast<jobjectArray>(env->CallObjectMethod(anchor_cls, get_declared));
            clear_exception(env);
            if (methods_arr != nullptr) {
                const jsize count = env->GetArrayLength(methods_arr);
                for (jsize i = 0; i < count; ++i) {
                    jobject m = env->GetObjectArrayElement(methods_arr, i);
                    if (m != nullptr) {
                        const auto *bytes = resolve_reflected_art_method_bytes(env, m, art_method_fid);
                        if (bytes != nullptr) {
                            anchor_addrs.push_back(reinterpret_cast<std::uintptr_t>(bytes));
                        }
                        env->DeleteLocalRef(m);
                    }
                }
                env->DeleteLocalRef(methods_arr);
            }
        }
        if (cls_class != nullptr) {
            env->DeleteLocalRef(cls_class);
        }

        const std::size_t stride = infer_art_method_stride(anchor_addrs);
        const auto regions = read_self_maps();
        const auto classifier = make_live_classifier(regions, self_so_base_address());
        const auto fn_a = reinterpret_cast<std::uintptr_t>(
                &Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeA);
        const auto fn_b = reinterpret_cast<std::uintptr_t>(
                &Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeB);
        const std::uint8_t *bytes_norm_a = resolve_method_bytes(env, anchor_cls, m_norm_a, true, art_method_fid);
        const std::uint8_t *bytes_norm_b = resolve_method_bytes(env, anchor_cls, m_norm_b, true, art_method_fid);
        const std::uint8_t *bytes_nat_a = resolve_method_bytes(env, anchor_cls, m_nat_a, true, art_method_fid);
        const std::uint8_t *bytes_nat_b = resolve_method_bytes(env, anchor_cls, m_nat_b, true, art_method_fid);
        env->DeleteLocalRef(anchor_cls);

        const ArtMethodLayout layout = infer_art_method_layout_from_memory(
                bytes_norm_a, bytes_norm_b, bytes_nat_a, bytes_nat_b,
                stride, fn_a, fn_b, classifier);
        if (!layout.is_supported()) {
            return kIntegrityFlagUnsupported;
        }

        std::uint32_t high_flags = kIntegrityFlagNone;
        int weak_score = 0;

        // Track A: verify own critical external JNI entry points.
        high_flags |= verify_native_jni_method(layout, bytes_nat_a, fn_a, classifier)
                              .high_confidence_flags;
        high_flags |= verify_native_jni_method(layout, bytes_nat_b, fn_b, classifier)
                              .high_confidence_flags;
        if (jclass bridge_cls = env->FindClass(
                    "com/eltavine/duckdetector/core/native/NativeArtMethodIntegrityBridge")) {
            jmethodID audit_mid = env->GetStaticMethodID(
                    bridge_cls, "nativeAuditSelfArtMethods", "([Ljava/lang/Class;)I");
            clear_exception(env);
            if (audit_mid != nullptr) {
                const auto *audit_bytes = resolve_method_bytes(
                        env, bridge_cls, audit_mid, true, art_method_fid);
                high_flags |= verify_native_jni_method(
                        layout, audit_bytes, 0U, classifier).high_confidence_flags;
            }
            env->DeleteLocalRef(bridge_cls);
        }
        clear_exception(env);

        // Track B: verify DetectorStatus, ClassLoader.loadClass, and *CardModel methods & ctors.
        if (jclass status_cls = env->FindClass(
                    "com/eltavine/duckdetector/core/evidence/DetectorStatus")) {
            audit_managed_class_constructors(
                    env, status_cls, get_declared_ctors, art_method_fid,
                    layout, classifier, high_flags, weak_score);
            audit_managed_class_methods(
                    env, status_cls, art_method_fid, layout, classifier,
                    {
                            {"getSeverity", "()Lcom/eltavine/duckdetector/core/evidence/DetectionSeverity;"},
                            {"getInfoKind", "()Lcom/eltavine/duckdetector/core/evidence/InfoKind;"},
                    },
                    high_flags, weak_score);
            env->DeleteLocalRef(status_cls);
        }
        clear_exception(env);

        if (jclass loader_cls = env->FindClass("java/lang/ClassLoader")) {
            audit_managed_class_methods(
                    env, loader_cls, art_method_fid, layout, classifier,
                    {
                            {"loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"},
                            {"loadClass", "(Ljava/lang/String;Z)Ljava/lang/Class;"},
                    },
                    high_flags, weak_score);
            env->DeleteLocalRef(loader_cls);
        }
        clear_exception(env);

        if (extra_card_model_classes != nullptr) {
            const jsize count = env->GetArrayLength(extra_card_model_classes);
            for (jsize i = 0; i < count; ++i) {
                auto card_cls = static_cast<jclass>(
                        env->GetObjectArrayElement(extra_card_model_classes, i));
                if (card_cls != nullptr) {
                    audit_managed_class_constructors(
                            env, card_cls, get_declared_ctors, art_method_fid,
                            layout, classifier, high_flags, weak_score);
                    audit_managed_class_methods(
                            env, card_cls, art_method_fid, layout, classifier,
                            {
                                    {"getStatus", "()Lcom/eltavine/duckdetector/core/evidence/DetectorStatus;"},
                                    {"getVerdict", "()Ljava/lang/String;"},
                                    {"getSummary", "()Ljava/lang/String;"},
                                    {"getFindingDetail", "()Ljava/lang/String;"},
                            },
                            high_flags, weak_score);
                    env->DeleteLocalRef(card_cls);
                }
            }
        }

        return finalize_audit_flags(high_flags, weak_score);
    }

    extern "C" JNIEXPORT jint JNICALL
    Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods(
            JNIEnv *env,
            jclass,
            jobjectArray extra_card_model_classes
    ) {
        return static_cast<jint>(audit_self_art_methods(env, extra_card_model_classes));
    }

}  // namespace duckdetector::common

#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
