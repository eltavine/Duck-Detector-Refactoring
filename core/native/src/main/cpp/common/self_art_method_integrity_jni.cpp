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

#include <algorithm>
#include <array>
#include <dlfcn.h>
#include <fstream>
#include <initializer_list>
#include <string>
#include <utility>

namespace duckdetector::common {
    namespace {
        using Snapshot = std::array<std::uint8_t, kMaxArtMethodStride>;

        AddressClassifier classifier_for(const std::vector<ArtCodeMapping> &ranges) {
            Dl_info self{};
            dladdr(reinterpret_cast<void *>(&audit_self_art_methods), &self);
            return [&ranges, base = self.dli_fbase](std::uintptr_t address) -> CodeAddressInfo {
                const auto it = std::lower_bound(ranges.begin(), ranges.end(), address,
                        [](const ArtCodeMapping &range, std::uintptr_t value) { return range.end <= value; });
                if (it == ranges.end() || address < it->start) return {};
                Dl_info info{};
                const bool resolved = dladdr(reinterpret_cast<void *>(address), &info) != 0;
                return classify_mapping_and_symbol(
                        it->path, resolved && info.dli_sname ? info.dli_sname : "", true,
                        resolved && base && info.dli_fbase == base);
            };
        }

        // Each optional JNI operation owns its exception. No subsequent lookup is
        // legal while an earlier lookup still has an exception pending.
        bool failed(JNIEnv *env) {
            if (!env->ExceptionCheck()) return false;
            env->ExceptionClear();
            return true;
        }

        // JNI IDs are opaque (ART may encode indices). Never use an ID as memory,
        // even when the non-SDK Executable field is unavailable on this release.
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
            jmethodID constructors;
            std::uint32_t flags = 0;
            int weak = 0;

            void check(std::uintptr_t address, std::uintptr_t native_target = 0) {
                Snapshot snapshot{};
                if (!reader.read(address, layout.stride, snapshot)) {
                    flags |= kIntegrityFlagPartial;
                    return;
                }
                const auto result = native_target
                        ? verify_native_jni_method(layout, snapshot.data(), native_target, classify)
                        : verify_managed_method(layout, snapshot.data(), 0U, false, classify);
                flags |= result.observations;
                if (result.partial) flags |= kIntegrityFlagPartial;
                weak += result.weak_signal_score;
            }

            void check_constructors(jclass cls) {
                auto *env = reader.env;
                if (!constructors) {
                    flags |= kIntegrityFlagPartial;
                    return;
                }
                auto array = static_cast<jobjectArray>(env->CallObjectMethod(cls, constructors));
                if (failed(env) || !array) {
                    flags |= kIntegrityFlagPartial;
                    return;
                }
                const auto count = env->GetArrayLength(array);
                if (count == 0) flags |= kIntegrityFlagPartial;
                for (jsize i = 0; i < count; ++i) {
                    jobject ctor = env->GetObjectArrayElement(array, i);
                    if (failed(env) || !ctor) {
                        flags |= kIntegrityFlagPartial;
                        continue;
                    }
                    check(reader.address(ctor));
                    env->DeleteLocalRef(ctor);
                }
                env->DeleteLocalRef(array);
            }

            void managed(jclass cls, bool include_constructors,
                         std::initializer_list<std::pair<const char *, const char *>> methods) {
                auto *env = reader.env;
                if (failed(env) || !cls) {
                    flags |= kIntegrityFlagPartial;
                    return;
                }
                if (include_constructors) check_constructors(cls);
                for (auto [name, signature] : methods) {
                    const auto id = env->GetMethodID(cls, name, signature);
                    if (failed(env) || !id) {
                        flags |= kIntegrityFlagPartial;
                        continue;
                    }
                    check(reader.lookup(cls, id, false));
                }
                env->DeleteLocalRef(cls);
            }
        };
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
        std::vector<std::uintptr_t> addresses;
        for (std::size_t i = 0; i < names.size(); ++i) {
            const auto id = env->GetStaticMethodID(anchor, names[i], "()I");
            if (failed(env) || !id) return kIntegrityFlagUnavailable;
            // Resolve the two native anchors before observing the registered JNI slot.
            if (i >= 2) {
                const jint value = env->CallStaticIntMethod(anchor, id);
                if (failed(env) || value != (i == 2 ? 101 : 202)) return kIntegrityFlagUnavailable;
            }
            addresses.push_back(reader.lookup(anchor, id, true));
        }
        const auto stride = infer_art_method_stride(addresses);
        if (!stride) return kIntegrityFlagUnsupported;
        std::array<Snapshot, names.size()> samples{};
        for (std::size_t i = 0; i < samples.size(); ++i) {
            if (!reader.read(addresses[i], stride, samples[i])) return kIntegrityFlagUnavailable;
        }
        std::ifstream maps("/proc/self/maps");
        const auto mappings = read_art_code_mappings(maps);
        if (mappings.empty()) return kIntegrityFlagUnavailable;
        const auto classify = classifier_for(mappings);
        const auto fn_a = reinterpret_cast<std::uintptr_t>(
                &Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeA);
        const auto fn_b = reinterpret_cast<std::uintptr_t>(
                &Java_com_eltavine_duckdetector_core_native_ArtMethodAnchor_anchorNativeB);
        const auto layout = infer_art_method_layout_from_memory(
                samples[0].data(), samples[1].data(), samples[2].data(), samples[3].data(),
                stride, fn_a, fn_b, classify);
        if (!layout.is_supported()) return kIntegrityFlagUnsupported;

        const auto cls = env->FindClass("java/lang/Class");
        if (failed(env) || !cls) return kIntegrityFlagUnavailable;
        auto constructors = env->GetMethodID(
                cls, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;");
        if (failed(env)) constructors = nullptr;
        Audit audit{reader, layout, classify, constructors};
        audit.check(addresses[2], fn_a);
        audit.check(addresses[3], fn_b);
        const auto bridge = env->FindClass(
                "com/eltavine/duckdetector/core/native/NativeArtMethodIntegrityBridge");
        if (failed(env) || !bridge) {
            audit.flags |= kIntegrityFlagPartial;
        } else {
            const auto id = env->GetStaticMethodID(
                    bridge, "nativeAuditSelfArtMethods", "([Ljava/lang/Class;)I");
            if (failed(env) || !id) {
                audit.flags |= kIntegrityFlagPartial;
            } else {
                audit.check(reader.lookup(bridge, id, true), reinterpret_cast<std::uintptr_t>(
                        &Java_com_eltavine_duckdetector_core_native_NativeArtMethodIntegrityBridge_nativeAuditSelfArtMethods));
            }
        }
        audit.managed(env->FindClass("com/eltavine/duckdetector/core/evidence/DetectorStatus"), true, {
                {"getSeverity", "()Lcom/eltavine/duckdetector/core/evidence/DetectionSeverity;"},
                {"getInfoKind", "()Lcom/eltavine/duckdetector/core/evidence/InfoKind;"},
        });
        audit.managed(env->FindClass("java/lang/ClassLoader"), false, {
                {"loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"},
                {"loadClass", "(Ljava/lang/String;Z)Ljava/lang/Class;"},
        });
        const jsize count = cards ? env->GetArrayLength(cards) : 0;
        for (jsize i = 0; i < count; ++i) {
            audit.managed(static_cast<jclass>(env->GetObjectArrayElement(cards, i)), true, {
                    {"getStatus", "()Lcom/eltavine/duckdetector/core/evidence/DetectorStatus;"},
                    {"getVerdict", "()Ljava/lang/String;"},
                    {"getSummary", "()Ljava/lang/String;"},
                    {"getFindingDetail", "()Ljava/lang/String;"},
            });
        }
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
