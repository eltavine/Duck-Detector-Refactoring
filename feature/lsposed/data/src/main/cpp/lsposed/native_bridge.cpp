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

#include <jni.h>
#include <chrono>
#include <array>
#include <ctime>

#include <string>

#include "lsposed/common/codec.h"
#include "lsposed/timing_batch.h"
#include "lsposed/snapshot_builder.h"

namespace {

    jstring to_jstring(JNIEnv *env, const std::string &value) {
        return env->NewStringUTF(value.c_str());
    }

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_lsposed_data_native_LSPosedNativeBridge_nativeCollectSnapshot(
        JNIEnv *env,
        jobject
) {
    return to_jstring(env,
                      duckdetector::lsposed::encode_snapshot(duckdetector::lsposed::collect_snapshot()));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_lsposed_data_native_LSPosedNativeBridge_nativeCollectHeapSnapshot(
        JNIEnv *env, jobject) {
    return to_jstring(
            env, duckdetector::lsposed::encode_snapshot(duckdetector::lsposed::collect_heap_snapshot())
    );
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_lsposed_data_native_LSPosedNativeBridge_nativeCollectArtSnapshot(
        JNIEnv *env, jobject) {
    JavaVM *jvm = nullptr;
    if (env == nullptr || env->GetJavaVM(&jvm) != JNI_OK) return nullptr;
    return to_jstring(env, duckdetector::lsposed::encode_snapshot(
            duckdetector::lsposed::collect_art_classloader_snapshot(jvm)));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_lsposed_data_native_LSPosedNativeBridge_nativeCollectMapsSnapshot(
        JNIEnv *env, jobject) {
    return to_jstring(
            env, duckdetector::lsposed::encode_snapshot(duckdetector::lsposed::collect_maps_snapshot())
    );
}


// NativeTest-publish checker.cpp TestTransaction/InitTransactions and
// checker/jni_helper.cpp: resolve the same JNI methods once; create a fresh
// Parcel pair for each batch, retaining references until collection ends.
extern "C" JNIEXPORT jlongArray JNICALL
Java_com_eltavine_duckdetector_features_lsposed_data_probes_NativeTestBinderTransactionProbe_nativeCollect(
        JNIEnv* env, jobject, jintArray transactions, jobjectArray tokens, jobject gate, jlong deadline_nanos) {
    constexpr int kRounds = 20;
    constexpr int kTargets = 5;
    constexpr int kCalls = 100;
    if (env->GetArrayLength(transactions) != kTargets ||
        env->GetArrayLength(tokens) != kTargets || !gate) return nullptr;
    const auto within_deadline = [deadline_nanos]() {
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return false;
        const auto nanos = static_cast<jlong>(now.tv_sec) * 1000000000LL + now.tv_nsec;
        return nanos < deadline_nanos;
    };
    if (!within_deadline()) return env->NewLongArray(0);
    if (env->PushLocalFrame(1024) < 0) return nullptr;
    const auto collect = [&]() -> jlongArray {
        const auto service_manager = env->FindClass("android/os/ServiceManager");
        if (!service_manager) return nullptr;
        const auto parcel = env->FindClass("android/os/Parcel");
        if (!parcel) return nullptr;
        const auto binder_type = env->FindClass("android/os/IBinder");
        if (!binder_type) return nullptr;
        const auto gate_type = env->GetObjectClass(gate);
        if (!gate_type) return nullptr;
        const auto get_service = env->GetStaticMethodID(service_manager, "getService",
                "(Ljava/lang/String;)Landroid/os/IBinder;");
        if (!get_service) return nullptr;
        const auto obtain = env->GetStaticMethodID(parcel, "obtain", "()Landroid/os/Parcel;");
        if (!obtain) return nullptr;
        const auto transact = env->GetMethodID(binder_type, "transact",
                "(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z");
        if (!transact) return nullptr;
        const auto write_token = env->GetMethodID(parcel, "writeInterfaceToken", "(Ljava/lang/String;)V");
        if (!write_token) return nullptr;
        const auto write_int = env->GetMethodID(parcel, "writeInt", "(I)V");
        if (!write_int) return nullptr;
        const auto write_string = env->GetMethodID(parcel, "writeString", "(Ljava/lang/String;)V");
        if (!write_string) return nullptr;
        const auto write_binder = env->GetMethodID(parcel, "writeStrongBinder", "(Landroid/os/IBinder;)V");
        if (!write_binder) return nullptr;
        const auto allow = env->GetMethodID(gate_type, "allowBatch", "()Z");
        if (!allow) return nullptr;
        const auto next_frame = env->GetMethodID(gate_type, "nextFrame", "()Z");
        if (!next_frame) return nullptr;
        std::array<jint, kTargets> codes{};
        env->GetIntArrayRegion(transactions, 0, kTargets, codes.data());
        if (env->ExceptionCheck()) return nullptr;

        std::array<jlong, kRounds * kTargets> elapsed{};
        int completed = 0;
        for (int round = 0; round < kRounds; ++round) {
            if (round && !env->CallBooleanMethod(gate, next_frame)) break;
            if (env->ExceptionCheck()) return nullptr;
            bool full = true;
            for (int target = 0; target < kTargets; ++target) {
                if (!within_deadline() || !env->CallBooleanMethod(gate, allow)) { full = false; break; }
                if (env->ExceptionCheck()) return nullptr;
                const auto name = env->NewStringUTF("activity");
                if (!name) return nullptr;
                const auto binder = env->CallStaticObjectMethod(service_manager, get_service, name);
                if (env->ExceptionCheck()) return nullptr;
                if (!binder) { full = false; break; }
                const auto send = env->CallStaticObjectMethod(parcel, obtain);
                if (env->ExceptionCheck() || !send) return nullptr;
                const auto reply = env->CallStaticObjectMethod(parcel, obtain);
                if (env->ExceptionCheck() || !reply) return nullptr;
                const auto token = env->GetObjectArrayElement(tokens, target);
                if (env->ExceptionCheck() || !token) return nullptr;
                env->CallVoidMethod(send, write_token, token);
                if (env->ExceptionCheck()) return nullptr;
                env->CallVoidMethod(send, write_int, 2);
                if (env->ExceptionCheck()) return nullptr;
                const auto payload = env->NewStringUTF("hello world");
                if (!payload) return nullptr;
                env->CallVoidMethod(send, write_string, payload);
                if (env->ExceptionCheck()) return nullptr;
                env->CallVoidMethod(send, write_binder, binder);
                if (env->ExceptionCheck()) return nullptr;
                if (!within_deadline() || !env->CallBooleanMethod(gate, allow)) { full = false; break; }
                if (env->ExceptionCheck()) return nullptr;

                // Original clock and fixed synchronous loop. Do not continue
                // issuing JNI calls with a pending Java exception.
                const auto start = std::chrono::high_resolution_clock::now();
                const bool batch_complete = duckdetector::lsposed::run_timing_batch(
                        kCalls, within_deadline, [&] {
                            env->CallBooleanMethod(binder, transact, codes[target], send, reply, 0);
                            return !env->ExceptionCheck();
                        });
                const auto end = std::chrono::high_resolution_clock::now();
                if (env->ExceptionCheck()) return nullptr;
                if (!batch_complete) { full = false; break; }
                const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
                if (ns <= 0) { full = false; break; }
                elapsed[round * kTargets + target] = ns;
            }
            if (env->ExceptionCheck()) return nullptr;
            if (!full || !within_deadline() || !env->CallBooleanMethod(gate, allow)) break;
            if (env->ExceptionCheck()) return nullptr;
            ++completed;
        }
        if (env->ExceptionCheck()) return nullptr;
        auto result = env->NewLongArray(completed * kTargets);
        if (result) env->SetLongArrayRegion(result, 0, completed * kTargets, elapsed.data());
        return result;
    };
    const auto result = collect();
    return static_cast<jlongArray>(env->PopLocalFrame(result));
}
