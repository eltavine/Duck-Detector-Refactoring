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

#include <string>

#include "lsposed/common/codec.h"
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
