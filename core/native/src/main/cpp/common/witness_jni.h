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

#ifndef DUCKDETECTOR_COMMON_WITNESS_JNI_H
#define DUCKDETECTOR_COMMON_WITNESS_JNI_H

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
#include <jni.h>

extern "C" {

JNIEXPORT void JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeBeginEpoch(
        JNIEnv *env, jclass clazz, jlong epoch_id);

JNIEXPORT jlong JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSessionId(
        JNIEnv *env, jclass clazz);

JNIEXPORT jbyteArray JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSignClaim(
        JNIEnv *env, jclass clazz, jbyteArray payload);

JNIEXPORT jint JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeVerifyClaim(
        JNIEnv *env, jclass clazz, jbyteArray payload, jbyteArray tag);

JNIEXPORT jint JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeReconcileClaim(
        JNIEnv *env, jclass clazz, jstring detector_key, jlong epoch_id, jint claimed_packed_verdict);

JNIEXPORT jbyteArray JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeRenderSealPixels(
        JNIEnv *env, jclass clazz, jlong epoch_id, jint state_code, jint mismatch_count,
        jint width, jint height);

JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSealExportEnvelope(
        JNIEnv *env, jclass clazz, jbyteArray report_utf8, jlong epoch_id,
        jint state_code, jint mismatch_count);

}  // extern "C"

#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)

#endif  // DUCKDETECTOR_COMMON_WITNESS_JNI_H
