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

#include "common/witness_jni.h"

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)

#include "common/witness_ledger.h"
#include "common/witness_seal_render.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace duckdetector::common {
    namespace {

        constexpr jsize kMaxByteArrayLength = 16 * 1024 * 1024;

        bool copy_jbytes(JNIEnv *env, jbyteArray array, std::vector<std::uint8_t> *out) {
            if (env == nullptr || array == nullptr || out == nullptr) {
                return false;
            }
            const jsize len = env->GetArrayLength(array);
            if (len < 0 || len > kMaxByteArrayLength) {
                return false;
            }
            out->resize(static_cast<std::size_t>(len));
            if (len > 0) {
                env->GetByteArrayRegion(array, 0, len, reinterpret_cast<jbyte *>(out->data()));
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    return false;
                }
            }
            return true;
        }

        jbyteArray make_jbytes(JNIEnv *env, std::span<const std::uint8_t> bytes) {
            if (env == nullptr || bytes.size() > static_cast<std::size_t>(INT32_MAX)) {
                return nullptr;
            }
            const auto len = static_cast<jsize>(bytes.size());
            jbyteArray result = env->NewByteArray(len);
            if (result == nullptr) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                return nullptr;
            }
            if (len > 0) {
                env->SetByteArrayRegion(result, 0, len, reinterpret_cast<const jbyte *>(bytes.data()));
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    return nullptr;
                }
            }
            return result;
        }

    }  // namespace
}  // namespace duckdetector::common

extern "C" JNIEXPORT void JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeBeginEpoch(
        JNIEnv *, jclass, jlong epoch_id) {
    duckdetector::common::witness_begin_epoch(static_cast<std::int64_t>(epoch_id));
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSessionId(
        JNIEnv *, jclass) {
    return static_cast<jlong>(duckdetector::common::witness_session_id());
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSignClaim(
        JNIEnv *env, jclass, jbyteArray payload) {
    std::vector<std::uint8_t> bytes;
    if (!duckdetector::common::copy_jbytes(env, payload, &bytes)) {
        return nullptr;
    }
    std::array<std::uint8_t, duckdetector::common::kSha256DigestSize> tag{};
    if (!duckdetector::common::witness_sign_claim(bytes, &tag)) {
        return nullptr;
    }
    return duckdetector::common::make_jbytes(env, tag);
}

extern "C" JNIEXPORT jint JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeVerifyClaim(
        JNIEnv *env, jclass, jbyteArray payload, jbyteArray tag) {
    std::vector<std::uint8_t> payload_bytes;
    std::vector<std::uint8_t> tag_bytes;
    if (!duckdetector::common::copy_jbytes(env, payload, &payload_bytes) ||
        !duckdetector::common::copy_jbytes(env, tag, &tag_bytes)) {
        return duckdetector::common::kWitnessVerifyMismatch;
    }
    return static_cast<jint>(duckdetector::common::witness_verify_claim(payload_bytes, tag_bytes));
}

extern "C" JNIEXPORT jint JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeReconcileClaim(
        JNIEnv *env, jclass, jstring detector_key, jlong epoch_id, jint claimed_packed_verdict) {
    if (env == nullptr || detector_key == nullptr) {
        return static_cast<jint>(duckdetector::common::kReconcileUnavailable);
    }
    const char *chars = env->GetStringUTFChars(detector_key, nullptr);
    if (chars == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return static_cast<jint>(duckdetector::common::kReconcileUnavailable);
    }
    const std::string key(chars);
    env->ReleaseStringUTFChars(detector_key, chars);
    const std::uint8_t verdict = (claimed_packed_verdict >= 0 && claimed_packed_verdict <= 255)
            ? static_cast<std::uint8_t>(claimed_packed_verdict)
            : duckdetector::common::kWitnessSeverityUnspecified;
    return static_cast<jint>(duckdetector::common::witness_reconcile_claim(
            key, static_cast<std::int64_t>(epoch_id), verdict));
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeRenderSealPixels(
        JNIEnv *env, jclass, jlong epoch_id, jint state_code, jint mismatch_count,
        jint width, jint height) {
    const std::int32_t full_state = static_cast<std::int32_t>(state_code);
    const std::int32_t base_state = full_state & duckdetector::common::kSealStateMask;
    const std::int32_t theme_bits = full_state & duckdetector::common::kSealThemeDarkBit;
    std::uint32_t short_tag = 0U;
    const bool has_tag = duckdetector::common::witness_compute_seal_short_tag(
            static_cast<std::int64_t>(epoch_id),
            base_state,
            static_cast<std::int32_t>(mismatch_count),
            &short_tag);
    const std::int32_t effective_state =
            (has_tag ? base_state : duckdetector::common::kSealStateUnavailable) | theme_bits;
    const auto pixels = duckdetector::common::render_witness_seal_rgba(
            short_tag, effective_state,
            static_cast<std::int32_t>(mismatch_count),
            static_cast<std::int32_t>(width),
            static_cast<std::int32_t>(height));
    if (pixels.empty()) {
        return nullptr;
    }
    return duckdetector::common::make_jbytes(env, pixels);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_core_native_NativeWitnessBridge_nativeSealExportEnvelope(
        JNIEnv *env, jclass, jbyteArray report_utf8, jlong epoch_id,
        jint state_code, jint mismatch_count) {
    std::vector<std::uint8_t> report_bytes;
    if (!duckdetector::common::copy_jbytes(env, report_utf8, &report_bytes)) {
        return nullptr;
    }
    const std::string envelope = duckdetector::common::witness_seal_export_envelope(
            report_bytes,
            static_cast<std::int64_t>(epoch_id),
            static_cast<std::int32_t>(state_code),
            static_cast<std::int32_t>(mismatch_count));
    if (envelope.empty()) {
        return nullptr;
    }
    return env->NewStringUTF(envelope.c_str());
}

#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
