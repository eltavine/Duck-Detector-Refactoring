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

#include "preload/early_detector.h"
#include "preload/virtualization_early_detector.h"

#include "common/jni_utf8.h"

#include <jni.h>
#include <string>
#include <vector>

namespace {
    jobjectArray findings_array(JNIEnv *env, const std::vector<std::string> *findings) {
        jclass string_class = env->FindClass("java/lang/String");
        if (string_class == nullptr) return nullptr;
        const auto size = findings == nullptr ? 0 : findings->size();
        auto array = env->NewObjectArray(static_cast<jsize>(size), string_class, nullptr);
        env->DeleteLocalRef(string_class);
        if (array == nullptr) return nullptr;
        for (std::size_t index = 0; index < size; ++index) {
            jstring item = duckdetector::common::new_display_string(env, (*findings)[index]);
            if (item == nullptr) return nullptr;
            env->SetObjectArrayElement(array, static_cast<jsize>(index), item);
            env->DeleteLocalRef(item);
            if (env->ExceptionCheck()) return nullptr;
        }
        return array;
    }
}  // namespace

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeHasEarlyDetectionRun(
        JNIEnv *,
        jobject
) {
    return duckdetector::preload::has_early_detection_run();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeIsPreloadContextValid(
        JNIEnv *,
        jobject
) {
    return duckdetector::preload::is_preload_context_valid();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? result->detected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasFutileHideDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? result->futileHideDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasMinorDevGapDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? result->minorDevGapDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasMountIdGapDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? result->mountIdGapDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasMntStringsDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? result->mntStringsDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasLiveMountDetected(
        JNIEnv *, jobject) {
    const auto *r = duckdetector::preload::get_stored_result();
    return r != nullptr && r->liveMountDetected;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetLiveMountSource(
        JNIEnv *env, jobject) {
    const auto *r = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, r != nullptr ? r->liveMountSource.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetLiveMountTarget(
        JNIEnv *env, jobject) {
    const auto *r = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, r != nullptr ? r->liveMountTarget.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetLiveMountFs(
        JNIEnv *env, jobject) {
    const auto *r = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, r != nullptr ? r->liveMountFs.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetMntStringsStatus(
        JNIEnv *env, jobject) {
    const auto *r = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, r != nullptr ? r->mntStringsStatus.c_str() : "not_attempted");
}

extern "C" JNIEXPORT jint JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetMntStringsErrno(
        JNIEnv *, jobject) {
    const auto *r = duckdetector::preload::get_stored_result();
    return r != nullptr ? r->mntStringsErrno : 0;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeWasPeerGroupGapDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? result->peerGroupGapDetected : false;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetDetectionMethod(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->detectionMethod.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetDetails(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->details.c_str() : "");
}

extern "C" JNIEXPORT jobjectArray JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetFindings(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return findings_array(env, result != nullptr ? &result->findings : nullptr);
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetNsMntCtimeDeltaNs(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? static_cast<jlong>(result->nsMntCtimeDeltaNs) : 0;
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetMountInfoCtimeDeltaNs(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return result != nullptr ? static_cast<jlong>(result->mountInfoCtimeDeltaNs) : 0;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetMntStringsSource(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->mntStringsSource.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetMntStringsTarget(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->mntStringsTarget.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeGetMntStringsFs(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->mntStringsFs.c_str() : "");
}

extern "C" JNIEXPORT void JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyMountPreloadBridge_nativeReset(
        JNIEnv *,
        jobject
) {
    duckdetector::preload::reset_early_detection();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeHasEarlyDetectionRun(
        JNIEnv *,
        jobject
) {
    return duckdetector::preload::virtualization::has_early_detection_run();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeIsPreloadContextValid(
        JNIEnv *,
        jobject
) {
    return duckdetector::preload::virtualization::is_preload_context_valid();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->detected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasQemuPropertyDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->qemuPropertyDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasEmulatorHardwareDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->emulatorHardwareDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasDeviceNodeDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->deviceNodeDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasAvfRuntimeDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->avfRuntimeDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasAuthfsRuntimeDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->authfsRuntimeDetected : false;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeWasNativeBridgeDetected(
        JNIEnv *,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return result != nullptr ? result->nativeBridgeDetected : false;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetDetectionMethod(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->detectionMethod.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetDetails(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->details.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetMountNamespaceInode(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->mountNamespaceInode.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetApexMountKey(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->apexMountKey.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetSystemMountKey(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->systemMountKey.c_str() : "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetVendorMountKey(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return duckdetector::common::new_display_string(env, result != nullptr ? result->vendorMountKey.c_str() : "");
}

extern "C" JNIEXPORT jobjectArray JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeGetFindings(
        JNIEnv *env,
        jobject
) {
    const auto *result = duckdetector::preload::virtualization::get_stored_result();
    return findings_array(env, result != nullptr ? &result->findings : nullptr);
}

extern "C" JNIEXPORT void JNICALL
Java_com_eltavine_duckdetector_capability_earlypreload_data_EarlyVirtualizationPreloadBridge_nativeReset(
        JNIEnv *,
        jobject
) {
    duckdetector::preload::virtualization::reset_early_detection();
}
