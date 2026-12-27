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

#include "memory/common/codec.h"
#include "memory/snapshot_builder.h"

namespace {

    jstring to_jstring(JNIEnv *env, const std::string &value) {
        return env->NewStringUTF(value.c_str());
    }

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_memory_data_native_MemoryNativeBridge_nativeCollectSnapshot(
        JNIEnv *env,
        jobject,
        jstring installDir, jint sdk
) {
    const char *chars = env->GetStringUTFChars(installDir, nullptr);
    if (!chars) return nullptr;
    const std::string directory(chars);
    env->ReleaseStringUTFChars(installDir, chars);
    JavaVM *vm = nullptr;
    if (env->GetJavaVM(&vm) != JNI_OK) vm = nullptr;
    return to_jstring(env, duckdetector::memory::encode_snapshot(
            duckdetector::memory::collect_snapshot(directory, sdk, env, vm)));
}
