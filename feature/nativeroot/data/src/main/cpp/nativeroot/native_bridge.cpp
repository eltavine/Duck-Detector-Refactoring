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
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "nativeroot/common/codec.h"
#include "nativeroot/snapshot_builder.h"
#include "nativeroot/probes/sulist_atime_probe.h"
#include "nativeroot/probes/kernelpatch_superkey_probe.h"

namespace {

    jstring to_jstring(JNIEnv *env, const std::string &value) {
        return env->NewStringUTF(value.c_str());
    }

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_nativeroot_data_native_NativeRootNativeBridge_nativeCollectSnapshot(
        JNIEnv *env,
        jobject
) {
    return to_jstring(
            env,
            duckdetector::nativeroot::encode_snapshot(
                    duckdetector::nativeroot::collect_snapshot()
            )
    );
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_nativeroot_data_native_NativeRootNativeBridge_nativeCollectSulist(
        JNIEnv *env, jobject) {
    using namespace duckdetector::nativeroot;
    Snapshot snapshot;
    snapshot.available = true;
    snapshot.findings = run_sulist_atime_observation().findings;
    return to_jstring(env, encode_snapshot(snapshot));
}

extern "C" JNIEXPORT jintArray JNICALL
Java_com_eltavine_duckdetector_features_nativeroot_data_probes_PtyBinderObservation_nativeOpenPty(
        JNIEnv* env, jobject) {
    const int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (master < 0) return nullptr;
    char path[128]{};
    if (grantpt(master) || unlockpt(master) || ptsname_r(master, path, sizeof(path))) {
        close(master); return nullptr;
    }
    const int slave = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (slave < 0) { close(master); return nullptr; }
    struct stat st{};
    char label[256]{};
    const auto size = fgetxattr(slave, "security.selinux", label, sizeof(label) - 1);
    const std::string context = size > 0 ? std::string(label, static_cast<size_t>(size)) : "";
    const auto type_start = context.find("u:object_r:");
    const auto type_end = context.find(':', 11);
    // Do not transfer a device with an unknown or non-app SELinux type.
    const auto type = type_start == 0 && type_end != std::string::npos ? context.substr(11, type_end - 11) : "";
    if (fstat(slave, &st) || !S_ISCHR(st.st_mode) || st.st_uid != getuid() ||
        !type.starts_with("untrusted_app") || !type.ends_with("_devpts")) {
        close(slave); close(master); return nullptr;
    }
    const jint fds[] = {master, slave};
    auto result = env->NewIntArray(2);
    if (!result) { close(slave); close(master); return nullptr; }
    env->SetIntArrayRegion(result, 0, 2, fds);
    if (env->ExceptionCheck()) { close(slave); close(master); return nullptr; }
    return result;
}

extern "C" JNIEXPORT jlongArray JNICALL
Java_com_eltavine_duckdetector_features_nativeroot_data_native_NativeRootNativeBridge_nativeThreadUids(
        JNIEnv *env, jobject) {
    uid_t real{}, effective{}, saved{};
    const int error = getresuid(&real, &effective, &saved) == 0 ? 0 : errno;
    const jlong fields[] = {error, real, effective, saved};
    auto result = env->NewLongArray(4);
    if (result) env->SetLongArrayRegion(result, 0, 4, fields);
    return result;
}

// Reuse only the page observation. A full Native Root scan in the isolated service
// would perform unrelated work and collect evidence in the wrong security domain.
extern "C" JNIEXPORT jintArray JNICALL
Java_com_eltavine_duckdetector_features_nativeroot_data_native_NativeRootNativeBridge_nativePageResidency(
        JNIEnv *env, jobject) {
    using namespace duckdetector::nativeroot;
    const auto probe = run_kernelpatch_superkey_check();
    const jint fields[] = {static_cast<jint>(probe.checked_count), static_cast<jint>(probe.hit_count),
                           (probe.aux_flags & kSuperkeyAuxUsable) ? 1 : 0,
                           probe.denied_count > 0 ? 1 : 0};
    auto result = env->NewIntArray(4);
    if (result) env->SetIntArrayRegion(result, 0, 4, fields);
    return result;
}
