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

#include <sstream>
#include <string>

#include "common/payload_codec.h"
#include "selinux/audit_probe.h"
#include "selinux/attr_timing_probe.h"
#include "selinux/tiocsti_boundary_probe.h"

namespace {

    std::string escape_value(const std::string &value) {
        return duckdetector::common::escape_payload_value(value);
    }

    std::string encode_snapshot(const duckdetector::selinux::AuditProbeSnapshot &snapshot) {
        std::ostringstream output;
        output << "AVAILABLE=" << (snapshot.available ? '1' : '0') << '\n';
        output << "CALLBACK_INSTALLED=" << (snapshot.callback_installed ? '1' : '0') << '\n';
        output << "PROBE_RAN=" << (snapshot.probe_ran ? '1' : '0') << '\n';
        output << "DENIAL_OBSERVED=" << (snapshot.denial_observed ? '1' : '0') << '\n';
        output << "ALLOW_OBSERVED=" << (snapshot.allow_observed ? '1' : '0') << '\n';
        if (!snapshot.probe_marker.empty()) {
            output << "PROBE_MARKER=" << escape_value(snapshot.probe_marker) << '\n';
        }
        if (!snapshot.failure_reason.empty()) {
            output << "FAILURE_REASON=" << escape_value(snapshot.failure_reason) << '\n';
        }
        for (const std::string &line: snapshot.callback_lines) {
            output << "LINE=" << escape_value(line) << '\n';
        }
        return output.str();
    }

    jstring to_jstring(
            JNIEnv *env,
            const std::string &value
    ) {
        return env->NewStringUTF(value.c_str());
    }

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_selinux_data_native_SelinuxNativeAuditBridge_nativeCollectAuditSnapshot(
        JNIEnv *env,
        jobject
) {
    return to_jstring(env, encode_snapshot(duckdetector::selinux::collect_audit_snapshot()));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_selinux_data_native_SelinuxHideTimingNativeBridge_nativeCollectTimingSnapshot(
        JNIEnv *env, jobject
) {
    return to_jstring(env, duckdetector::selinux::collect_attr_timing_probe());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_selinux_data_native_SelinuxTiocstiBoundaryNativeBridge_nativeCollectTiocstiBoundary(
        JNIEnv *env, jobject
) {
    try {
        return to_jstring(env, duckdetector::selinux::collect_tiocsti_boundary_probe());
    } catch (...) {
        return to_jstring(
                env,
                "STATE=UNAVAILABLE\n"
                "UID=-1\n"
                "CONTEXT=\n"
                "TRACER_PID=-1\n"
                "PTMX_OPEN_ERRNO=-1\n"
                "PTN=-1\n"
                "TIOCGPTN_ERRNO=-1\n"
                "TIOCSPTLCK_ERRNO=-1\n"
                "PTS_OPEN_ERRNO=-1\n"
                "TIOCSTI_RET=-1\n"
                "TIOCSTI_ERRNO=0\n"
                "REASON=Native TIOCSTI boundary probe failed.\n"
        );
    }
}
