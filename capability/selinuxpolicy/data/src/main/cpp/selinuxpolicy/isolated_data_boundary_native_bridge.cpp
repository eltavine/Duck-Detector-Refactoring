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

#include <exception>
#include <sstream>
#include <string>

#include "common/payload_codec.h"
#include "selinuxpolicy/isolated_data_boundary_probe.h"

namespace {

    const char *state_label(const duckdetector::selinux::IsolatedProbeState state) {
        switch (state) {
            case duckdetector::selinux::IsolatedProbeState::kComplete:
                return "COMPLETE";
            case duckdetector::selinux::IsolatedProbeState::kUnsupported:
                return "UNSUPPORTED";
            case duckdetector::selinux::IsolatedProbeState::kTraced:
                return "TRACED";
            case duckdetector::selinux::IsolatedProbeState::kUnavailable:
            default:
                return "UNAVAILABLE";
        }
    }

    const char *enforce_label(const duckdetector::selinux::IsolatedEnforceState state) {
        switch (state) {
            case duckdetector::selinux::IsolatedEnforceState::kZero:
                return "ZERO";
            case duckdetector::selinux::IsolatedEnforceState::kNonZero:
                return "NONZERO";
            case duckdetector::selinux::IsolatedEnforceState::kUnreadable:
                return "UNREADABLE";
            case duckdetector::selinux::IsolatedEnforceState::kUnparseable:
                return "UNPARSEABLE";
            case duckdetector::selinux::IsolatedEnforceState::kNotRead:
            default:
                return "NOT_READ";
        }
    }

    std::string encode_snapshot(
            const duckdetector::selinux::IsolatedDataBoundarySnapshot &snapshot
    ) {
        const bool available = snapshot.state == duckdetector::selinux::IsolatedProbeState::kComplete;
        std::ostringstream output;
        output << "AVAILABLE=" << (available ? '1' : '0') << '\n';
        output << "STATE=" << state_label(snapshot.state) << '\n';
        output << "UID=" << snapshot.uid << '\n';
        output << "CONTEXT=" << duckdetector::common::escape_payload_value(snapshot.context) << '\n';
        output << "TRACER_PID=" << snapshot.tracer_pid << '\n';
        output << "DATA_DIR=" << duckdetector::common::escape_payload_value(snapshot.data_dir) << '\n';
        output << "STAT_RET=" << snapshot.stat_ret << '\n';
        output << "STAT_ERRNO=" << snapshot.stat_errno << '\n';
        output << "ENFORCE_STATE=" << enforce_label(snapshot.enforce_state) << '\n';
        output << "ENFORCE_VALUE=" << snapshot.enforce_value << '\n';
        if (!snapshot.reason.empty()) {
            output << "REASON=" << duckdetector::common::escape_payload_value(snapshot.reason) << '\n';
        }
        return output.str();
    }

    std::string unavailable_payload(const std::string &reason) {
        std::ostringstream output;
        output << "AVAILABLE=0\n"
               << "STATE=UNAVAILABLE\n"
               << "UID=-1\n"
               << "CONTEXT=\n"
               << "TRACER_PID=-1\n"
               << "DATA_DIR=\n"
               << "STAT_RET=-1\n"
               << "STAT_ERRNO=0\n"
               << "ENFORCE_STATE=NOT_READ\n"
               << "ENFORCE_VALUE=-1\n"
               << "REASON=" << duckdetector::common::escape_payload_value(reason) << '\n';
        return output.str();
    }

    jstring to_jstring(JNIEnv *env, const std::string &value) {
        return env->NewStringUTF(value.c_str());
    }

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_capability_selinuxpolicy_data_SelinuxIsolatedProbeNativeBridge_nativeCollectIsolatedProbe(
        JNIEnv *env,
        jobject,
        jstring data_dir
) {
    try {
        if (data_dir == nullptr) {
            return to_jstring(env, unavailable_payload("Data directory argument is null."));
        }
        const char *chars = env->GetStringUTFChars(data_dir, nullptr);
        if (chars == nullptr) {
            return to_jstring(env, unavailable_payload("Data directory argument is unreadable."));
        }
        std::string value(chars);
        env->ReleaseStringUTFChars(data_dir, chars);
        return to_jstring(env, encode_snapshot(
                duckdetector::selinux::collect_isolated_data_boundary_probe(value)
        ));
    } catch (const std::exception &error) {
        return to_jstring(env, unavailable_payload(
                std::string("Isolated boundary probe failed: ") + error.what()
        ));
    } catch (...) {
        return to_jstring(env, unavailable_payload("Isolated boundary probe failed with an unknown exception."));
    }
}
