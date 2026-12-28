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

#include "playintegrityfix/common/codec.h"

#include <sstream>
#include <string>

#include "common/payload_codec.h"

namespace duckdetector::playintegrityfix {
    namespace {

        std::string escape_value(const std::string &value) {
            return common::escape_payload_value(value);
        }

    }  // namespace

    const char *to_string(const TraceSeverity severity) {
        switch (severity) {
            case TraceSeverity::kDanger:
                return "DANGER";
            case TraceSeverity::kWarning:
                return "WARNING";
        }
        return "WARNING";
    }

    const char *to_string(const TraceLabelKind label_kind) {
        switch (label_kind) {
            case TraceLabelKind::kRaw:
                return "RAW";
            case TraceLabelKind::kKeystoreAssociatedPif:
                return "KEYSTORE_ASSOCIATED_PIF";
            case TraceLabelKind::kPixelPropsRuntime:
                return "PIXEL_PROPS_RUNTIME";
            case TraceLabelKind::kPifRuntime:
                return "PIF_RUNTIME";
        }
        return "RAW";
    }

    std::string encode_snapshot(const Snapshot &snapshot) {
        std::ostringstream output;
        output << "AVAILABLE=" << (snapshot.available ? '1' : '0') << '\n';
        for (const auto &[key, value]: snapshot.native_properties) {
            output << "PROP=" << key << "|" << escape_value(value) << '\n';
        }
        for (std::size_t index = 0; index < snapshot.runtime_traces.size(); ++index) {
            const RuntimeTrace &trace = snapshot.runtime_traces[index];
            output << "TRACE="
                   << to_string(trace.severity) << '\t'
                   << trace.label << '\t'
                   << escape_value(trace.detail)
                   << '\n';
            // Additive companion record keyed by the trace ordinal. Readers that only
            // know AVAILABLE/PROP/TRACE ignore it, and TRACE itself keeps its old shape.
            if (trace.label_kind != TraceLabelKind::kRaw) {
                output << "TRACE_KIND="
                       << index << '\t'
                       << to_string(trace.label_kind)
                       << '\n';
            }
        }
        return output.str();
    }

}  // namespace duckdetector::playintegrityfix
