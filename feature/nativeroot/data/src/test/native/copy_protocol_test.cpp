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

// Host-side protocol checks for native copy envelopes and their legacy-compatible payload lines.
#include "nativeroot/common/codec.h"
#include "nativeroot/common/native_copy.h"

#include <cstdio>
#include <string>

using duckdetector::nativeroot::Finding;
using duckdetector::nativeroot::Severity;
using duckdetector::nativeroot::Snapshot;
using duckdetector::nativeroot::ThroneHuntEventSummary;
using duckdetector::nativeroot::ThroneHuntWatchResult;
using namespace duckdetector::nativeroot::copy;

namespace {
    int failures = 0;

    void expect(const bool condition, const std::string &what) {
        if (!condition) {
            std::fprintf(stderr, "FAIL: %s\n", what.c_str());
            ++failures;
        }
    }

    void expect_eq(const std::string &actual, const std::string &expected, const std::string &what) {
        if (actual != expected) {
            std::fprintf(stderr, "FAIL: %s\n  expected: %s\n  actual:   %s\n",
                         what.c_str(), expected.c_str(), actual.c_str());
            ++failures;
        }
    }

    void expect_line(const std::string &payload, const std::string &line, const std::string &what) {
        const std::string needle = line + "\n";
        const bool present = payload.find(needle) != std::string::npos ||
                             (payload.size() >= needle.size() &&
                              payload.compare(payload.size() - needle.size(), needle.size(), needle) == 0);
        expect(present, what + " (missing line: " + line + ")");
    }

    void wire_grammar() {
        expect_eq(encode_copy_text(CopyText()), "", "empty code encodes to empty wire");
        expect_eq(encode_copy_text(CopyText("", {CopyArg("a")})), "", "code-less payload is omitted");
        expect_eq(encode_copy_text(CopyText("x")), "M:x:0", "zero-argument message");
        expect_eq(encode_copy_text(CopyText("x", {CopyArg("A\n")})), "M:x:1:L:410a",
                  "literal bytes are lowercase hex");
        expect_eq(encode_copy_text(CopyText("x", {CopyArg("A"), CopyArg(7)})),
                  "M:x:2:L:41:L:37", "multiple literals keep argument order");
        expect_eq(encode_copy_text(CopyText("x", {CopyArg("中文")})), "M:x:1:L:e4b8ade69687",
                  "UTF-8 evidence keeps its original bytes");
        expect_eq(encode_copy_text(CopyText("x", {CopyArg(std::string("a\0b", 3))})),
                  "M:x:1:L:610062", "embedded NUL survives hex transport");
        expect_eq(encode_copy_text(CopyText("x", {CopyArg(std::string(":\\\t\r\n", 5))})),
                  "M:x:1:L:3a5c090d0a", "wire metacharacters cannot break framing");
    }

    void nested_messages() {
        const CopyText nested = TextJoin(PropertyLabelKsu(), CopyArg(CommonValueYes()));
        expect_eq(encode_copy_text(nested),
                  "M:text_join:2:M:property_label_ksu:0:M:common_value_yes:0",
                  "nested typed messages keep their stable codes");
        const CopyText outer("outer", {CopyArg("a"), CopyArg(CopyText("inner", {CopyArg("v")})), CopyArg(3)});
        expect_eq(encode_copy_text(outer), "M:outer:3:L:61:M:inner:1:L:76:L:33",
                  "nested message occupies one argument slot");
        const CopyText deep = KpSuperkeyDetailProbe("label", "value", "checked", "hits", "detail",
                                                    "sample", "ratio", "nested", "note", "tail");
        expect_eq(encode_copy_text(deep),
                  "M:kp_superkey_detail_probe:10:L:6c6162656c:L:76616c7565:L:636865636b6564:L:68697473:"
                  "L:64657461696c:L:73616d706c65:L:726174696f:L:6e6573746564:L:6e6f7465:L:7461696c",
                  "ten-argument builder keeps every parameter");
        const CopyArg null_arg(static_cast<const char *>(nullptr));
        expect_eq(null_arg.literal(), "", "null literal is treated as empty evidence");
    }

    void snapshot_payload() {
        Snapshot snapshot;
        snapshot.available = true;
        snapshot.kernelpatch_side_channel_detail = "legacy raw: \t\n\\ 中文";
        snapshot.kernelpatch_side_channel_detail_copy = KpLatencyDetailRatio("1", "2", "3", "4", "5", "6");

        Finding finding;
        finding.group = "kernelsu";
        finding.severity = Severity::kDanger;
        finding.label = "KernelSU prctl";
        finding.value = "Response";
        finding.detail = "line1\nline2\t\"quoted\"";
        finding.label_copy = PrctlLabel();
        finding.value_copy = PrctlValueResponse();
        finding.detail_copy = PrctlDetailAlternative("12", "34");
        snapshot.findings.push_back(finding);

        Finding raw_only;
        raw_only.group = "raw";
        raw_only.severity = Severity::kInfo;
        raw_only.label = "raw only";
        raw_only.value = "value";
        raw_only.detail = "evidence";
        snapshot.findings.push_back(raw_only);

        const std::string encoded = encode_snapshot(snapshot);
        expect_line(encoded,
                    "FINDING=kernelsu\tDANGER\tKernelSU prctl\tResponse\tline1\\nline2\\t\"quoted\"",
                    "legacy FINDING line keeps the raw escaped fields");
        expect_line(encoded,
                    "FINDING_COPY=0\tM:prctl_label:0\tM:prctl_value_response:0\t"
                    "M:prctl_detail_alternative:2:L:3132:L:3334",
                    "FINDING_COPY carries label, value and detail by stable index");
        expect_line(encoded, "FINDING=raw\tINFO\traw only\tvalue\tevidence",
                    "raw-only finding is still emitted");
        expect_line(encoded, "FINDING_COPY=1\t\t\t",
                    "a finding without typed copy emits blank wire fields");
        expect_line(encoded, "KERNELPATCH_SIDE_CHANNEL_DETAIL=legacy raw: \\t\\n\\\\ 中文",
                    "snapshot raw detail is unchanged");
        expect_line(encoded,
                    "KERNELPATCH_SIDE_CHANNEL_DETAIL_COPY=M:kp_latency_detail_ratio:6:"
                    "L:31:L:32:L:33:L:34:L:35:L:36",
                    "snapshot detail copy accompanies the legacy field");
        expect_line(encoded, "KERNELPATCH_SUPERKEY_DETAIL=", "unset raw detail stays empty");
        expect_line(encoded, "KERNELPATCH_SUPERKEY_DETAIL_COPY=", "unset detail copy stays empty");
        expect(encoded.find("FINDING_COPY=2") == std::string::npos,
               "copy lines never outnumber findings");
    }

    void watch_payload() {
        ThroneHuntWatchResult watch;
        watch.watch_installed = true;
        watch.detail = "legacy watch\nraw";
        watch.detail_copy = ThroneHuntDetailWatching("/data/user/0/demo");
        const std::string watch_payload = encode_throne_hunt_watch(watch);
        expect_line(watch_payload, "WATCH_DETAIL=legacy watch\\nraw", "watch raw detail unchanged");
        expect_line(watch_payload,
                    "WATCH_DETAIL_COPY=M:throne_hunt_detail_watching:1:L:"
                    "2f646174612f757365722f302f64656d6f",
                    "watch detail copy hex-encodes its path argument");

        ThroneHuntEventSummary summary;
        summary.detail = "legacy event";
        summary.detail_copy = ThroneHuntDetailCounts("2", "0", "1");
        const std::string event_payload = encode_throne_hunt_event_summary(summary);
        expect_line(event_payload, "EVENT_DETAIL=legacy event", "event raw detail unchanged");
        expect_line(event_payload, "EVENT_DETAIL_COPY=M:throne_hunt_detail_counts:3:L:32:L:30:L:31",
                    "event detail copy uses typed counts");
    }
}  // namespace

int main() {
    wire_grammar();
    nested_messages();
    snapshot_payload();
    watch_payload();
    if (failures != 0) {
        std::fprintf(stderr, "%d copy protocol check(s) failed\n", failures);
        return 1;
    }
    std::puts("copy protocol checks passed");
    return 0;
}
