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

#include "memory/detectors/system_copy_detector.h"

#include "memory/common/maps_reader.h"
#include "memory/common/native_copy.h"
#include "memory/detectors/system_copy_comparison.h"

#include <cstdio>
#include <cstring>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

namespace duckdetector::memory {
    namespace {

        bool is_candidate(const SmapsEntry &entry) {
            return entry.anonymous_kb > 0 &&
                   entry.map.executable &&
                   is_system_path(entry.map.path) &&
                   !is_benign_art_code_cache_path(entry.map.path);
        }

        struct ReasonDescription {
            std::string text;
            copy::CopyText copy;
        };

        ReasonDescription describe_reason(const CopyComparison &comparison) {
            switch (comparison.reason) {
                case Unverifiable::kPageSizeUnknown:
                    return {"the page size is unknown",
                            copy::SystemCopyReasonPageSizeUnknown()};
                case Unverifiable::kPagemapUnavailable:
                    return {"/proc/self/pagemap could not be read",
                            copy::SystemCopyReasonPagemapUnavailable()};
                case Unverifiable::kPipeUnavailable:
                    return {"no pipe was available to read the pages through",
                            copy::SystemCopyReasonPipeUnavailable()};
                case Unverifiable::kNotReadable:
                    return {"the mapping is not readable",
                            copy::SystemCopyReasonNotReadable()};
                case Unverifiable::kFileDeleted:
                    return {"the mapped file was deleted",
                            copy::SystemCopyReasonFileDeleted()};
                case Unverifiable::kFileUnopenable: {
                    const char *error = std::strerror(comparison.open_errno);
                    return {std::string("the file could not be opened (") + error + ")",
                            copy::SystemCopyReasonFileUnopenable(error)};
                }
                case Unverifiable::kFileReplaced:
                    return {"the path now names a different file than the one mapped",
                            copy::SystemCopyReasonFileReplaced()};
                case Unverifiable::kNoResidentCopy:
                    return {"no copied page was resident when pagemap was read",
                            copy::SystemCopyReasonNoResidentCopy()};
                case Unverifiable::kMemoryUnreadable:
                    return {"a copied page could not be read",
                            copy::SystemCopyReasonMemoryUnreadable()};
                case Unverifiable::kFileUnreadable:
                    return {"the file could not be read at a copied page's offset",
                            copy::SystemCopyReasonFileUnreadable()};
                case Unverifiable::kBudgetExhausted:
                    return {"it has more copied pages than one scan compares",
                            copy::SystemCopyReasonBudgetExhausted()};
                case Unverifiable::kNone:
                    break;
            }
            return {"the comparison did not finish",
                    copy::SystemCopyReasonNotFinished()};
        }

        std::string hex_bytes(
                const std::array<std::uint8_t, kShownDifferenceBytes> &bytes,
                const std::size_t count
        ) {
            std::string text;
            for (std::size_t index = 0; index < count; ++index) {
                char chunk[4];
                std::snprintf(chunk, sizeof(chunk), "%02X", bytes[index]);
                if (index > 0) {
                    text += ' ';
                }
                text += chunk;
            }
            return text;
        }

        std::string hex_offset(const std::uint64_t offset) {
            std::ostringstream text;
            text << std::hex << offset;
            return text.str();
        }

        Finding make_finding(
                const char *label,
                const FindingSeverity severity,
                std::string detail,
                copy::CopyText label_copy,
                copy::CopyText detail_copy
        ) {
            return Finding{
                    .section = "MAPS",
                    .category = "SMAPS",
                    .label = label,
                    .detail = std::move(detail),
                    .severity = severity,
                    .label_copy = std::move(label_copy),
                    .detail_copy = std::move(detail_copy),
            };
        }

        Finding describe(const SmapsEntry &entry, const CopyComparison &comparison) {
            std::ostringstream detail;
            switch (comparison.outcome) {
                case CopyOutcome::kDiffers: {
                    const std::string offset_text = hex_offset(comparison.first_difference);
                    const std::string memory_text =
                            hex_bytes(comparison.memory_bytes, comparison.shown_bytes);
                    const std::string file_text =
                            hex_bytes(comparison.file_bytes, comparison.shown_bytes);
                    detail << entry.map.path << ": " << comparison.differing_pages << " of "
                           << comparison.copied_pages
                           << " privately copied executable page(s) differ from the file, first at"
                           << " file offset 0x" << std::hex << comparison.first_difference
                           << std::dec << " (memory "
                           << memory_text << ", file " << file_text << ")";
                    return make_finding(
                            "Modified page on system code mapping",
                            FindingSeverity::kHigh,
                            detail.str(),
                            copy::SystemCopyModifiedPage(),
                            copy::SystemCopyDetailDiffers(
                                    entry.map.path,
                                    comparison.differing_pages,
                                    comparison.copied_pages,
                                    offset_text,
                                    memory_text,
                                    file_text));
                }
                case CopyOutcome::kMatches:
                    detail << entry.map.path << ": " << comparison.matching_pages
                           << " privately copied executable page(s) match the file byte for byte";
                    return make_finding(
                            "Privately copied system code matches its file",
                            FindingSeverity::kLow,
                            detail.str(),
                            copy::SystemCopyCopiedMatchesFile(),
                            copy::SystemCopyDetailMatches(
                                    entry.map.path, comparison.matching_pages));
                case CopyOutcome::kUnverified:
                    break;
            }
            const ReasonDescription reason = describe_reason(comparison);
            detail << entry.map.path << " reports " << entry.anonymous_kb
                   << " kB anonymous executable pages that could not be compared with the file: "
                   << reason.text;
            if (comparison.matching_pages > 0) {
                detail << " (" << comparison.matching_pages << " of " << comparison.copied_pages
                       << " copied pages matched)";
                return make_finding(
                        "Anonymous executable pages on system mapping",
                        FindingSeverity::kMedium,
                        detail.str(),
                        copy::SystemCopyAnonymousUnverified(),
                        copy::SystemCopyDetailUnverifiedWithMatches(
                                entry.map.path,
                                entry.anonymous_kb,
                                reason.copy,
                                comparison.matching_pages,
                                comparison.copied_pages));
            }
            return make_finding(
                    "Anonymous executable pages on system mapping",
                    FindingSeverity::kMedium,
                    detail.str(),
                    copy::SystemCopyAnonymousUnverified(),
                    copy::SystemCopyDetailUnverified(
                            entry.map.path, entry.anonymous_kb, reason.copy));
        }

    }  // namespace

    SystemCopySignals detect_system_copies(const std::vector<SmapsEntry> &smaps) {
        SystemCopySignals signals;
        std::optional<CopyComparer> comparer;
        for (const SmapsEntry &entry: smaps) {
            if (!is_candidate(entry)) {
                continue;
            }
            if (!comparer.has_value()) {
                comparer.emplace();
            }
            signals.copies_present = true;
            const CopyComparison comparison = comparer->compare(entry.map);
            signals.modified = signals.modified || comparison.outcome == CopyOutcome::kDiffers;
            signals.unverified =
                    signals.unverified || comparison.outcome == CopyOutcome::kUnverified;
            auto finding = describe(entry, comparison);
            finding.modified_system_copy = comparison.outcome == CopyOutcome::kDiffers;
            finding.backing_path = entry.map.path;
            signals.findings.push_back(std::move(finding));
        }
        return signals;
    }

}  // namespace duckdetector::memory
