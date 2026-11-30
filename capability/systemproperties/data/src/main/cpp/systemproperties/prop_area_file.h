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

#pragma once

#include "systemproperties/prop_area_parser.h"

#include <optional>
#include <string>
#include <vector>

namespace systemproperties {

    // init creates one property area per SELinux context in this directory.
    constexpr const char *kPropDir = "/dev/__properties__";

    // True for the entries of kPropDir that are not property areas.
    bool is_skipped_entry(const char *name);

    // Enumerates ordinary context files via Bionic property_info, plus readable directory entries.
    // This does not grant access to any individual property area.
    std::vector<std::string> read_catalog_prop_area_contexts(
            const std::string &path = std::string(kPropDir) + "/property_info");
    std::vector<std::string> discover_prop_area_contexts(
            const std::string &directory_path = kPropDir);

    // Raw observations shared by SystemProperties and CustomROM; consumers retain their
    // own scoring, presentation and context accounting. Do not cache across scan epochs.
    struct PropAreaPathStat {
        bool available = false;
        bool regular = false;
        unsigned mode = 0;
        unsigned uid = 0;
        unsigned gid = 0;
    };

    struct PropAreaMetadata {
        PropAreaPathStat link;     // lstat: SystemProperties' original metadata view
        PropAreaPathStat target;   // stat: CustomROM's original metadata view
        bool link_stable = false;
        std::optional<std::string> label;  // lgetxattr, if readable
    };

    enum class PropAreaMetadataView { kStableRegularLink, kResolvedPath };

    struct PropAreaObservation {
        PropAreaMetadata metadata;
        std::optional<std::vector<HoleRun>> holes;
        bool readable = false;
        bool allocation_overlap = false;
    };

    // Both detectors call this collector. It reads metadata, checks a stable Bionic
    // property trie and returns neutral observations, not verdicts or signals.
    PropAreaObservation inspect_prop_area(
            const std::string &path,
            bool mark_dirty_backup,
            const PropAreaParser::PropertyVisitor &visit_property = {},
            bool scan_layout = true
    );

    // Preserve each pre-existing UI's metadata semantics without duplicating checks.
    std::optional<std::string> describe_prop_area_metadata(
            const PropAreaMetadata &metadata,
            const std::string &context,
            PropAreaMetadataView view
    );
    std::string describe_prop_area_holes(const std::string &context,
                                         const std::vector<HoleRun> &holes);

    // Reads a property area into a stable read-only snapshot, checking Bionic magic,
    // version, and bytes_used against the actual file size and minimum layout.
    // Android 10 starts live allocations immediately after the root node; Android 11+
    // reserves PROP_VALUE_MAX bytes there (Bionic prop_area.h, prop_area constructor).
    // When mark_dirty_backup is true, reserve that range before walking live objects;
    // an overlap is malformed layout, not an ordinary hole.
    // Returns holes, or nullopt if the file cannot be read stably or does not parse.
    std::optional<std::vector<HoleRun>> scan_prop_area_file(
            const std::string &path,
            bool mark_dirty_backup,
            const PropAreaParser::PropertyVisitor &visit_property = {},
            bool *allocation_overlap = nullptr
    );

}  // namespace systemproperties
