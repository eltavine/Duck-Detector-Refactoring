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

#ifndef DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_MAPS_H
#define DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_MAPS_H

#include "common/self_art_method_integrity.h"

#if defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)

#include <string>
#include <vector>

namespace duckdetector::common {

    // Reads /proc/self/maps via raw Linux syscalls to avoid libc interposition.
    std::string read_art_proc_self_maps_syscall();

    // Builds an AddressClassifier over parsed executable mappings and exact dladdr symbols.
    AddressClassifier make_art_address_classifier(const std::vector<ArtCodeMapping> &ranges);

}  // namespace duckdetector::common

#endif  // defined(__ANDROID__) || defined(DUCKDETECTOR_ENABLE_JNI)
#endif  // DUCKDETECTOR_COMMON_SELF_ART_METHOD_INTEGRITY_MAPS_H
