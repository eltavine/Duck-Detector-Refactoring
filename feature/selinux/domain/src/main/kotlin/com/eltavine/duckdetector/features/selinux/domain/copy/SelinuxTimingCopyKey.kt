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

package com.eltavine.duckdetector.features.selinux.domain.copy


enum class SelinuxTimingCopyKey : SelinuxCopyKey {
    ROW_COLLECTION_FAILED,
    ROW_NO_PARENT,
    ROW_PREAMBLE,
    ROW_PARENT,
    ROW_PARENT_PROTOCOL_CURRENT,
    ROW_PARENT_PROTOCOL_LEGACY,
    ROW_PARENT_MIGRATION_PARTIAL,
    ROW_PARENT_PARTIAL_DIAGNOSTIC,
    ROW_PARENT_MISSING,
    ROW_CHILD,
    ROW_CHILD_NOTE,
    ROW_VALUE_NS,
    ROW_VALUE_NOT_AVAILABLE,
}
