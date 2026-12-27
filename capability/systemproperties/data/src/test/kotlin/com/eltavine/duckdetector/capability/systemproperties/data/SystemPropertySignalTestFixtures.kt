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

package com.eltavine.duckdetector.capability.systemproperties.data

import com.eltavine.duckdetector.capability.systemproperties.domain.MultiSourcePropertyRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource

internal fun signalTestRead(
    property: String,
    value: String,
    category: SystemPropertyCategory = SystemPropertyCategory.PROPERTY_CONSISTENCY,
    source: SystemPropertySource = SystemPropertySource.REFLECTION,
    sourceValues: Map<SystemPropertySource, String> = mapOf(source to value),
): MultiSourcePropertyRead {
    return MultiSourcePropertyRead(
        property = property,
        category = category,
        preferredValue = value,
        preferredSource = source,
        sourceValues = sourceValues,
    )
}

internal fun signalTestReads(
    vararg reads: MultiSourcePropertyRead,
): Map<String, MultiSourcePropertyRead> {
    return reads.associateBy { it.property }
}

internal fun signalTestBuild(
    buildType: String = "userdebug",
    buildTags: String = "test-keys",
    buildFingerprint: String = "Brand/Device/Model:16/BUILD/123:$buildType/$buildTags",
): FrameworkBuildSnapshot {
    return FrameworkBuildSnapshot(
        buildType = buildType,
        buildTags = buildTags,
        buildFingerprint = buildFingerprint,
    )
}
