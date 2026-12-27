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

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.BuildTagsFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.BuildTypeFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.PropertyBuildTagsFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.PropertyBuildTypeFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertyFingerprintSignalSemanticsTest {

    private val utils = SystemPropertyConsistencyUtils()

    @Test
    fun `all fingerprint tail drift producers attach distinct typed semantics`() {
        val snapshot = signalTestBuild(
            buildType = "userdebug",
            buildTags = "test-keys",
            buildFingerprint = "Brand/Device/Model:16/BUILD/123:user/release-keys",
        )
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.build.type",
                value = "eng",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                property = "ro.build.tags",
                value = "test-keys",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.NATIVE_LIBC,
            ),
        )

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "Build.TYPE <> fingerprint tail",
                    description = "Build type disagrees with fingerprint format tail",
                    value = "Type drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.BUILD,
                    detail = "Build.TYPE=userdebug\nFingerprint type=user",
                    semantics = BuildTypeFingerprintTail(
                        buildType = "userdebug",
                        fingerprintType = "user",
                    ),
                ),
                SystemPropertySignal(
                    property = "Build.TAGS <> fingerprint tail",
                    description = "Build tags disagree with fingerprint format tail",
                    value = "Tags drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.BUILD,
                    detail = "Build.TAGS=test-keys\nFingerprint tags=release-keys",
                    semantics = BuildTagsFingerprintTail(
                        buildTags = "test-keys",
                        fingerprintTags = "release-keys",
                    ),
                ),
                SystemPropertySignal(
                    property = "ro.build.type <> fingerprint tail",
                    description = "ro.build.type disagrees with fingerprint format tail",
                    value = "Type drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.GETPROP,
                    detail = "ro.build.type=eng\nFingerprint type=user",
                    semantics = PropertyBuildTypeFingerprintTail(
                        propertyValue = "eng",
                        fingerprintType = "user",
                    ),
                ),
                SystemPropertySignal(
                    property = "ro.build.tags <> fingerprint tail",
                    description = "ro.build.tags disagrees with fingerprint format tail",
                    value = "Tags drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.NATIVE_LIBC,
                    detail = "ro.build.tags=test-keys\nFingerprint tags=release-keys",
                    semantics = PropertyBuildTagsFingerprintTail(
                        propertyValue = "test-keys",
                        fingerprintTags = "release-keys",
                    ),
                ),
            ),
            utils.buildBuildFingerprintTailSignals(reads, snapshot),
        )
    }

    @Test
    fun `property fingerprint tail arguments keep raw spelling and whitespace`() {
        val snapshot = signalTestBuild(
            buildType = "user",
            buildTags = "release-keys",
        )
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.build.type",
                value = " Eng ",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
        )

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "ro.build.type <> fingerprint tail",
                    description = "ro.build.type disagrees with fingerprint format tail",
                    value = "Type drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.GETPROP,
                    detail = "ro.build.type= Eng \nFingerprint type=user",
                    semantics = PropertyBuildTypeFingerprintTail(
                        propertyValue = " Eng ",
                        fingerprintType = "user",
                    ),
                ),
            ),
            utils.buildBuildFingerprintTailSignals(reads, snapshot),
        )
    }

    @Test
    fun `normalized equal values or unparseable fingerprint produce no signals`() {
        val consistentSnapshot = signalTestBuild(
            buildType = "userdebug",
            buildTags = "test-keys",
        )
        val consistentReads = signalTestReads(
            signalTestRead("ro.build.type", " USERDEBUG "),
            signalTestRead("ro.build.tags", " test-keys "),
        )
        val differingReads = signalTestReads(
            signalTestRead("ro.build.type", "eng"),
            signalTestRead("ro.build.tags", "release-keys"),
        )
        val malformedFingerprint = signalTestBuild(
            buildFingerprint = "Brand/Device/Model:16-BUILD-123",
        )
        val blankFingerprint = signalTestBuild(buildFingerprint = "")

        assertTrue(
            utils.buildBuildFingerprintTailSignals(consistentReads, consistentSnapshot).isEmpty(),
        )
        assertTrue(
            utils.buildBuildFingerprintTailSignals(differingReads, malformedFingerprint).isEmpty(),
        )
        assertTrue(
            utils.buildBuildFingerprintTailSignals(differingReads, blankFingerprint).isEmpty(),
        )
    }
}
