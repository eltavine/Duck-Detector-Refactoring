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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.FrameworkConstantDrift
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.SourceMismatch
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.SourceMismatch.SourceObservation
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertySourceAndFrameworkSemanticsTest {

    private val utils = SystemPropertyConsistencyUtils()

    @Test
    fun `critical source mismatch orders sanitized observations in typed payload`() {
        val read = MultiSourcePropertyRead(
            property = "ro.boot.verifiedbootstate",
            category = SystemPropertyCategory.VERIFIED_BOOT,
            preferredValue = "green",
            preferredSource = SystemPropertySource.REFLECTION,
            sourceValues = linkedMapOf(
                SystemPropertySource.JVM to " green",
                SystemPropertySource.BUILD to "Must use __system_property_read_callback() to read",
                SystemPropertySource.NATIVE_LIBC to "orange",
                SystemPropertySource.GETPROP to "green",
                SystemPropertySource.REFLECTION to " green ",
                SystemPropertySource.CMDLINE to "   ",
            ),
        )

        val signals = utils.buildSourceMismatchSignals(listOf(read))

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "ro.boot.verifiedbootstate",
                    description = "Property source mismatch",
                    value = "Diverged",
                    category = SystemPropertyCategory.SOURCE_CONSISTENCY,
                    severity = SystemPropertySeverity.DANGER,
                    source = SystemPropertySource.REFLECTION,
                    detail = "Reflection: green\n" +
                        "getprop: green\n" +
                        "Native libc: orange\n" +
                        "System.getProperty: green",
                    semantics = SourceMismatch(
                        propertyName = "ro.boot.verifiedbootstate",
                        observations = listOf(
                            SourceObservation(SystemPropertySource.REFLECTION, "green"),
                            SourceObservation(SystemPropertySource.GETPROP, "green"),
                            SourceObservation(SystemPropertySource.NATIVE_LIBC, "orange"),
                            SourceObservation(SystemPropertySource.JVM, "green"),
                        ),
                    ),
                ),
            ),
            signals,
        )
    }

    @Test
    fun `non critical source mismatch keeps preferred source and typed warning`() {
        val read = MultiSourcePropertyRead(
            property = "ro.product.model",
            category = SystemPropertyCategory.BUILD_PROFILE,
            preferredValue = "Model A",
            preferredSource = SystemPropertySource.GETPROP,
            sourceValues = linkedMapOf(
                SystemPropertySource.GETPROP to "Model A",
                SystemPropertySource.REFLECTION to " Model B ",
            ),
        )

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "ro.product.model",
                    description = "Property source mismatch",
                    value = "Diverged",
                    category = SystemPropertyCategory.SOURCE_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.GETPROP,
                    detail = "Reflection: Model B\ngetprop: Model A",
                    semantics = SourceMismatch(
                        propertyName = "ro.product.model",
                        observations = listOf(
                            SourceObservation(SystemPropertySource.REFLECTION, "Model B"),
                            SourceObservation(SystemPropertySource.GETPROP, "Model A"),
                        ),
                    ),
                ),
            ),
            utils.buildSourceMismatchSignals(listOf(read)),
        )
    }

    @Test
    fun `framework constant drift reports typed identifiers for all three fields`() {
        val snapshot = signalTestBuild(
            buildType = "userdebug",
            buildTags = "test-keys",
            buildFingerprint = "Brand/Device/Model:16/BUILD/123:user/release-keys",
        )
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.build.type",
                value = "user",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                property = "ro.build.tags",
                value = "release-keys",
                category = SystemPropertyCategory.BUILD_PROFILE,
            ),
            signalTestRead(
                property = "ro.build.fingerprint",
                value = "Other/Device/Model:16/BUILD/999:user/release-keys",
                category = SystemPropertyCategory.BUILD_FINGERPRINT,
                source = SystemPropertySource.GETPROP,
            ),
        )

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "ro.build.type <> Build.TYPE",
                    description = "Framework constant disagrees with system property",
                    value = "Drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.BUILD,
                    detail = "ro.build.type=user\nBuild.TYPE=userdebug",
                    semantics = FrameworkConstantDrift(
                        propertyName = "ro.build.type",
                        propertyValue = "user",
                        frameworkName = "Build.TYPE",
                        frameworkValue = "userdebug",
                    ),
                ),
                SystemPropertySignal(
                    property = "ro.build.tags <> Build.TAGS",
                    description = "Framework constant disagrees with system property",
                    value = "Drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.BUILD,
                    detail = "ro.build.tags=release-keys\nBuild.TAGS=test-keys",
                    semantics = FrameworkConstantDrift(
                        propertyName = "ro.build.tags",
                        propertyValue = "release-keys",
                        frameworkName = "Build.TAGS",
                        frameworkValue = "test-keys",
                    ),
                ),
                SystemPropertySignal(
                    property = "ro.build.fingerprint <> Build.FINGERPRINT",
                    description = "Framework constant disagrees with system property",
                    value = "Drift",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.WARNING,
                    source = SystemPropertySource.BUILD,
                    detail = "ro.build.fingerprint=Other/Device/Model:16/BUILD/999:user/release-keys\n" +
                        "Build.FINGERPRINT=Brand/Device/Model:16/BUILD/123:user/release-keys",
                    semantics = FrameworkConstantDrift(
                        propertyName = "ro.build.fingerprint",
                        propertyValue = "Other/Device/Model:16/BUILD/999:user/release-keys",
                        frameworkName = "Build.FINGERPRINT",
                        frameworkValue = "Brand/Device/Model:16/BUILD/123:user/release-keys",
                    ),
                ),
            ),
            utils.buildFrameworkConsistencySignals(reads, snapshot),
        )
    }

    @Test
    fun `normalized equal or blank framework pairs produce no drift signals`() {
        val snapshot = signalTestBuild(
            buildType = "userdebug",
            buildTags = "test-keys",
            buildFingerprint = "Brand/Device/Model:16/BUILD/123:user/release-keys",
        )
        val matching = signalTestReads(
            signalTestRead("ro.build.type", " USERDEBUG "),
            signalTestRead("ro.build.tags", "test-keys"),
            signalTestRead("ro.build.fingerprint", "Brand/Device/Model:16/BUILD/123:user/release-keys"),
        )
        val blankProperty = signalTestReads(signalTestRead("ro.build.type", "  "))
        val blankFramework = signalTestBuild(
            buildType = "",
            buildTags = "",
            buildFingerprint = "",
        )

        assertTrue(utils.buildFrameworkConsistencySignals(matching, snapshot).isEmpty())
        assertTrue(utils.buildFrameworkConsistencySignals(blankProperty, snapshot).isEmpty())
        assertTrue(
            utils.buildFrameworkConsistencySignals(
                signalTestReads(
                    signalTestRead("ro.build.type", "user"),
                    signalTestRead("ro.build.tags", "release-keys"),
                    signalTestRead("ro.build.fingerprint", "Other/Device/Model:16/BUILD/999:user/release-keys"),
                ),
                blankFramework,
            ).isEmpty(),
        )
    }
}
