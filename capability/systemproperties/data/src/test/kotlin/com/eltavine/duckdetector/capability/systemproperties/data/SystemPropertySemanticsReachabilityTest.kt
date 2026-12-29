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

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalKind
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.Literal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertySemanticsReachabilityTest {

    private val utils = SystemPropertyConsistencyUtils()

    @Test
    fun `every kind is reachable through producers or the Literal default in canonical order`() {
        val snapshot = SystemPropertiesNativeSnapshot(
            bootconfigBootParams = mapOf("androidboot.verifiedbootstate" to "orange"),
        )
        val frameworkBuild = signalTestBuild(
            buildType = "userdebug",
            buildTags = "test-keys",
            buildFingerprint = "Brand/Device/Model:16/BUILD/123:eng/release-keys",
        )
        val reads = signalTestReads(
            signalTestRead(
                "ro.boot.verifiedbootstate",
                "green",
                category = SystemPropertyCategory.VERIFIED_BOOT,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                "ro.boot.flash.locked",
                "unlocked",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                "ro.boot.vbmeta.device_state",
                "unlocked",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                "ro.build.type",
                "user",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                "ro.build.tags",
                "test-keys",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                "ro.build.fingerprint",
                "Other/Device/Model:16/BUILD/456:user/release-keys",
                category = SystemPropertyCategory.BUILD_FINGERPRINT,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                "ro.debuggable",
                "1",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                "partition.system.verified",
                "0",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
        )

        val consistencySignals = utils.buildConsistencySignalsWithBuild(
            readsByProperty = reads,
            nativeSnapshot = snapshot,
            includeFrameworkFields = true,
            frameworkBuild = frameworkBuild,
        )
        val expectedKinds = listOf(
            SystemPropertySignalKind.RAW_BOOT_PARAMETER_MISMATCH,
            SystemPropertySignalKind.FRAMEWORK_CONSTANT_DRIFT,
            SystemPropertySignalKind.FRAMEWORK_CONSTANT_DRIFT,
            SystemPropertySignalKind.BUILD_TYPE_FINGERPRINT_TAIL,
            SystemPropertySignalKind.BUILD_TAGS_FINGERPRINT_TAIL,
            SystemPropertySignalKind.PROPERTY_BUILD_TYPE_FINGERPRINT_TAIL,
            SystemPropertySignalKind.PROPERTY_BUILD_TAGS_FINGERPRINT_TAIL,
            SystemPropertySignalKind.VERIFIED_BOOT_COHERENCE,
            SystemPropertySignalKind.BUILD_PROFILE_COHERENCE,
            SystemPropertySignalKind.PARTITION_VERIFICATION_COHERENCE,
        )
        assertEquals(expectedKinds, consistencySignals.map { it.semantics.kind })

        val sourceRead = signalTestRead(
            property = "ro.product.model",
            value = "Model A",
            category = SystemPropertyCategory.BUILD_PROFILE,
            source = SystemPropertySource.GETPROP,
            sourceValues = linkedMapOf(
                SystemPropertySource.GETPROP to "Model A",
                SystemPropertySource.REFLECTION to "Model B",
            ),
        )
        val sourceSignals = utils.buildSourceMismatchSignals(listOf(sourceRead))
        assertEquals(
            listOf(SystemPropertySignalKind.SOURCE_MISMATCH),
            sourceSignals.map { it.semantics.kind },
        )

        assertTrue((consistencySignals + sourceSignals).none { it.semantics === Literal })
        val legacySignal = SystemPropertySignal(
            property = "external.raw.property",
            description = "Unmapped external diagnostic",
            value = "Raw value",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.NEUTRAL,
            source = SystemPropertySource.REFLECTION,
        )
        val reachableKinds = (consistencySignals + sourceSignals + legacySignal)
            .map { it.semantics.kind }
            .toSet()
        assertEquals(SystemPropertySignalKind.entries.toSet(), reachableKinds)
    }

    @Test
    fun `disabling framework fields skips only framework constant drift findings`() {
        val snapshot = SystemPropertiesNativeSnapshot()
        val frameworkBuild = signalTestBuild(
            buildType = "userdebug",
            buildTags = "test-keys",
        )
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.build.type",
                value = "user",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
        )

        val withFrameworkFields = utils.buildConsistencySignalsWithBuild(
            readsByProperty = reads,
            nativeSnapshot = snapshot,
            includeFrameworkFields = true,
            frameworkBuild = frameworkBuild,
        )
        val withoutFrameworkFields = utils.buildConsistencySignalsWithBuild(
            readsByProperty = reads,
            nativeSnapshot = snapshot,
            includeFrameworkFields = false,
            frameworkBuild = frameworkBuild,
        )

        assertEquals(
            listOf(
                SystemPropertySignalKind.FRAMEWORK_CONSTANT_DRIFT,
                SystemPropertySignalKind.PROPERTY_BUILD_TYPE_FINGERPRINT_TAIL,
            ),
            withFrameworkFields.map { it.semantics.kind },
        )
        assertEquals(
            listOf(SystemPropertySignalKind.PROPERTY_BUILD_TYPE_FINGERPRINT_TAIL),
            withoutFrameworkFields.map { it.semantics.kind },
        )
    }
}
