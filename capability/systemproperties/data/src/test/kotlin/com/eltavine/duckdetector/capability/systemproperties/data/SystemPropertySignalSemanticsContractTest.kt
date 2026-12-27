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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalKind
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.BuildProfileCoherence
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.BuildTagsFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.BuildTypeFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.FrameworkConstantDrift
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.Literal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.PartitionVerificationCoherence
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.PropertyBuildTagsFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.PropertyBuildTypeFingerprintTail
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.RawBootParameterMismatch
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.SourceMismatch
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.SourceMismatch.SourceObservation
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.VerifiedBootCoherence
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

class SystemPropertySignalSemanticsContractTest {

    @Test
    fun `legacy constructor defaults to Literal and keeps canonical fields`() {
        val signal = SystemPropertySignal(
            property = "external.raw.property",
            description = "External producer diagnostic text",
            value = "Raw value",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.WARNING,
            source = SystemPropertySource.REFLECTION,
            detail = "opaque line 1\nopaque line 2",
        )

        assertSame(Literal, signal.semantics)
        assertEquals(SystemPropertySignalKind.LITERAL, signal.semantics.kind)
        assertEquals("external.raw.property", signal.property)
        assertEquals("External producer diagnostic text", signal.description)
        assertEquals("Raw value", signal.value)
        assertEquals(SystemPropertyCategory.PROPERTY_CONSISTENCY, signal.category)
        assertEquals(SystemPropertySeverity.WARNING, signal.severity)
        assertEquals(SystemPropertySource.REFLECTION, signal.source)
        assertEquals("opaque line 1\nopaque line 2", signal.detail)
        assertEquals(signal, signal.copy(semantics = Literal))
    }

    @Test
    fun `every typed variant reports its stable kind and covers the enum`() {
        val typed: List<Pair<SystemPropertySignalKind, SystemPropertySignalSemantics>> = listOf(
            SystemPropertySignalKind.RAW_BOOT_PARAMETER_MISMATCH to RawBootParameterMismatch(
                "ro.boot.verifiedbootstate",
                "green",
                SystemPropertySource.GETPROP,
                "orange",
                SystemPropertySource.BOOTCONFIG,
            ),
            SystemPropertySignalKind.VERIFIED_BOOT_COHERENCE to VerifiedBootCoherence(
                "green",
                "unlocked",
                "unlocked",
            ),
            SystemPropertySignalKind.BUILD_PROFILE_COHERENCE to BuildProfileCoherence("user", "1"),
            SystemPropertySignalKind.PARTITION_VERIFICATION_COHERENCE to
                PartitionVerificationCoherence("green", listOf("partition.system.verified"), emptyList()),
            SystemPropertySignalKind.SOURCE_MISMATCH to SourceMismatch(
                "ro.boot.verifiedbootstate",
                listOf(SourceObservation(SystemPropertySource.REFLECTION, "green")),
            ),
            SystemPropertySignalKind.FRAMEWORK_CONSTANT_DRIFT to FrameworkConstantDrift(
                "ro.build.type",
                "user",
                "Build.TYPE",
                "userdebug",
            ),
            SystemPropertySignalKind.BUILD_TYPE_FINGERPRINT_TAIL to BuildTypeFingerprintTail(
                "userdebug",
                "user",
            ),
            SystemPropertySignalKind.BUILD_TAGS_FINGERPRINT_TAIL to BuildTagsFingerprintTail(
                "test-keys",
                "release-keys",
            ),
            SystemPropertySignalKind.PROPERTY_BUILD_TYPE_FINGERPRINT_TAIL to
                PropertyBuildTypeFingerprintTail("eng", "user"),
            SystemPropertySignalKind.PROPERTY_BUILD_TAGS_FINGERPRINT_TAIL to
                PropertyBuildTagsFingerprintTail("test-keys", "release-keys"),
        )

        typed.forEach { (expectedKind, semantics) -> assertEquals(expectedKind, semantics.kind) }
        assertEquals(SystemPropertySignalKind.entries.toSet(), typed.map { it.first }.plus(Literal.kind).toSet())
        assertEquals(11, SystemPropertySignalKind.entries.size)
        assertEquals(10, typed.size)
    }

    @Test
    fun `typed payloads retain raw technical strings without normalization`() {
        val observations = listOf(SourceObservation(SystemPropertySource.NATIVE_LIBC, "  GrEeN  "))
        val semantics = listOf(
            RawBootParameterMismatch(
                " ro.boot.flash.locked ",
                " Unknown Value ",
                SystemPropertySource.GETPROP,
                " 0 ",
                SystemPropertySource.CMDLINE,
            ),
            SourceMismatch(" ro.product.model ", observations),
            FrameworkConstantDrift("ro.build.tags", " release-keys ", "Build.TAGS", " test-keys "),
        )

        assertEquals(" ro.boot.flash.locked ", (semantics[0] as RawBootParameterMismatch).propertyName)
        assertEquals(" Unknown Value ", (semantics[0] as RawBootParameterMismatch).propertyValue)
        assertEquals(" 0 ", (semantics[0] as RawBootParameterMismatch).bootValue)
        assertEquals(" ro.product.model ", (semantics[1] as SourceMismatch).propertyName)
        assertEquals(observations, (semantics[1] as SourceMismatch).observations)
        assertEquals(" test-keys ", (semantics[2] as FrameworkConstantDrift).frameworkValue)
        assertEquals("  GrEeN  ", (semantics[1] as SourceMismatch).observations.single().value)
    }
}
