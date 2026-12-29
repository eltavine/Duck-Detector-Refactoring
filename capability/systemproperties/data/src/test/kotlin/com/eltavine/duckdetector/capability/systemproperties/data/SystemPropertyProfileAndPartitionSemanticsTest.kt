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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.BuildProfileCoherence
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.PartitionVerificationCoherence
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SystemPropertyProfileAndPartitionSemanticsTest {

    private val utils = SystemPropertyConsistencyUtils()

    @Test
    fun `user build with debuggable flag reports typed build profile arguments`() {
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.build.type",
                value = "user",
                category = SystemPropertyCategory.BUILD_PROFILE,
            ),
            signalTestRead(
                property = "ro.debuggable",
                value = "1",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
        )

        assertEquals(
            SystemPropertySignal(
                property = "Build profile coherence",
                description = "user build reports ro.debuggable=1",
                value = "Contradiction",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = SystemPropertySeverity.DANGER,
                source = SystemPropertySource.GETPROP,
                detail = "Effective build type=user\nro.debuggable=1",
                semantics = BuildProfileCoherence(buildType = "user", debuggable = "1"),
            ),
            utils.buildUserBuildDebugSignal(reads, frameworkBuildType = "userdebug"),
        )
    }

    @Test
    fun `blank build type property falls back to supplied framework value`() {
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.build.type",
                value = "  ",
                category = SystemPropertyCategory.BUILD_PROFILE,
            ),
            signalTestRead(
                property = "ro.debuggable",
                value = "1",
                category = SystemPropertyCategory.BUILD_PROFILE,
                source = SystemPropertySource.GETPROP,
            ),
        )

        assertEquals(
            SystemPropertySignal(
                property = "Build profile coherence",
                description = "user build reports ro.debuggable=1",
                value = "Contradiction",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = SystemPropertySeverity.DANGER,
                source = SystemPropertySource.GETPROP,
                detail = "Effective build type=User\nro.debuggable=1",
                semantics = BuildProfileCoherence(buildType = "User", debuggable = "1"),
            ),
            utils.buildUserBuildDebugSignal(reads, frameworkBuildType = "User"),
        )
    }

    @Test
    fun `non user build or non debuggable flag produces no profile signal`() {
        val debuggableUserDebug = signalTestReads(
            signalTestRead("ro.build.type", "userdebug", source = SystemPropertySource.GETPROP),
            signalTestRead("ro.debuggable", "1", source = SystemPropertySource.GETPROP),
        )
        val nonDebuggableUser = signalTestReads(
            signalTestRead("ro.build.type", "user", source = SystemPropertySource.GETPROP),
            signalTestRead("ro.debuggable", "0", source = SystemPropertySource.GETPROP),
        )

        assertNull(utils.buildUserBuildDebugSignal(debuggableUserDebug, frameworkBuildType = "user"))
        assertNull(utils.buildUserBuildDebugSignal(nonDebuggableUser, frameworkBuildType = "user"))
    }

    @Test
    fun `green boot with disabled and logging partitions reports typed danger signal`() {
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.boot.verifiedbootstate",
                value = "green",
                category = SystemPropertyCategory.VERIFIED_BOOT,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                property = "partition.system.verified",
                value = "0",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "partition.vendor.verified",
                value = "2",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
        )

        assertEquals(
            SystemPropertySignal(
                property = "Partition verification coherence",
                description = "Verified boot state conflicts with partition dm-verity flags",
                value = "Disabled",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = SystemPropertySeverity.DANGER,
                source = SystemPropertySource.GETPROP,
                detail = "ro.boot.verifiedbootstate=green\n" +
                    "Disabled partitions: partition.system.verified\n" +
                    "Logging partitions: partition.vendor.verified",
                semantics = PartitionVerificationCoherence(
                    verifiedBootState = "green",
                    disabledPartitions = listOf("partition.system.verified"),
                    loggingPartitions = listOf("partition.vendor.verified"),
                ),
            ),
            utils.buildPartitionVerificationSignal(reads),
        )
    }

    @Test
    fun `yellow boot with only logging partitions reports typed warning signal`() {
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.boot.verifiedbootstate",
                value = "yellow",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "partition.odm.verified",
                value = "2",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "partition.product.verified",
                value = "2",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "partition.system.verified",
                value = "1",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
        )

        assertEquals(
            SystemPropertySignal(
                property = "Partition verification coherence",
                description = "Verified boot state conflicts with partition dm-verity flags",
                value = "Logging",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = SystemPropertySeverity.WARNING,
                source = SystemPropertySource.REFLECTION,
                detail = "ro.boot.verifiedbootstate=yellow\n" +
                    "Logging partitions: partition.product.verified, partition.odm.verified",
                semantics = PartitionVerificationCoherence(
                    verifiedBootState = "yellow",
                    disabledPartitions = emptyList(),
                    loggingPartitions = listOf(
                        "partition.product.verified",
                        "partition.odm.verified",
                    ),
                ),
            ),
            utils.buildPartitionVerificationSignal(reads),
        )
    }

    @Test
    fun `coherent or non applicable partition flags produce no signal`() {
        val allVerified = signalTestReads(
            signalTestRead("ro.boot.verifiedbootstate", "green"),
            signalTestRead("partition.system.verified", "1"),
            signalTestRead("partition.vendor.verified", "1"),
        )
        val orangeDisabled = signalTestReads(
            signalTestRead("ro.boot.verifiedbootstate", "orange"),
            signalTestRead("partition.system.verified", "0"),
        )

        assertNull(utils.buildPartitionVerificationSignal(allVerified))
        assertNull(utils.buildPartitionVerificationSignal(orangeDisabled))
    }
}
