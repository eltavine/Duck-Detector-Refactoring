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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.RawBootParameterMismatch
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics.VerifiedBootCoherence
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertyRawBootSignalSemanticsTest {

    private val utils = SystemPropertyConsistencyUtils()

    @Test
    fun `bootconfig mismatch carries typed arguments and canonical fields`() {
        val read = signalTestRead(
            property = "ro.boot.verifiedbootstate",
            value = "green",
            category = SystemPropertyCategory.VERIFIED_BOOT,
            source = SystemPropertySource.GETPROP,
        )
        val snapshot = SystemPropertiesNativeSnapshot(
            bootconfigBootParams = mapOf("androidboot.verifiedbootstate" to "orange"),
        )

        val signals = utils.buildRawBootSignals(mapOf(read.property to read), snapshot)

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "ro.boot.verifiedbootstate <> androidboot.* from /proc/bootconfig",
                    description = "Android property disagrees with raw boot parameter",
                    value = "Contradiction",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.DANGER,
                    source = SystemPropertySource.BOOTCONFIG,
                    detail = "ro.boot.verifiedbootstate via getprop = green\n" +
                        "androidboot.* from /proc/bootconfig = orange",
                    semantics = RawBootParameterMismatch(
                        propertyName = "ro.boot.verifiedbootstate",
                        propertyValue = "green",
                        propertySource = SystemPropertySource.GETPROP,
                        bootValue = "orange",
                        bootSource = SystemPropertySource.BOOTCONFIG,
                    ),
                ),
            ),
            signals,
        )
    }

    @Test
    fun `cmdline mismatch passes raw values through unchanged`() {
        val read = signalTestRead(
            property = "ro.boot.vbmeta.device_state",
            value = "Unlocked",
            category = SystemPropertyCategory.VERIFIED_BOOT,
            source = SystemPropertySource.REFLECTION,
        )
        val snapshot = SystemPropertiesNativeSnapshot(
            cmdlineBootParams = mapOf("androidboot.vbmeta.device_state" to " locked "),
        )

        val signals = utils.buildRawBootSignals(mapOf(read.property to read), snapshot)

        assertEquals(
            listOf(
                SystemPropertySignal(
                    property = "ro.boot.vbmeta.device_state <> androidboot.* from /proc/cmdline",
                    description = "Android property disagrees with raw boot parameter",
                    value = "Contradiction",
                    category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    severity = SystemPropertySeverity.DANGER,
                    source = SystemPropertySource.CMDLINE,
                    detail = "ro.boot.vbmeta.device_state via Reflection = Unlocked\n" +
                        "androidboot.* from /proc/cmdline =  locked ",
                    semantics = RawBootParameterMismatch(
                        propertyName = "ro.boot.vbmeta.device_state",
                        propertyValue = "Unlocked",
                        propertySource = SystemPropertySource.REFLECTION,
                        bootValue = " locked ",
                        bootSource = SystemPropertySource.CMDLINE,
                    ),
                ),
            ),
            signals,
        )
    }

    @Test
    fun `matching normalized raw boot values produce no signal`() {
        val read = signalTestRead(
            property = "ro.boot.flash.locked",
            value = "unlocked",
            category = SystemPropertyCategory.VERIFIED_BOOT,
            source = SystemPropertySource.GETPROP,
        )
        val snapshot = SystemPropertiesNativeSnapshot(
            cmdlineBootParams = mapOf("androidboot.flash.locked" to "0"),
        )

        assertTrue(utils.buildRawBootSignals(mapOf(read.property to read), snapshot).isEmpty())
    }

    @Test
    fun `green verified boot with unlocked indicators reports typed coherence signal`() {
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.boot.verifiedbootstate",
                value = "green",
                category = SystemPropertyCategory.VERIFIED_BOOT,
                source = SystemPropertySource.GETPROP,
            ),
            signalTestRead(
                property = "ro.boot.flash.locked",
                value = "unlocked",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "ro.boot.vbmeta.device_state",
                value = "unlocked",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
        )

        assertEquals(
            SystemPropertySignal(
                property = "Verified boot coherence",
                description = "Verified boot state conflicts with lock state",
                value = "Contradiction",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = SystemPropertySeverity.DANGER,
                source = SystemPropertySource.GETPROP,
                detail = "ro.boot.verifiedbootstate=green\n" +
                    "ro.boot.flash.locked=unlocked\n" +
                    "ro.boot.vbmeta.device_state=unlocked",
                semantics = VerifiedBootCoherence(
                    verifiedBootState = "green",
                    flashLocked = "unlocked",
                    vbmetaDeviceState = "unlocked",
                ),
            ),
            utils.buildVerifiedBootLockSignal(reads),
        )
    }

    @Test
    fun `orange verified boot keeps raw indicator spelling in typed arguments`() {
        val reads = signalTestReads(
            signalTestRead(
                property = "ro.boot.verifiedbootstate",
                value = "ORANGE",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "ro.boot.flash.locked",
                value = "1",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
            signalTestRead(
                property = "ro.boot.vbmeta.device_state",
                value = "unlocked",
                category = SystemPropertyCategory.VERIFIED_BOOT,
            ),
        )

        assertEquals(
            SystemPropertySignal(
                property = "Verified boot coherence",
                description = "Verified boot state conflicts with lock state",
                value = "Contradiction",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = SystemPropertySeverity.DANGER,
                source = SystemPropertySource.REFLECTION,
                detail = "ro.boot.verifiedbootstate=ORANGE\n" +
                    "ro.boot.flash.locked=1\n" +
                    "ro.boot.vbmeta.device_state=unlocked",
                semantics = VerifiedBootCoherence(
                    verifiedBootState = "ORANGE",
                    flashLocked = "1",
                    vbmetaDeviceState = "unlocked",
                ),
            ),
            utils.buildVerifiedBootLockSignal(reads),
        )
    }

    @Test
    fun `coherent locked indicators produce no verified boot signal`() {
        val greenLocked = signalTestReads(
            signalTestRead("ro.boot.verifiedbootstate", "green"),
            signalTestRead("ro.boot.flash.locked", "1"),
            signalTestRead("ro.boot.vbmeta.device_state", "locked"),
        )
        val orangeUnlocked = signalTestReads(
            signalTestRead("ro.boot.verifiedbootstate", "orange"),
            signalTestRead("ro.boot.flash.locked", "0"),
            signalTestRead("ro.boot.vbmeta.device_state", "unlocked"),
        )

        assertNull(utils.buildVerifiedBootLockSignal(greenLocked))
        assertNull(utils.buildVerifiedBootLockSignal(orangeUnlocked))
    }
}
