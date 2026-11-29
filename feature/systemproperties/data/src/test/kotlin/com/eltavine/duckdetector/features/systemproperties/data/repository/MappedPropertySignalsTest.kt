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

package com.eltavine.duckdetector.features.systemproperties.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.PropAreaValueRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.features.systemproperties.data.rules.SystemPropertiesCatalog
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MappedPropertySignalsTest {

    @Test
    fun `attestation manufacturers are tracked and compared against their own libc reads`() {
        val attestation = "ro.product.manufacturer_for_attestation"
        val vendor = "ro.product.vendor.manufacturer"
        assertTrue(SystemPropertiesCatalog.infoProperties.containsAll(listOf(attestation, vendor)))
        val reads = listOf(
            PropAreaValueRead("ro.product.manufacturer", "build_prop", "product", "product"),
            PropAreaValueRead(attestation, "build_prop", "attestation", "attestation"),
            PropAreaValueRead(vendor, "build_prop", "vendor", "vendor"),
        )
        val matching = SystemPropertiesNativeSnapshot(rawPropertyReads = reads)
        assertTrue(buildRawPropertySignals(matching).isEmpty())

        for (property in listOf(attestation, vendor)) {
            val mismatch = matching.copy(rawPropertyReads = reads.map {
                if (it.property == property) it.copy(libcValue = "spoofed") else it
            })
            val signal = buildRawPropertySignals(mismatch).single()
            assertEquals("$property [prop area]", signal.property)
            assertEquals(SystemPropertySeverity.DANGER, signal.severity)
        }
    }

    @Test
    fun `mapped file mismatch is danger even when regular libc snapshot agrees with spoofed value`() {
        val snapshot = SystemPropertiesNativeSnapshot(
            libcProperties = mapOf("ro.product.model" to "fake model"),
            rawPropertyAreaCount = 1,
            rawPropertyReads = listOf(
                PropAreaValueRead("ro.product.model", "system_prop", "real model", "fake model"),
            ),
        )

        val signal = buildRawPropertySignals(snapshot).single()
        assertEquals(SystemPropertySeverity.DANGER, signal.severity)
        assertTrue(signal.detail.orEmpty().contains("real model"))
        assertTrue(signal.detail.orEmpty().contains("fake model"))
        assertEquals(SystemPropertiesMethodOutcome.DANGER,
            buildRawPropertyMethod(snapshot).outcome)
    }

    @Test
    fun `appcompat reference is compared exactly and kept in mismatch evidence`() {
        val read = PropAreaValueRead(
            property = "ro.product.model",
            context = "build_prop",
            areaValue = "compat model",
            libcValue = "compat model",
            areaProperty = "ro.appcompat_override.ro.product.model",
        )
        val matching = SystemPropertiesNativeSnapshot(rawPropertyReads = listOf(read))
        assertTrue(buildRawPropertySignals(matching).isEmpty())
        assertEquals(SystemPropertiesMethodOutcome.CLEAN,
            buildRawPropertyMethod(matching).outcome)

        val different = matching.copy(rawPropertyReads = listOf(read.copy(libcValue = "fake model")))
        val signal = buildRawPropertySignals(different).single()
        assertEquals(SystemPropertySeverity.DANGER, signal.severity)
        assertTrue(signal.detail.orEmpty().contains(read.areaProperty))
        assertTrue(signal.detail.orEmpty().contains("compat model"))
        assertTrue(signal.detail.orEmpty().contains("fake model"))
    }

    @Test
    fun `matching empty mutable and long values are clean`() {
        val longValue = "x".repeat(512)
        val snapshot = SystemPropertiesNativeSnapshot(
            rawPropertyReads = listOf(
                PropAreaValueRead("ro.empty", "system_prop", "", ""),
                PropAreaValueRead("persist.sys.usb.config", "system_prop", "mtp", "mtp"),
                PropAreaValueRead("ro.long", "system_prop", longValue, longValue),
            ),
        )

        assertTrue(buildRawPropertySignals(snapshot).isEmpty())
        assertEquals(SystemPropertiesMethodOutcome.CLEAN,
            buildRawPropertyMethod(snapshot).outcome)
        assertEquals("3 checked", buildRawPropertyMethod(snapshot).summary)
    }

    @Test
    fun `property present in area but missing from libc is not an empty match`() {
        val snapshot = SystemPropertiesNativeSnapshot(
            rawPropertyReads = listOf(PropAreaValueRead("ro.hidden", "system_prop", "", null)),
        )

        val signal = buildRawPropertySignals(snapshot).single()
        assertEquals(SystemPropertySeverity.DANGER, signal.severity)
        assertTrue(signal.detail.orEmpty().contains("<missing>"))
    }

    @Test
    fun `mapped comparison does not normalize spaces or case`() {
        val snapshot = SystemPropertiesNativeSnapshot(
            rawPropertyReads = listOf(
                PropAreaValueRead("ro.spaces", "system_prop", "model ", "model"),
                PropAreaValueRead("ro.case", "system_prop", "Model", "model"),
            ),
        )

        assertEquals(2, buildRawPropertySignals(snapshot).size)
    }

    @Test
    fun `mapped areas without stable property pairs do not report clean`() {
        val snapshot = SystemPropertiesNativeSnapshot(rawPropertyAreaCount = 5)

        assertTrue(buildRawPropertySignals(snapshot).isEmpty())
        assertEquals(SystemPropertiesMethodOutcome.SUPPORT,
            buildRawPropertyMethod(snapshot).outcome)
        assertEquals("Unavailable", buildRawPropertyMethod(snapshot).summary)
    }

}
