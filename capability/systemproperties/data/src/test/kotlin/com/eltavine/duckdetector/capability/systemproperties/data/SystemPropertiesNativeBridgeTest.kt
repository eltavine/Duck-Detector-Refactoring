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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertiesNativeBridgeTest {

    private val bridge = SystemPropertiesNativeBridge()

    @Test
    fun `parse preserves exact mapped values and paired libc reads`() {
        val snapshot = bridge.parse(listOf(
            "AVAILABLE=1",
            "PROP_AREA_READ_CONTEXTS=3",
            "PROP_AREA_READ=ro.product.model\tu:object_r:exported_default_prop:s0\t1",
            "PROP_AREA_VALUE=ro.product.model\t 设备|model  ",
            "PROP_AREA_LIBC_VALUE=ro.product.model\tfake model",
            "PROP_AREA_READ=persist.test\tu:object_r:system_prop:s0\t1",
            "PROP_AREA_VALUE=persist.test\t",
            "PROP_AREA_LIBC_VALUE=persist.test\t",
            "PROP_AREA_READ=ro.hidden\tu:object_r:system_prop:s0\t0",
            "PROP_AREA_VALUE=ro.hidden\t",
        ).joinToString("\n"))

        assertEquals(3, snapshot.rawPropertyAreaCount)
        assertEquals(3, snapshot.rawPropertyReads.size)
        assertEquals(" 设备|model  ", snapshot.rawPropertyReads[0].areaValue)
        assertEquals("fake model", snapshot.rawPropertyReads[0].libcValue)
        assertEquals("", snapshot.rawPropertyReads[1].libcValue)
        assertEquals(null, snapshot.rawPropertyReads[2].libcValue)
        assertEquals("ro.product.model", snapshot.rawPropertyReads[0].areaProperty)
    }

    @Test
    fun `parse keeps the appcompat lookup name separate from requested property`() {
        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            PROP_AREA_READ=ro.product.model	u:object_r:build_prop:s0	1	ro.appcompat_override.ro.product.model
            PROP_AREA_VALUE=ro.product.model	compat model
            PROP_AREA_LIBC_VALUE=ro.product.model	compat model
            """.trimIndent(),
        )

        val read = snapshot.rawPropertyReads.single()
        assertEquals("ro.product.model", read.property)
        assertEquals("ro.appcompat_override.ro.product.model", read.areaProperty)
        assertEquals("compat model", read.areaValue)
        assertEquals(read.areaValue, read.libcValue)
    }

    @Test
    fun `literal backslash n does not become equal to a newline`() {
        val snapshot = bridge.parse(listOf(
            "AVAILABLE=1",
            "PROP_AREA_READ=ro.test\tu:object_r:system_prop:s0\t1",
            "PROP_AREA_VALUE=ro.test\ta\\\\nb",
            "PROP_AREA_LIBC_VALUE=ro.test\ta\\nb",
        ).joinToString("\n"))

        val read = snapshot.rawPropertyReads.single()
        assertEquals("a\\nb", read.areaValue)
        assertEquals("a\nb", read.libcValue)
    }

    @Test
    fun `incomplete records do not become missing libc evidence`() {
        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            PROP_AREA_READ_CONTEXTS=-1
            PROP_AREA_READ=ro.missing.raw	u:object_r:system_prop:s0	1
            PROP_AREA_LIBC_VALUE=ro.missing.raw	1
            PROP_AREA_READ=ro.missing.libc	u:object_r:system_prop:s0	1
            PROP_AREA_VALUE=ro.missing.libc	1
            PROP_AREA_READ=ro.invalid	u:object_r:system_prop:s0	unknown
            PROP_AREA_VALUE=ro.invalid	1
            """.trimIndent(),
        )

        assertEquals(0, snapshot.rawPropertyAreaCount)
        assertTrue(snapshot.rawPropertyReads.isEmpty())
    }

    @Test
    fun `older payload leaves independent property reads unavailable`() {
        val snapshot = bridge.parse("AVAILABLE=1\nPROP=ro.secure|1")

        assertEquals(0, snapshot.rawPropertyAreaCount)
        assertTrue(snapshot.rawPropertyReads.isEmpty())
    }

    @Test
    fun `parse reads prop area availability and findings`() {
        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            PROP=ro.secure|1
            RO_HANDLE_AVAILABLE=1
            RO_HANDLE_CHECKED=7
            PROP_AREA_AVAILABLE=1
            PROP_AREA_CONTEXTS=4
            PROP_AREA_HOLES=3
            PROP_AREA_FINDING=u:object_r:shell_prop:s0|2|Found hole in prop area: u:object_r:shell_prop:s0
            PROP_AREA_FINDING=u:object_r:vendor_prop:s0|1|Found hole in prop area: u:object_r:vendor_prop:s0
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertEquals("1", snapshot.libcProperties["ro.secure"])
        assertTrue(snapshot.readOnlyPropertyHandleAvailable)
        assertEquals(7, snapshot.readOnlyPropertyHandleCheckedCount)
        assertTrue(snapshot.propAreaAvailable)
        assertEquals(4, snapshot.propAreaContextCount)
        assertEquals(3, snapshot.propAreaHoleCount)
        assertEquals(2, snapshot.propAreaFindings.size)
        assertEquals("u:object_r:shell_prop:s0", snapshot.propAreaFindings.first().context)
        assertEquals(2, snapshot.propAreaFindings.first().holeCount)
    }

    @Test
    fun `overlap and escaped context records retain their meaning`() {
        val snapshot = bridge.parse("AVAILABLE=1\nPROP_AREA_OVERLAP=vendor|prop\t0\tOverlapping allocations\nPROP_AREA_FINDING_V2=vendor.prop\t1\tHole")
        assertEquals(2, snapshot.propAreaFindings.size)
        assertEquals("vendor|prop", snapshot.propAreaFindings.first().context)
        assertTrue(snapshot.propAreaFindings.first().allocationOverlap)
        assertFalse(snapshot.propAreaFindings.last().allocationOverlap)
        assertEquals(1, snapshot.propAreaFindings.last().holeCount)
    }

    @Test
    fun `blank raw output returns empty snapshot`() {
        val snapshot = bridge.parse("")

        assertFalse(snapshot.available)
        assertFalse(snapshot.readOnlyPropertyHandleAvailable)
        assertEquals(0, snapshot.readOnlyPropertyHandleCheckedCount)
        assertFalse(snapshot.propAreaAvailable)
        assertEquals(0, snapshot.propAreaContextCount)
        assertTrue(snapshot.propAreaFindings.isEmpty())
    }

    @Test
    fun `malformed prop area finding is ignored`() {
        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            RO_HANDLE_AVAILABLE=1
            RO_HANDLE_CHECKED=3
            PROP_AREA_AVAILABLE=1
            PROP_AREA_CONTEXTS=2
            PROP_AREA_HOLES=1
            PROP_AREA_FINDING=broken
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertTrue(snapshot.readOnlyPropertyHandleAvailable)
        assertEquals(3, snapshot.readOnlyPropertyHandleCheckedCount)
        assertTrue(snapshot.propAreaAvailable)
        assertEquals(2, snapshot.propAreaContextCount)
        assertEquals(1, snapshot.propAreaHoleCount)
        assertTrue(snapshot.propAreaFindings.isEmpty())
    }

    @Test
    fun `callback required libc message is sanitized as unavailable`() {
        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            PROP=ro.system.build.fingerprint|Must use __system_property_read_callback() to read
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertEquals("", snapshot.libcValue("ro.system.build.fingerprint"))
        assertEquals(0, snapshot.nativePropertyHitCount)
    }
}
