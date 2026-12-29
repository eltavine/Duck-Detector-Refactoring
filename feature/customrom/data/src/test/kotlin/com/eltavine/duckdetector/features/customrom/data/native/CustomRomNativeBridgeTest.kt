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

package com.eltavine.duckdetector.features.customrom.data.native

import com.eltavine.duckdetector.features.customrom.domain.CustomRomFindingDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomLabel
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationKind
import com.eltavine.duckdetector.features.customrom.domain.PropAreaHoleRange
import com.eltavine.duckdetector.features.customrom.domain.ResourceMapDevice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CustomRomNativeBridgeTest {

    @Test
    fun `policy modification and symbol traces are parsed from native snapshot`() {
        val bridge = CustomRomNativeBridge()

        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            PROPAREA_AVAILABLE=1
            PROPAREA_CONTEXTS=4
            PROPAREA_AREA_ANOMALIES=1
            PROPAREA_ITEM_ANOMALIES=2
            SYMBOL_AVAILABLE=1
            MODIFICATION=Prop area|u:object_r:shell_prop:s0|Abnormal prop area|mode=644 uid=0 gid=0
            POLICY=LineageOS|/vendor/etc/selinux/vendor_sepolicy.cil|hal_lineage|3
            SYMBOL=Native symbol trace|ANetworkSession::threadLoopEv|/apex/com.android.media/lib64/libstagefright.so
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertTrue(snapshot.propertyAreaAvailable)
        assertEquals(4, snapshot.propertyAreaContextCount)
        assertEquals(1, snapshot.propertyAreaAnomalyCount)
        assertEquals(2, snapshot.propertyAreaItemCount)
        assertEquals(2, snapshot.propertyAreaItemAnomalyCount)
        assertTrue(snapshot.symbolScanAvailable)
        assertEquals(1, snapshot.modificationFindings.size)
        assertEquals("Prop area", snapshot.modificationFindings.single().category)
        assertEquals("u:object_r:shell_prop:s0", snapshot.modificationFindings.single().signal)
        assertEquals(1, snapshot.policyFindings.size)
        assertEquals("hal_lineage", snapshot.policyFindings.single().signal)
        assertEquals("/vendor/etc/selinux/vendor_sepolicy.cil (3 hits)", snapshot.policyFindings.single().detail)
        assertEquals(1, snapshot.symbolFindings.size)
        assertEquals("Native symbol trace", snapshot.symbolFindings.single().romName)
        assertEquals("ANetworkSession::threadLoopEv", snapshot.symbolFindings.single().signal)
        assertEquals("/apex/com.android.media/lib64/libstagefright.so", snapshot.symbolFindings.single().detail)
    }

    @Test
    fun `typed native metadata is attached without altering canonical findings`() {
        val snapshot = CustomRomNativeBridge().parse(
            """
            AVAILABLE=1
            MAP=Modified System|framework-res.apk|summary first\nsecond
            MAP_META=2|3|00:01|1|00:02
            MODIFICATION=Prop area|system|Abnormal prop area|mode=644 uid=0 gid=0
            MODIFICATION_META=prop-area|system|4|2|16:64|32:128
            MODIFICATION=Prop serial|ro.serialno|Abnormal prop serial|serial=abc
            MODIFICATION_META=prop-serial|u:object_r:system_prop:s0|0|0
            MODIFICATION=Prop tail|vendor|Residual prop value|tail bytes
            MODIFICATION_META=prop-tail|vendor|0|0
            POLICY=LineageOS|/vendor/etc/selinux/vendor_sepolicy.cil|hal_lineage|3
            SYMBOL=Native symbol trace|ANetworkSession::threadLoopEv|/apex/com.android.media/lib64/libstagefright.so
            """.trimIndent(),
        )

        val map = snapshot.resourceInjectionFindings.single()
        assertEquals("Modified System", map.romName)
        assertEquals("framework-res.apk", map.signal)
        assertEquals("summary first\nsecond", map.detail)
        assertEquals(CustomRomLabel.MODIFIED_SYSTEM, map.romLabel)
        assertEquals(
            CustomRomFindingDetail.ResourceMapInjection(
                deviceCount = 2,
                devices = listOf(ResourceMapDevice("00:01", 3), ResourceMapDevice("00:02", 1)),
            ),
            map.detailCopy,
        )

        assertEquals(3, snapshot.modificationFindings.size)
        val area = snapshot.modificationFindings[0]
        assertEquals("Prop area", area.category)
        assertEquals("system", area.signal)
        assertEquals("Abnormal prop area", area.summary)
        assertEquals("mode=644 uid=0 gid=0", area.detail)
        assertEquals(CustomRomModificationKind.PROP_AREA, area.copy?.kind)
        assertEquals(
            CustomRomModificationDetail.PropAreaHoles(
                context = "system",
                holeCount = 4,
                ranges = listOf(PropAreaHoleRange("10", 64), PropAreaHoleRange("20", 128)),
            ),
            area.copy?.detail,
        )
        val serial = snapshot.modificationFindings[1]
        assertEquals(CustomRomModificationKind.PROP_SERIAL, serial.copy?.kind)
        assertNull(serial.copy?.detail)
        assertEquals("serial=abc", serial.detail)
        val tail = snapshot.modificationFindings[2]
        assertEquals(CustomRomModificationKind.PROP_TAIL, tail.copy?.kind)
        assertEquals(CustomRomModificationDetail.ResidualPropTail("vendor"), tail.copy?.detail)
        assertEquals("tail bytes", tail.detail)

        assertEquals(
            CustomRomFindingDetail.PolicyHits("/vendor/etc/selinux/vendor_sepolicy.cil", 3),
            snapshot.policyFindings.single().detailCopy,
        )
        assertEquals("/vendor/etc/selinux/vendor_sepolicy.cil (3 hits)", snapshot.policyFindings.single().detail)
        assertEquals(CustomRomLabel.NATIVE_SYMBOL_TRACE, snapshot.symbolFindings.single().romLabel)
        assertEquals("Native symbol trace", snapshot.symbolFindings.single().romName)
    }

    @Test
    fun `malformed or missing typed metadata keeps the canonical raw finding`() {
        val snapshot = CustomRomNativeBridge().parse(
            """
            AVAILABLE=1
            MAP=Modified System|framework-res.apk|raw map detail
            MAP_META=2|3|00:01
            MODIFICATION=Prop area|system|Abnormal prop area|raw area detail
            MODIFICATION_META=prop-area|system|1|2|16:64
            MODIFICATION=Prop tail|vendor|Residual prop value|raw tail detail
            MODIFICATION_META=prop-tail||0|0
            MODIFICATION=Bootloader|ro.boot.flash.locked|Unlocked bootloader|0
            MODIFICATION_META=unknown-kind|context|0|0
            MODIFICATION=Legacy|signal|summary|raw detail without metadata
            """.trimIndent(),
        )

        val map = snapshot.resourceInjectionFindings.single()
        assertNull(map.detailCopy)
        assertEquals("raw map detail", map.detail)
        assertEquals(CustomRomLabel.MODIFIED_SYSTEM, map.romLabel)
        assertEquals(4, snapshot.modificationFindings.size)
        assertEquals(
            listOf(CustomRomModificationKind.PROP_AREA, CustomRomModificationKind.PROP_TAIL, null, null),
            snapshot.modificationFindings.map { it.copy?.kind },
        )
        snapshot.modificationFindings.forEach { assertNull(it.copy?.detail) }
        assertEquals("raw detail without metadata", snapshot.modificationFindings.last().detail)
    }

    @Test
    fun `legacy property area count keys still parse as anomaly counts`() {
        val bridge = CustomRomNativeBridge()

        val snapshot = bridge.parse(
            """
            AVAILABLE=1
            PROPAREA_AVAILABLE=1
            PROPAREA_CONTEXTS=3
            PROPAREA_AREA_COUNT=1
            PROPAREA_ITEM_COUNT=2
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertTrue(snapshot.propertyAreaAvailable)
        assertEquals(3, snapshot.propertyAreaContextCount)
        assertEquals(1, snapshot.propertyAreaAnomalyCount)
        assertEquals(2, snapshot.propertyAreaItemAnomalyCount)
    }

    @Test
    fun `partial property area scan carries separate failure and original 810 code`() {
        val snapshot = CustomRomNativeBridge().parse(
            "AVAILABLE=1\nPROPAREA_AVAILABLE=1\nPROPAREA_CONTEXTS=2\n" +
                "PROPAREA_PARSE_FAILURES=1\nPROPAREA_OVERLAP=u:object_r:vendor_prop:s0\n"
        )
        assertEquals(1, snapshot.propertyAreaParseFailures)
        assertEquals(listOf("u:object_r:vendor_prop:s0"), snapshot.propertyAreaOverlapContexts)
        assertEquals(0, snapshot.propertyAreaAnomalyCount)
        assertTrue(snapshot.modificationFindings.isEmpty())
    }

}
