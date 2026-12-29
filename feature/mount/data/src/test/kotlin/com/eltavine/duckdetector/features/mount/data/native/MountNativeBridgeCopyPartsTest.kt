/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */
package com.eltavine.duckdetector.features.mount.data.native

import com.eltavine.duckdetector.features.mount.domain.MountAnonymousDeviceState
import com.eltavine.duckdetector.features.mount.domain.MountCopyJoin
import com.eltavine.duckdetector.features.mount.domain.MountCopyPart
import com.eltavine.duckdetector.features.mount.domain.MountCopyPartKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MountNativeBridgeCopyPartsTest {
    private val bridge = MountNativeBridge()

    @Test
    fun `legacy findings without structured parts keep their canonical raw detail`() {
        val finding = bridge.parse(
            "AVAILABLE=1\nFINDING=RUNTIME\tINFO\tMount source\t/system\tSource=system. A source pathname does not establish dm-verity state.\tMOUNT_SOURCE",
        ).findings.single()
        assertEquals("Source=system. A source pathname does not establish dm-verity state.", finding.detail)
        assertEquals("MOUNT_SOURCE", finding.kind)
        assertNull(finding.copyDetail)
    }

    @Test
    fun `structured fixed prose and raw residuals are parsed as typed parts`() {
        val finding = bridge.parse(
            "AVAILABLE=1\nFINDING=RUNTIME\tINFO\tMount source\t/system\tSource=system. A source pathname does not establish dm-verity state.\tMOUNT_SOURCE\t2\tMOUNT_SOURCE_DMVERITY\t1\tsystem\tRAW\t1\ttrailing raw text",
        ).findings.single()
        assertEquals(
            MountCopyPart.Join(
                MountCopyJoin.SENTENCE,
                listOf(
                    MountCopyPart.Fixed(MountCopyPartKind.MOUNT_SOURCE_DMVERITY, listOf("system")),
                    MountCopyPart.Raw("trailing raw text"),
                ),
            ),
            finding.copyDetail,
        )
        assertEquals("Source=system. A source pathname does not establish dm-verity state.", finding.detail)
    }

    @Test
    fun `a single native part stays fixed and an unknown code invalidates only the typed copy`() {
        val single = bridge.parse(
            "AVAILABLE=1\nFINDING=CONSISTENCY\tINFO\tMount ID discontinuity\tObserved\tdetail\tMOUNT_ID_OBSERVED\t1\tMOUNT_ID_OBSERVATION\t4\t/data\t10\t/mnt\t12",
        ).findings.single()
        assertEquals(
            MountCopyPart.Fixed(MountCopyPartKind.MOUNT_ID_OBSERVATION, listOf("/data", "10", "/mnt", "12")),
            single.copyDetail,
        )

        for (tail in listOf(
            "1\tUNKNOWN_CODE\t0",
            "2\tMOUNT_ID_OBSERVATION\t4\t/data\t10\t/mnt",
            "1\tRAW\t2\ta\tb",
            "1\tMOUNT_ID_OBSERVATION\t-1",
        )) {
            val finding = bridge.parse(
                "AVAILABLE=1\nFINDING=CONSISTENCY\tINFO\tMount ID discontinuity\tObserved\tdetail\tMOUNT_ID_OBSERVED\t$tail",
            ).findings.single()
            assertNull(tail, finding.copyDetail)
            assertEquals("detail", finding.detail)
        }
    }

    @Test
    fun `blank anonymous detail keeps canonical fallback text but marks it omitted`() {
        val snapshot = bridge.parse("AVAILABLE=1\nANON_DEVICE_STATE=UNAVAILABLE\nANON_DEVICE_DETAIL=")
        assertEquals(
            "The native anonymous-device result omitted its diagnostic detail.",
            snapshot.anonymousDeviceDetail,
        )
        assertTrue(snapshot.anonymousDeviceDetailOmitted)
        assertNull(snapshot.anonymousDeviceDetailCopy)
    }

    @Test
    fun `anonymous device diagnostic parts arrive separately from the canonical detail`() {
        val snapshot = bridge.parse(
            "ANON_DEVICE_STATE=OBSERVED\nANON_DEVICE_DETAIL=canonical detail\nANON_DEVICE_PARTS=3\tANON_WINDOW\t5\t/tmp\t1\t/data\t9\t3\tANON_GAP\t4\t2\t3\t/data\t/mnt\tANON_LIMITS\t0\nAVAILABLE=1",
        )
        assertEquals(MountAnonymousDeviceState.OBSERVED, snapshot.anonymousDeviceState)
        assertEquals("canonical detail", snapshot.anonymousDeviceDetail)
        assertEquals(
            MountCopyPart.Join(
                MountCopyJoin.SENTENCE,
                listOf(
                    MountCopyPart.Fixed(MountCopyPartKind.ANON_WINDOW, listOf("/tmp", "1", "/data", "9", "3")),
                    MountCopyPart.Fixed(MountCopyPartKind.ANON_GAP, listOf("2", "3", "/data", "/mnt")),
                    MountCopyPart.Fixed(MountCopyPartKind.ANON_LIMITS),
                ),
            ),
            snapshot.anonymousDeviceDetailCopy,
        )
        assertTrue(snapshot.available)
    }
}
