/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.nativeroot.data.native

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootNativeCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootNativeCopyBridgeTest {

    private val bridge = NativeRootNativeBridge()
    private val throneBridge = ThroneHuntWatchNativeBridge()

    @Test
    fun `copy rows attach to findings by index and keep legacy findings raw`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING=SYSCALL\tINFO\tprctl raw\tv0\traw prctl detail",
                "FINDING_COPY=0\t${wire("prctl_label")}\t${wire("prctl_value_version", lit("0"))}\t${wire("prctl_value_errno", lit("13"))}",
                "FINDING=PATH\tWARNING\tlegacy label\tlegacy value\tlegacy detail",
            ).joinToString("\n"),
        )

        val typed = snapshot.findings[0]
        assertEquals("prctl raw", typed.label)
        assertEquals("v0", typed.value)
        assertEquals("raw prctl detail", typed.detail)
        val copy = typed.copy!!
        assertEquals(NativeRootNativeCopyId.PRCTL_LABEL, (copy.label as DomainCopyText.Message).key)
        assertEquals(NativeRootNativeCopyId.PRCTL_VALUE_VERSION, (copy.value as DomainCopyText.Message).key)
        assertEquals(NativeRootNativeCopyId.PRCTL_VALUE_ERRNO, (copy.detail as DomainCopyText.Message).key)

        val legacy = snapshot.findings[1]
        assertNull(legacy.copy)
        assertEquals("legacy label", legacy.label)
        assertEquals("legacy value", legacy.value)
        assertEquals("legacy detail", legacy.detail)
    }

    @Test
    fun `copy rows attach regardless of their order in the payload`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING_COPY=0\t${wire("prctl_label")}\t\t",
                "FINDING=SYSCALL\tINFO\traw label\traw value\traw detail",
            ).joinToString("\n"),
        )

        val finding = snapshot.findings.single()
        assertEquals(NativeRootNativeCopyId.PRCTL_LABEL, (finding.copy!!.label as DomainCopyText.Message).key)
        assertNull(finding.copy!!.value)
        assertNull(finding.copy!!.detail)
        assertEquals("raw value", finding.value)
        assertEquals("raw detail", finding.detail)
    }

    @Test
    fun `invalid label wire drops only the typed copy and never shifts indexes`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING=SYSCALL\tINFO\tfirst\tv1\td1",
                "FINDING=PATH\tINFO\tsecond\tv2\td2",
                "FINDING_COPY=0\tM:unknown_code:0\t${wire("prctl_label")}\t${wire("prctl_label")}",
                "FINDING_COPY=1\t${wire("prctl_label")}\tnot-a-wire\t${wire("prctl_value_errno", lit("13"))}",
            ).joinToString("\n"),
        )

        val first = snapshot.findings[0]
        assertNull(first.copy)
        assertEquals("first", first.label)
        assertEquals("v1", first.value)
        assertEquals("d1", first.detail)

        val second = snapshot.findings[1]
        val copy = second.copy!!
        assertEquals(NativeRootNativeCopyId.PRCTL_LABEL, (copy.label as DomainCopyText.Message).key)
        assertNull(copy.value)
        assertEquals(NativeRootNativeCopyId.PRCTL_VALUE_ERRNO, (copy.detail as DomainCopyText.Message).key)
        assertEquals("v2", second.value)
    }

    @Test
    fun `malformed or out of range copy rows are ignored without failing the snapshot`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING=SYSCALL\tINFO\traw label\traw value\traw detail",
                "FINDING_COPY=0\t${wire("prctl_label")}",
                "FINDING_COPY=x\t${wire("prctl_label")}\t\t",
                "FINDING_COPY=-1\t${wire("prctl_label")}\t\t",
                "FINDING_COPY=9\t${wire("prctl_label")}\t\t",
            ).joinToString("\n"),
        )

        assertEquals(1, snapshot.findings.size)
        val finding = snapshot.findings.single()
        assertNull(finding.copy)
        assertEquals("raw label", finding.label)
    }

    @Test
    fun `snapshot detail copies parse while raw details stay canonical`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "KERNELPATCH_SIDE_CHANNEL_DETAIL=raw side channel",
                "KERNELPATCH_SIDE_CHANNEL_DETAIL_COPY=${wire("prctl_value_errno", lit("13"))}",
                "KERNELPATCH_SUPERKEY_DETAIL=raw superkey",
                "KERNELPATCH_SUPERKEY_DETAIL_COPY=${wire("prctl_label")}",
                "DEVPTS_ABNORMAL_PERMISSION_DETAIL=raw devpts",
                "DEVPTS_ABNORMAL_PERMISSION_DETAIL_COPY=${wire("prctl_detail_version", lit("1"))}",
                "PERMISSION_BOUNDARY_DETAIL=raw boundary",
                "PERMISSION_BOUNDARY_DETAIL_COPY=${wire("prctl_detail_alternative", lit("2"), lit("v1"))}",
                "SUSFS_DETAIL=raw susfs",
                "SUSFS_DETAIL_COPY=${wire("susfs_detail_attempt", lit("1"), lit("2"))}",
            ).joinToString("\n"),
        )

        assertEquals("raw side channel", snapshot.kernelPatchSideChannelDetail)
        assertEquals(NativeRootNativeCopyId.PRCTL_VALUE_ERRNO, (snapshot.kernelPatchSideChannelDetailCopy as DomainCopyText.Message).key)
        assertEquals("raw superkey", snapshot.kernelPatchSuperkeyDetail)
        assertEquals(NativeRootNativeCopyId.PRCTL_LABEL, (snapshot.kernelPatchSuperkeyDetailCopy as DomainCopyText.Message).key)
        assertEquals("raw devpts", snapshot.devptsAbnormalPermissionDetail)
        assertEquals(NativeRootNativeCopyId.PRCTL_DETAIL_VERSION, (snapshot.devptsAbnormalPermissionDetailCopy as DomainCopyText.Message).key)
        assertEquals("raw boundary", snapshot.permissionBoundaryDetail)
        assertEquals(NativeRootNativeCopyId.PRCTL_DETAIL_ALTERNATIVE, (snapshot.permissionBoundaryDetailCopy as DomainCopyText.Message).key)
        assertEquals("raw susfs", snapshot.susfsProbeDetail)
        val susfs = snapshot.susfsProbeDetailCopy as DomainCopyText.Message
        assertEquals(NativeRootNativeCopyId.SUSFS_DETAIL_ATTEMPT, susfs.key)
        assertEquals(listOf<TextArg>(DomainCopyArg.Literal("1"), DomainCopyArg.Literal("2")), susfs.args)
    }

    @Test
    fun `unparseable detail wires fall back independently to raw text`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "KERNELPATCH_SIDE_CHANNEL_DETAIL=raw side channel",
                "KERNELPATCH_SIDE_CHANNEL_DETAIL_COPY=M:bogus:0",
                "KERNELPATCH_SUPERKEY_DETAIL=raw superkey",
                "KERNELPATCH_SUPERKEY_DETAIL_COPY=",
                "DEVPTS_ABNORMAL_PERMISSION_DETAIL=raw devpts",
                "DEVPTS_ABNORMAL_PERMISSION_DETAIL_COPY=${wire("prctl_detail_version", lit("1"))}",
                "PERMISSION_BOUNDARY_DETAIL=raw boundary",
                "PERMISSION_BOUNDARY_DETAIL_COPY=truncated",
                "SUSFS_DETAIL=raw susfs",
                "SUSFS_DETAIL_COPY=${wire("prctl_label")}",
            ).joinToString("\n"),
        )

        assertNull(snapshot.kernelPatchSideChannelDetailCopy)
        assertNull(snapshot.kernelPatchSuperkeyDetailCopy)
        assertNull(snapshot.permissionBoundaryDetailCopy)
        assertNotNull(snapshot.devptsAbnormalPermissionDetailCopy)
        assertNotNull(snapshot.susfsProbeDetailCopy)
        assertEquals("raw side channel", snapshot.kernelPatchSideChannelDetail)
        assertEquals("raw superkey", snapshot.kernelPatchSuperkeyDetail)
        assertEquals("raw devpts", snapshot.devptsAbnormalPermissionDetail)
        assertEquals("raw boundary", snapshot.permissionBoundaryDetail)
        assertEquals("raw susfs", snapshot.susfsProbeDetail)
    }

    @Test
    fun `legacy snapshot payload without copy rows leaves every typed field empty`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "KERNELPATCH_SIDE_CHANNEL_DETAIL=legacy side channel",
                "KERNELPATCH_SUPERKEY_DETAIL=legacy superkey",
                "DEVPTS_ABNORMAL_PERMISSION_DETAIL=legacy devpts",
                "PERMISSION_BOUNDARY_DETAIL=legacy boundary",
                "SUSFS_DETAIL=legacy susfs",
                "FINDING=SYSCALL\tINFO\tlegacy label\tlegacy value\tlegacy detail",
            ).joinToString("\n"),
        )

        assertTrue(snapshot.available)
        assertNull(snapshot.kernelPatchSideChannelDetailCopy)
        assertNull(snapshot.kernelPatchSuperkeyDetailCopy)
        assertNull(snapshot.devptsAbnormalPermissionDetailCopy)
        assertNull(snapshot.permissionBoundaryDetailCopy)
        assertNull(snapshot.susfsProbeDetailCopy)
        assertNull(snapshot.findings.single().copy)
        assertEquals("legacy superkey", snapshot.kernelPatchSuperkeyDetail)
    }

    @Test
    fun `throne hunt watch and event copies parse and fall back to raw details`() {
        val watch = throneBridge.parseWatch(
            listOf(
                "WATCH_INSTALLED=1",
                "WATCH_DESCRIPTOR=7",
                "WATCH_ERRNO=0",
                "WATCH_PACKAGE_DIR=/data/app/com.example",
                "WATCH_DETAIL=raw watch detail",
                "WATCH_DETAIL_COPY=${wire("throne_hunt_detail_watching", lit("/data/app/com.example"))}",
            ).joinToString("\n"),
        )

        assertEquals("raw watch detail", watch.detail)
        val watchCopy = watch.detailCopy as DomainCopyText.Message
        assertEquals(NativeRootNativeCopyId.THRONE_HUNT_DETAIL_WATCHING, watchCopy.key)
        assertEquals(DomainCopyArg.Literal("/data/app/com.example"), watchCopy.args.single())

        val events = throneBridge.parseEvents(
            listOf(
                "EVENT_DIRECTORY_OPEN=3",
                "EVENT_DIRECTORY_ACCESS=1",
                "EVENT_RAW=42",
                "EVENT_INVALID=0",
                "EVENT_DETAIL=raw event detail",
                "EVENT_DETAIL_COPY=${wire("throne_hunt_detail_counts", lit("3"), lit("1"), lit("42"))}",
            ).joinToString("\n"),
        )

        assertEquals("raw event detail", events.detail)
        val eventCopy = events.detailCopy as DomainCopyText.Message
        assertEquals(NativeRootNativeCopyId.THRONE_HUNT_DETAIL_COUNTS, eventCopy.key)
        assertEquals(listOf<TextArg>(DomainCopyArg.Literal("3"), DomainCopyArg.Literal("1"), DomainCopyArg.Literal("42")), eventCopy.args)
    }

    @Test
    fun `throne hunt payloads without usable copies keep raw details and null copies`() {
        val legacyWatch = throneBridge.parseWatch(
            listOf(
                "WATCH_INSTALLED=0",
                "WATCH_DESCRIPTOR=-1",
                "WATCH_ERRNO=13",
                "WATCH_PACKAGE_DIR=",
                "WATCH_DETAIL=legacy watch detail",
            ).joinToString("\n"),
        )
        assertNull(legacyWatch.detailCopy)
        assertEquals("legacy watch detail", legacyWatch.detail)

        val brokenWatch = throneBridge.parseWatch(
            listOf(
                "WATCH_INSTALLED=0",
                "WATCH_DESCRIPTOR=-1",
                "WATCH_ERRNO=13",
                "WATCH_PACKAGE_DIR=",
                "WATCH_DETAIL=raw watched detail",
                "WATCH_DETAIL_COPY=M:not_a_code:0",
            ).joinToString("\n"),
        )
        assertNull(brokenWatch.detailCopy)
        assertEquals("raw watched detail", brokenWatch.detail)

        val brokenEvents = throneBridge.parseEvents(
            listOf(
                "EVENT_DIRECTORY_OPEN=0",
                "EVENT_DIRECTORY_ACCESS=0",
                "EVENT_RAW=0",
                "EVENT_INVALID=0",
                "EVENT_DETAIL=raw drained detail",
                "EVENT_DETAIL_COPY=M:throne_hunt_detail_counts:3:L:31",
            ).joinToString("\n"),
        )
        assertNull(brokenEvents.detailCopy)
        assertEquals("raw drained detail", brokenEvents.detail)
    }

    private fun hex(value: String): String =
        value.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }

    private fun lit(value: String): String = "L:" + hex(value)

    private fun wire(code: String, vararg args: String): String = buildString {
        append("M:").append(code).append(':').append(args.size)
        args.forEach { append(':').append(it) }
    }
}
