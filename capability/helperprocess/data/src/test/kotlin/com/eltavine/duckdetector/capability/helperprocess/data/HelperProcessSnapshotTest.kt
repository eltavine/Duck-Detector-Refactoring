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

package com.eltavine.duckdetector.capability.helperprocess.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HelperProcessSnapshotTest {
    @Test fun namespacePairRequiresExplicitUniqueRegularIdentity() {
        val payload = "AVAILABLE=1\nPROFILE=REGULAR\nUID=10201\nPACKAGE_NAME=org.sample\nPID_NAMESPACE=pid:[43]"
        val valid = HelperProcessSnapshot.parse(payload)
        assertEquals("pid:[43]", valid.pidNamespace)
        assertTrue(valid.namespaceSourceValid)
        for (invalid in listOf(payload + "\nUID=10201", payload + "\nPID_NAMESPACE=pid:[21]",
            payload.replace("REGULAR", "unknown"), payload.replace("PROFILE=REGULAR", ""))) {
            assertFalse(HelperProcessSnapshot.parse(invalid).namespaceSourceValid)
        }
    }


    @Test
    fun `group snapshot keeps the isolated parent and exact groups`() {
        val snapshot = HelperProcessSnapshot.parse("AVAILABLE=1\nPROFILE=ISOLATED\nPARENT_PID=250\nGROUPS=0 3009 1065")
        assertEquals(250, snapshot.parentPid)
        assertEquals(HelperProcessProfile.ISOLATED, snapshot.profile)
        assertEquals(setOf(0, 3009, 1065), snapshot.supplementaryGids)
    }

    @Test
    fun `empty groups differ from missing or malformed groups`() {
        assertEquals(emptySet<Int>(), HelperProcessSnapshot.parse("GROUPS=").supplementaryGids)
        assertEquals(null, HelperProcessSnapshot.parse("AVAILABLE=0").supplementaryGids)
        for (groups in listOf("0 bad 1065", "0 -1 1065", "4294967295")) {
            assertEquals(null, HelperProcessSnapshot.parse("GROUPS=$groups").supplementaryGids)
        }
    }

    @Test
    fun `proc group parser never discards invalid tokens`() {
        assertEquals(setOf(0, 3009, 1065), HelperProcessSnapshot.parseProcessGroups("Name:\ttest\nGroups:\t0 3009 1065 "))
        assertEquals(emptySet<Int>(), HelperProcessSnapshot.parseProcessGroups("Groups:\t"))
        assertEquals(null, HelperProcessSnapshot.parseProcessGroups("Name:\ttest"))
        assertEquals(null, HelperProcessSnapshot.parseProcessGroups("Groups: 0 hidden 1065"))
    }

    @Test
    fun `parse handles extended payload with isolated profile`() {
        val separator = "\u001f"
        val snapshot = HelperProcessSnapshot.parse(
            """
            AVAILABLE=1
            PROFILE=ISOLATED
            NATIVE_AVAILABLE=1
            UID=99000
            PACKAGE_NAME=com.eltavine.duckdetector
            PROCESS_NAME=com.eltavine.duckdetector:isolated
            UID_NAME=u0_i321
            PACKAGES_FOR_UID=com.eltavine.duckdetector$separator com.example.sidecar
            CLASS_PATH_ENTRIES=/data/app/base.apk$separator/data/app/host.apk
            SOURCE_DIR=/data/app/base.apk
            SPLIT_SOURCE_DIRS=/data/app/split_config.arm64_v8a.apk
            MOUNT_NAMESPACE_INODE=mnt:[4026533000]
            APEX_MOUNT_KEY=1|8:1|/|/apex|ext4|/dev/block/dm-1
            SYSTEM_MOUNT_KEY=2|8:1|/|/system|ext4|/dev/block/dm-2
            VENDOR_MOUNT_KEY=3|8:1|/|/vendor|ext4|/dev/block/dm-3
            FILES_DIR=/data/user/0/com.eltavine.duckdetector/files
            CACHE_DIR=/data/user/0/com.eltavine.duckdetector/cache
            CODE_PATH=/data/app/base.apk
            FINDING=RUNTIME	WARNING	Graphics renderer	gfxstream	Google\ngfxstream\nOpenGL ES 3.2
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertEquals(HelperProcessProfile.ISOLATED, snapshot.profile)
        assertEquals(99000, snapshot.uid)
        assertEquals("com.eltavine.duckdetector:isolated", snapshot.processName)
        assertEquals(2, snapshot.packagesForUid.size)
        assertEquals(2, snapshot.classPathEntries.size)
        assertEquals("mnt:[4026533000]", snapshot.mountNamespaceInode)
        assertEquals("1|8:1|/|/apex|ext4|/dev/block/dm-1", snapshot.apexMountKey)
        assertEquals(1, snapshot.findings.size)
        assertEquals(1, snapshot.artifactKeys.size)
    }

    @Test
    fun `keeps the finding columns aligned when a renderer string carries a separator`() {
        val snapshot = HelperProcessSnapshot.parse(
            "AVAILABLE=1\n" +
                "FINDING=RUNTIME\tWARNING\tGraphics renderer\t" +
                "gfxstream\\ttab\\nnewline\tGoogle",
        )

        val finding = snapshot.findings.single()
        assertEquals("RUNTIME", finding.group)
        assertEquals("WARNING", finding.severity)
        assertEquals("Graphics renderer", finding.label)
        assertEquals("gfxstream\ttab\nnewline", finding.value)
        assertEquals("Google", finding.detail)
    }

    @Test
    fun `parse handles proc mount view divergence fields`() {
        val snapshot = HelperProcessSnapshot.parse(
            """
            AVAILABLE=1
            PROFILE=ISOLATED
            PROC_MOUNT_VIEW_AVAILABLE=1
            PROC_MOUNT_VIEW_COUNT=3
            PROC_MOUNT_VIEW_EXPECTED=1
            PROC_MOUNT_VIEW_PIDS=47
            PROC_MOUNT_VIEW_DIVERGENT=1
            PROC_MOUNT_VIEW_TOKEN_HIT=1
            PROC_MOUNT_VIEW_TOKEN_KIND=magisk
            PROC_MOUNT_VIEW_TOKEN_DETAIL=/magisk /system overlay rw
            PROC_MOUNT_VIEW_DETAIL=Scanned 47 pid(s), 3 distinct view(s), expected 1.
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertTrue(snapshot.procMountViewAvailable)
        assertEquals(3, snapshot.procMountViewCount)
        assertEquals(1, snapshot.procMountViewExpected)
        assertEquals(47, snapshot.procMountViewPidCount)
        assertTrue(snapshot.procMountViewDivergent)
        assertTrue(snapshot.procMountViewTokenHit)
        assertEquals(ProcMountViewRootToken.MAGISK, snapshot.procMountViewToken)
        assertEquals("/magisk /system overlay rw", snapshot.procMountViewTokenDetail)
        assertTrue(snapshot.procMountViewDetail.contains("3 distinct view(s)"))
    }

    @Test
    fun `parse defaults proc mount view fields when absent`() {
        val snapshot = HelperProcessSnapshot.parse(
            """
            AVAILABLE=1
            PROFILE=ISOLATED
            """.trimIndent(),
        )

        assertFalse(snapshot.procMountViewAvailable)
        assertEquals(0, snapshot.procMountViewCount)
        assertEquals(1, snapshot.procMountViewExpected)
        assertEquals(0, snapshot.procMountViewPidCount)
        assertFalse(snapshot.procMountViewDivergent)
        assertFalse(snapshot.procMountViewTokenHit)
    }
}
