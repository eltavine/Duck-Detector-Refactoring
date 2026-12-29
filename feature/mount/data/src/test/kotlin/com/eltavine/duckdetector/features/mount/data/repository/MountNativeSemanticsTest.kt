/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */
package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.features.mount.domain.MountFindingDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingValueKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MountNativeSemanticsTest {
    @Test
    fun `native fixed statuses become typed values while raw evidence stays untyped`() {
        val expected = mapOf(
            MountFindingKind.BUSYBOX_BINARY to MountFindingValueKind.PRESENT,
            MountFindingKind.MAGISK_DATA_DIRECTORY to MountFindingValueKind.PRESENT,
            MountFindingKind.MAGISK_DATABASE to MountFindingValueKind.PRESENT,
            MountFindingKind.KERNELSU_DATA_DIRECTORY to MountFindingValueKind.PRESENT,
            MountFindingKind.KERNELSU_DAEMON to MountFindingValueKind.PRESENT,
            MountFindingKind.APATCH_DATA_DIRECTORY to MountFindingValueKind.PRESENT,
            MountFindingKind.APATCH_DAEMON to MountFindingValueKind.PRESENT,
            MountFindingKind.ROOT_MODULES_DIRECTORY to MountFindingValueKind.PRESENT,
            MountFindingKind.ROOT_SERVICE_SCRIPTS to MountFindingValueKind.PRESENT,
            MountFindingKind.POST_FS_DATA_SCRIPTS to MountFindingValueKind.PRESENT,
            MountFindingKind.ADB_DEBUG_PROP to MountFindingValueKind.PRESENT,
            MountFindingKind.USERDEBUG_SEPOLICY to MountFindingValueKind.PRESENT,
            MountFindingKind.FORCE_DEBUGGABLE to MountFindingValueKind.PRESENT,
            MountFindingKind.FORCE_ADB to MountFindingValueKind.PRESENT,
            MountFindingKind.META_HYBRID_DEVICE to MountFindingValueKind.PRESENT,
            MountFindingKind.META_HYBRID_PATCH_PATH to MountFindingValueKind.PRESENT,
            MountFindingKind.MAGIC_MOUNT_WORKDIR to MountFindingValueKind.PRESENT,
            MountFindingKind.ROOT_CORE_MODULES to MountFindingValueKind.PRESENT,
            MountFindingKind.ZYGISK_LIBRARY to MountFindingValueKind.MAPPED,
            MountFindingKind.RIRU_LIBRARY to MountFindingValueKind.MAPPED,
            MountFindingKind.RIRU_MODULE_LIBRARY to MountFindingValueKind.MAPPED,
            MountFindingKind.MAGISK_HIDDEN_MEMORY_PATH to MountFindingValueKind.MAPPED,
            MountFindingKind.MAGISK_SBIN_MEMORY_PATH to MountFindingValueKind.MAPPED,
            MountFindingKind.DATA_ADB_ACCESS to MountFindingValueKind.RESTRICTED,
            MountFindingKind.NAMESPACE_DIFFERENT to MountFindingValueKind.DIFFERENT_FROM_INIT,
            MountFindingKind.NAMESPACE_MATCHES to MountFindingValueKind.MATCHES_INIT,
            MountFindingKind.MOUNT_CONSISTENCY_READLINK to MountFindingValueKind.UNAVAILABLE,
            MountFindingKind.MOUNT_CONSISTENCY_COMPARE to MountFindingValueKind.UNAVAILABLE,
            MountFindingKind.MOUNT_ID_COVERAGE_UNAVAILABLE to MountFindingValueKind.UNAVAILABLE,
            MountFindingKind.MOUNT_CONSISTENCY_MISMATCH to MountFindingValueKind.FILESYSTEM_MISMATCH,
            MountFindingKind.MOUNT_CONSISTENCY_PARTIAL to MountFindingValueKind.PARTIAL_COVERAGE,
            MountFindingKind.MOUNT_CONSISTENCY_OVERLAY to MountFindingValueKind.OVERLAY_VIEW_OBSERVATION,
            MountFindingKind.ROOT_MOUNT_PROPAGATION_PRIVATE to MountFindingValueKind.PRIVATE,
            MountFindingKind.ROOT_MOUNT_PROPAGATION_MARKERS to MountFindingValueKind.PRIVATE,
            MountFindingKind.MOUNT_ID_OBSERVED to MountFindingValueKind.OBSERVED,
            MountFindingKind.NATIVE_PEER_GROUP_GAP to
                MountFindingValueKind.MISSING_MASTER_IDS_EXCEED_ALLOWANCE,
            MountFindingKind.MOUNT_ID_ORIGINAL_BIT to MountFindingValueKind.NATIVETEST_ORIGINAL_BIT,
            MountFindingKind.STATX_DATA_MOUNT_ID to MountFindingValueKind.LITERAL_MOUNT_ID_DIFFERS,
            MountFindingKind.DEBUG_RAMDISK_DEVICE to MountFindingValueKind.OBSERVATION,
        )
        for ((kind, valueKind) in expected) assertEquals("$kind", valueKind, nativeValueKind(kind))
        assertNull(nativeValueKind(null))
        assertNull(nativeValueKind(MountFindingKind.MOUNT_SOURCE))
        assertNull(nativeValueKind(MountFindingKind.NATIVE_MINOR_DEVICE_GAP))
        assertNull(nativeValueKind(MountFindingKind.TMPFS_MOUNT_TMPFS))
    }

    @Test
    fun `native fixed explanations map to detail types and templates receive the observed path`() {
        val fixed = mapOf(
            MountFindingKind.DATA_ADB_ACCESS to MountFindingDetailKind.DATA_ADB_ACCESS,
            MountFindingKind.NAMESPACE_MATCHES to MountFindingDetailKind.NAMESPACE_MATCHES,
            MountFindingKind.MOUNT_CONSISTENCY_READLINK to MountFindingDetailKind.MOUNT_CONSISTENCY_READLINK,
            MountFindingKind.MOUNT_CONSISTENCY_COMPARE to MountFindingDetailKind.MOUNT_CONSISTENCY_COMPARE,
            MountFindingKind.MOUNT_CONSISTENCY_PARTIAL to MountFindingDetailKind.MOUNT_CONSISTENCY_PARTIAL,
            MountFindingKind.MOUNT_CONSISTENCY_OVERLAY to MountFindingDetailKind.MOUNT_CONSISTENCY_OVERLAY,
            MountFindingKind.ROOT_MOUNT_PROPAGATION_PRIVATE to
                MountFindingDetailKind.ROOT_MOUNT_PROPAGATION_PRIVATE,
            MountFindingKind.MOUNT_ID_COVERAGE_UNAVAILABLE to
                MountFindingDetailKind.MOUNT_ID_COVERAGE_UNAVAILABLE,
            MountFindingKind.DEBUG_RAMDISK_DEVICE to MountFindingDetailKind.DEBUG_RAMDISK_DEVICE,
        )
        for ((kind, detailKind) in fixed) assertEquals("$kind", detailKind, nativeDetailKind(kind))
        val templates = mapOf(
            MountFindingKind.SYSTEM_FILESYSTEM_OVERLAY to MountFindingDetailKind.SYSTEM_FILESYSTEM_OVERLAY,
            MountFindingKind.SYSTEM_TMPFS to MountFindingDetailKind.SYSTEM_TMPFS,
            MountFindingKind.STATX_MOUNT_ROOT to MountFindingDetailKind.STATX_MOUNT_ROOT,
        )
        for ((kind, detailKind) in templates) {
            assertEquals("$kind", detailKind, nativeDetailKind(kind))
            assertEquals(listOf("/system/bin"), nativeCopyArgs(kind, "/system/bin"))
        }
    }

    @Test
    fun `native evidence details stay raw and protocol tokens resolve without losing new kinds`() {
        val rawDetails = listOf(
            MountFindingKind.MOUNT_SOURCE,
            MountFindingKind.NATIVE_PEER_GROUP_GAP,
            MountFindingKind.NATIVE_MINOR_DEVICE_GAP,
            MountFindingKind.MOUNT_ID_ORIGINAL_BIT,
            MountFindingKind.STATX_DATA_MOUNT_ID,
            MountFindingKind.STATX_MOUNT_ID_OBSERVATION,
            MountFindingKind.TMPFS_MOUNT_TMPFS,
            MountFindingKind.ROOT_MOUNT_ARTIFACT_MOUNTS,
        )
        for (kind in rawDetails) assertNull("$kind", nativeDetailKind(kind))
        assertEquals(emptyList<String>(), nativeCopyArgs(MountFindingKind.MOUNT_SOURCE, "raw"))
        assertEquals(MountFindingKind.STATX_MOUNT_ID_OBSERVATION,
            MountFindingKind.fromToken("STATX_MOUNT_ID_OBSERVATION"))
        assertNull(MountFindingKind.fromToken("UNKNOWN_NATIVE_TOKEN"))
    }
}
