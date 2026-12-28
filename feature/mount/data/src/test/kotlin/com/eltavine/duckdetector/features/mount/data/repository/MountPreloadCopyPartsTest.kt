/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */
package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadResult
import com.eltavine.duckdetector.features.mount.domain.MountCopyJoin
import com.eltavine.duckdetector.features.mount.domain.MountCopyPart
import com.eltavine.duckdetector.features.mount.domain.MountCopyPartKind
import org.junit.Assert.assertEquals
import org.junit.Test

class MountPreloadCopyPartsTest {
    @Test
    fun `producer minor device messages become typed parts and unknown messages stay raw`() {
        val typed = base(minorDevGapDetected = true).copy(
            findings = listOf("MINOR_DEV_GAP|Previous minor + 1=3, got 5 at /dev/block/x|INFO"),
        )
        assertEquals(
            MountCopyPart.Join(MountCopyJoin.PIPE, listOf(
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_SOURCE),
                MountCopyPart.Fixed(
                    MountCopyPartKind.PRELOAD_MINOR_DEV_GAP_EXPECTED,
                    listOf("3", "5", "/dev/block/x"),
                ),
            )),
            preloadMinorDevGapCopyDetail(typed),
        )

        val raw = base(minorDevGapDetected = true).copy(
            findings = listOf("MINOR_DEV_GAP|producer-specific raw diagnostic|INFO"),
        )
        assertEquals(
            MountCopyPart.Join(MountCopyJoin.PIPE, listOf(
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_SOURCE),
                MountCopyPart.Raw("producer-specific raw diagnostic"),
            )),
            preloadMinorDevGapCopyDetail(raw),
        )
    }

    @Test
    fun `futile hide timestamp deltas use typed fixed prose instead of raw English sentences`() {
        val result = base(futileHideDetected = true).copy(
            isContextValid = false,
            nsMntCtimeDeltaNs = -7L,
            mountInfoCtimeDeltaNs = 3L,
        )
        val parts = preloadFutileHideCopyDetail(result) as MountCopyPart.Join
        assertEquals(MountCopyJoin.PIPE, parts.join)
        assertEquals(
            listOf(
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_SOURCE),
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_STALE_CONTEXT),
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_FUTILE_HIDE_NS_MTIME, listOf("-7")),
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME, listOf("3")),
            ),
            parts.parts,
        )
    }

    @Test
    fun `live mount evidence keeps raw path arguments but types its fixed provenance`() {
        val result = base(liveMountDetected = true).copy(
            liveMountSource = "/proc/1/root/data",
            liveMountTarget = "/data",
            liveMountFs = "tmpfs",
            findings = listOf("LIVE_MOUNT|Visible early mount: /proc/1/root/data -> /data (tmpfs)|DANGER"),
        )
        assertEquals(
            MountCopyPart.Join(MountCopyJoin.PIPE, listOf(
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_SOURCE),
                MountCopyPart.Fixed(
                    MountCopyPartKind.PRELOAD_LIVE_MOUNT_MESSAGE,
                    listOf("/proc/1/root/data", "/data", "tmpfs"),
                ),
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_LIVE_MOUNT_CONTEXT),
                MountCopyPart.Raw("source=/proc/1/root/data"),
                MountCopyPart.Raw("target=/data"),
                MountCopyPart.Raw("fs=tmpfs"),
            )),
            preloadLiveMountCopyDetail(result),
        )
    }

    @Test
    fun `mount id note and preload source are added even when no producer detail ran`() {
        val result = base(mountIdGapDetected = true)
        assertEquals(
            MountCopyPart.Join(MountCopyJoin.PIPE, listOf(
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_SOURCE),
                MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_MOUNT_ID_NOTE),
            )),
            preloadMountIdCopyDetail(result),
        )
    }

    private fun base(
        minorDevGapDetected: Boolean = false,
        futileHideDetected: Boolean = false,
        liveMountDetected: Boolean = false,
        mountIdGapDetected: Boolean = false,
    ) = EarlyMountPreloadResult(
        hasRun = true,
        minorDevGapDetected = minorDevGapDetected,
        futileHideDetected = futileHideDetected,
        liveMountDetected = liveMountDetected,
        mountIdGapDetected = mountIdGapDetected,
        isContextValid = true,
    )
}
