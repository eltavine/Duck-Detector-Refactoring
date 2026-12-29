/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadResult
import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadSignal
import com.eltavine.duckdetector.features.mount.domain.MountCopyJoin
import com.eltavine.duckdetector.features.mount.domain.MountCopyPart
import com.eltavine.duckdetector.features.mount.domain.MountCopyPartKind
import com.eltavine.duckdetector.features.mount.domain.MountCopyWrapKind
import com.eltavine.duckdetector.features.mount.domain.MountFinding

private val LIVE_MOUNT_RE = Regex("""Visible early mount: (.+) -> (.+) \((.+)\)""")
private val TLS_MOUNT_RE = Regex("""Historical TLS mount: (.+) -> (.+) \((.+)\)""")
private val NS_MTIME_RE = Regex("""ns/mnt inode ctime observation: delta=(-?\d+) ns""")
private val MOUNTINFO_MTIME_RE = Regex("""mountinfo inode ctime observation: delta=(-?\d+) ns""")
private val ADJACENT_RE = Regex(
    """Adjacent mountinfo records: (.+) \(ID (\d+)\) -> (.+) \(ID (\d+)\)\. """ +
        """Mount IDs need not be consecutive; this does not establish hidden mounts\."""
)
private val BIT4_RE = Regex(
    """NativeTest bit4 ART successor: mount (\d+) -> (\d+) \((.+)\)\. """ +
        """Historical bit condition only: mount IDs may be reused or skipped\."""
)
private val BIT8_RE = Regex(
    """NativeTest bit8 historical-mount successor: (\d+) -> (\d+) at (.+)\. """ +
        """Historical bit condition only: mount IDs may be reused or skipped\."""
)
private val BIT16_RE = Regex(
    """NativeTest bit16 data_mirror predecessor missing: (\d+) after (\d+)\. """ +
        """Historical bit condition only: mount IDs may be reused or skipped\."""
)
private val MINOR_EXPECTED_RE = Regex("""Previous minor \+ 1=(\d+), got (\d+) at (.+)""")
private val MINOR_TMPFS_RE = Regex("""Tmpfs minor lies between /dev and /sys: (.+) \(minor (\d+)\)""")
private val PEER_GROUP_RE = Regex(
    """Unrepresented group IDs=(\d+)\. Peer group IDs are global and need not be consecutive """ +
        """in this namespace\."""
)

internal fun preloadMntStringsCopyDetail(result: EarlyMountPreloadResult): MountCopyPart {
    val extras = listOfNotNull(
        result.mntStringsSource.takeIf { it.isNotBlank() }?.let { "source=$it" },
        result.mntStringsTarget.takeIf { it.isNotBlank() }?.let { "target=$it" },
        result.mntStringsFs.takeIf { it.isNotBlank() }?.let { "fs=$it" },
        "status=${result.mntStringsStatus}",
        "errno=${result.mntStringsErrno}",
    )
    return joined(signalHeadParts(result, EarlyMountPreloadSignal.MNT_STRINGS) + extras.map(::Raw))
}

internal fun preloadLiveMountCopyDetail(result: EarlyMountPreloadResult): MountCopyPart {
    val extras = listOf(
        "source=${result.liveMountSource}",
        "target=${result.liveMountTarget}",
        "fs=${result.liveMountFs}",
    )
    return joined(
        signalHeadParts(result, EarlyMountPreloadSignal.LIVE_MOUNT) +
            Fixed(MountCopyPartKind.PRELOAD_LIVE_MOUNT_CONTEXT) +
            extras.map(::Raw),
    )
}

internal fun preloadFutileHideCopyDetail(result: EarlyMountPreloadResult): MountCopyPart =
    joined(
        signalHeadParts(result, EarlyMountPreloadSignal.FUTILE_HIDE) +
            listOf(
                Fixed(
                    MountCopyPartKind.PRELOAD_FUTILE_HIDE_NS_MTIME,
                    listOf(result.nsMntCtimeDeltaNs.toString()),
                ),
                Fixed(
                    MountCopyPartKind.PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME,
                    listOf(result.mountInfoCtimeDeltaNs.toString()),
                ),
            ),
    )

internal fun preloadMountIdCopyDetail(result: EarlyMountPreloadResult): MountCopyPart =
    joined(
        signalHeadParts(result, EarlyMountPreloadSignal.MOUNT_ID_GAP) +
            Fixed(MountCopyPartKind.PRELOAD_MOUNT_ID_NOTE),
    )

internal fun preloadMinorDevGapCopyDetail(result: EarlyMountPreloadResult): MountCopyPart =
    detailParts(result, EarlyMountPreloadSignal.MINOR_DEV_GAP)

internal fun preloadPeerGroupGapCopyDetail(result: EarlyMountPreloadResult): MountCopyPart =
    detailParts(result, EarlyMountPreloadSignal.PEER_GROUP_GAP)

internal fun mergedPreloadCopyDetail(
    preloadFinding: MountFinding?,
    runtimeFindings: List<MountFinding>,
): MountCopyPart? {
    val wrapped = buildList {
        preloadFinding?.let {
            add(MountCopyPart.Wrap(MountCopyWrapKind.STARTUP_PRELOAD, it.rawCopyPart()))
        }
        runtimeFindings.forEach {
            add(MountCopyPart.Wrap(MountCopyWrapKind.RUNTIME_MOUNTINFO, it.rawCopyPart()))
        }
    }
    return if (wrapped.isEmpty()) null else MountCopyPart.Join(MountCopyJoin.SENTENCE, wrapped)
}

private fun detailParts(
    result: EarlyMountPreloadResult,
    signal: EarlyMountPreloadSignal,
): MountCopyPart {
    val parts = signalHeadParts(result, signal).toMutableList()
    val messages = result.messagesFor(signal)
    if (result.isContextValid && messages.isEmpty() && result.details.isNotBlank()) {
        parts += Raw(result.details)
    }
    return joined(parts)
}

private fun signalHeadParts(
    result: EarlyMountPreloadResult,
    signal: EarlyMountPreloadSignal,
): List<MountCopyPart> = buildList {
    add(Fixed(MountCopyPartKind.PRELOAD_SOURCE))
    if (!result.isContextValid) add(Fixed(MountCopyPartKind.PRELOAD_STALE_CONTEXT))
    result.messagesFor(signal).forEach { add(preloadMessageCopy(it)) }
}

private fun preloadMessageCopy(message: String): MountCopyPart = when {
    LIVE_MOUNT_RE.matches(message) ->
        matched(LIVE_MOUNT_RE, message, MountCopyPartKind.PRELOAD_LIVE_MOUNT_MESSAGE)
    TLS_MOUNT_RE.matches(message) ->
        matched(TLS_MOUNT_RE, message, MountCopyPartKind.PRELOAD_RESIDUE_MNT_STRINGS_MOUNT)
    NS_MTIME_RE.matches(message) ->
        matched(NS_MTIME_RE, message, MountCopyPartKind.PRELOAD_FUTILE_HIDE_NS_MTIME)
    MOUNTINFO_MTIME_RE.matches(message) ->
        matched(MOUNTINFO_MTIME_RE, message, MountCopyPartKind.PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME)
    ADJACENT_RE.matches(message) ->
        matched(ADJACENT_RE, message, MountCopyPartKind.MOUNT_ID_OBSERVATION)
    BIT4_RE.matches(message) -> matched(BIT4_RE, message, MountCopyPartKind.PRELOAD_MOUNT_ID_BIT4)
    BIT8_RE.matches(message) -> matched(BIT8_RE, message, MountCopyPartKind.PRELOAD_MOUNT_ID_BIT8)
    BIT16_RE.matches(message) ->
        matched(BIT16_RE, message, MountCopyPartKind.PRELOAD_MOUNT_ID_BIT16)
    MINOR_EXPECTED_RE.matches(message) ->
        matched(MINOR_EXPECTED_RE, message, MountCopyPartKind.PRELOAD_MINOR_DEV_GAP_EXPECTED)
    MINOR_TMPFS_RE.matches(message) ->
        matched(MINOR_TMPFS_RE, message, MountCopyPartKind.PRELOAD_MINOR_DEV_GAP_TMPFS)
    PEER_GROUP_RE.matches(message) ->
        matched(PEER_GROUP_RE, message, MountCopyPartKind.PRELOAD_PEER_GROUP_GAP)
    else -> Raw(message)
}

private fun matched(regex: Regex, message: String, kind: MountCopyPartKind): MountCopyPart {
    val match = regex.matchEntire(message) ?: return Raw(message)
    return Fixed(kind, match.groupValues.drop(1))
}

private fun MountFinding.rawCopyPart(): MountCopyPart = copyDetail ?: Raw(detail ?: value)

private fun Fixed(kind: MountCopyPartKind, args: List<String> = emptyList()): MountCopyPart =
    MountCopyPart.Fixed(kind, args)

private fun Raw(text: String): MountCopyPart = MountCopyPart.Raw(text)

private fun joined(parts: List<MountCopyPart>): MountCopyPart =
    parts.singleOrNull() ?: MountCopyPart.Join(MountCopyJoin.PIPE, parts)
