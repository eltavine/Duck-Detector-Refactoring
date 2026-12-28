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

package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadResult
import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadSignal
import com.eltavine.duckdetector.features.mount.domain.MountFinding
import com.eltavine.duckdetector.features.mount.domain.MountFindingGroup
import com.eltavine.duckdetector.features.mount.domain.MountFindingKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingOrigin
import com.eltavine.duckdetector.features.mount.domain.MountFindingSeverity

internal fun buildPreloadFindings(result: EarlyMountPreloadResult): List<MountFinding> {
    if (!result.available) {
        return emptyList()
    }

    return buildList {
        if (!result.mntStringsDetected && result.mntStringsStatus != "not_attempted") {
            add(
                MountFinding(
                    id = "early_preload_mnt_strings_status",
                    label = "Historical TLS mount observation",
                    value = result.mntStringsStatus,
                    group = MountFindingGroup.ARTIFACTS,
                    severity = if (result.mntStringsStatus == "historical_partition_absent") MountFindingSeverity.DANGER else MountFindingSeverity.INFO,
                    detail = buildString {
                        append("A historical Bionic mntent TLS sample is not a root verdict. ")
                        append("status=${result.mntStringsStatus}; errno=${result.mntStringsErrno}.")
                        if (result.mntStringsStatus == "historical_partition_absent") append(" NativeTest Futile Hide bit8: historical partition mount missing; normal mount churn may also explain this.")
                    },
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = MountFindingKind.PRELOAD_MNT_STRINGS_STATUS,
                ),
            )
        }
        if (result.mntStringsDetected) {
            add(
                MountFinding(
                    id = "early_preload_mnt_strings",
                    label = "Historical mntent TLS residue",
                    value = result.mntStringsSource.ifBlank {
                        result.mntStringsTarget.ifBlank { "Detected" }
                    },
                    group = MountFindingGroup.ARTIFACTS,
                    severity = MountFindingSeverity.DANGER,
                    detail = preloadSignalDetail(
                        result = result,
                        signal = EarlyMountPreloadSignal.MNT_STRINGS,
                        extras = listOfNotNull(
                            result.mntStringsSource.takeIf { it.isNotBlank() }
                                ?.let { "source=$it" },
                            result.mntStringsTarget.takeIf { it.isNotBlank() }
                                ?.let { "target=$it" },
                            result.mntStringsFs.takeIf { it.isNotBlank() }?.let { "fs=$it" },
                            "status=${result.mntStringsStatus}",
                            "errno=${result.mntStringsErrno}",
                        ),
                    ),
                    detailMonospace = true,
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = if (result.mntStringsSource.isBlank() && result.mntStringsTarget.isBlank()) {
                        MountFindingKind.PRELOAD_MNT_STRINGS_RESIDUE_FIXED
                    } else {
                        MountFindingKind.PRELOAD_MNT_STRINGS_RESIDUE_RAW
                    },
                ),
            )
        }
        if (result.liveMountDetected) {
            add(
                MountFinding(
                    id = "early_preload_live_mount",
                    label = "Live mount evidence",
                    value = result.liveMountSource.ifBlank { "Visible early mount" },
                    group = MountFindingGroup.ARTIFACTS,
                    severity = MountFindingSeverity.DANGER,
                    detail = preloadSignalDetail(
                        result = result,
                        signal = EarlyMountPreloadSignal.LIVE_MOUNT,
                        extras = listOf(
                            "Captured during NativeActivity preload, not historical TLS residue",
                            "source=${result.liveMountSource}",
                            "target=${result.liveMountTarget}",
                            "fs=${result.liveMountFs}",
                        ),
                    ),
                    detailMonospace = true,
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = if (result.liveMountSource.isBlank()) {
                        MountFindingKind.PRELOAD_LIVE_MOUNT_FIXED
                    } else {
                        MountFindingKind.PRELOAD_LIVE_MOUNT_RAW
                    },
                ),
            )
        }
        if (result.futileHideDetected) {
            add(
                MountFinding(
                    id = "early_preload_futile_hide",
                    label = "Proc inode timestamps",
                    value = "Negative ctime delta",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.DANGER,
                    detail = preloadSignalDetail(
                        result = result,
                        signal = EarlyMountPreloadSignal.FUTILE_HIDE,
                        extras = listOf(
                            "ns/mnt ctime delta=${result.nsMntCtimeDeltaNs}ns",
                            "mountinfo ctime delta=${result.mountInfoCtimeDeltaNs}ns",
                        ),
                    ),
                    detailMonospace = true,
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = MountFindingKind.PRELOAD_FUTILE_HIDE,
                ),
            )
        }
        if (result.mountIdGapDetected) {
            add(
                MountFinding(
                    id = "early_preload_mount_id_loophole",
                    label = MOUNT_ID_OBSERVATION_LABEL,
                    value = "Startup preload",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.INFO,
                    detail = preloadSignalDetail(
                        result = result,
                        signal = EarlyMountPreloadSignal.MOUNT_ID_GAP,
                        extras = listOf(MOUNT_ID_OBSERVATION_EXPLANATION),
                    ),
                    detailMonospace = true,
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = MountFindingKind.PRELOAD_MOUNT_ID,
                ),
            )
        }
        if (result.minorDevGapDetected) {
            add(
                MountFinding(
                    id = "early_preload_minor_dev_gap",
                    label = "Minor device observation",
                    value = "Sequence drift",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.INFO,
                    detail = preloadSignalDetail(
                        result = result,
                        signal = EarlyMountPreloadSignal.MINOR_DEV_GAP,
                    ),
                    detailMonospace = true,
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = MountFindingKind.PRELOAD_MINOR_DEV_GAP,
                ),
            )
        }
        if (result.peerGroupGapDetected) {
            add(
                MountFinding(
                    id = "early_preload_peer_group_gap",
                    label = "Peer group observation",
                    value = "Startup gap",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.INFO,
                    detail = preloadSignalDetail(
                        result = result,
                        signal = EarlyMountPreloadSignal.PEER_GROUP_GAP,
                    ),
                    detailMonospace = true,
                    origin = MountFindingOrigin.STARTUP_PRELOAD,
                    kind = MountFindingKind.PRELOAD_PEER_GROUP_GAP,
                ),
            )
        }
    }
}

internal fun mergePreloadFindings(
    baseFindings: List<MountFinding>,
    preloadFindings: List<MountFinding>,
): List<MountFinding> {
    if (preloadFindings.isEmpty()) {
        return collapseMountIdFindings(baseFindings.map(::normalizeMountIdObservation))
    }

    val merged = baseFindings.map(::normalizeMountIdObservation).toMutableList()
    val preloadMountId =
        preloadFindings.firstOrNull { it.id == "early_preload_mount_id_loophole" }
            ?.let(::normalizeMountIdObservation)
    val runtimeMountIdFindings = merged.filter { it.isMountIdObservation() }

    if (preloadMountId != null || runtimeMountIdFindings.size > 1) {
        merged.removeAll(runtimeMountIdFindings.toSet())
        mergeMountIdFinding(runtimeMountIdFindings, preloadMountId)?.let(merged::add)
    }

    preloadFindings
        .filterNot { it.id == "early_preload_mount_id_loophole" }
        .forEach(merged::add)

    return merged
}

private fun collapseMountIdFindings(findings: List<MountFinding>): List<MountFinding> {
    val mountIdFindings = findings.filter { it.isMountIdObservation() }
    if (mountIdFindings.size <= 1) {
        return findings
    }

    val merged = findings.toMutableList()
    merged.removeAll(mountIdFindings.toSet())
    mergeMountIdFinding(
        runtimeFindings = mountIdFindings,
        preloadFinding = null
    )?.let(merged::add)
    return merged
}

private fun mergeMountIdFinding(
    runtimeFindings: List<MountFinding>,
    preloadFinding: MountFinding?,
): MountFinding? {
    if (runtimeFindings.isEmpty() && preloadFinding == null) {
        return null
    }

    if (runtimeFindings.size == 1 && preloadFinding == null) {
        return runtimeFindings.first()
    }

    val detailParts = buildList {
        if (preloadFinding != null) {
            add("Startup preload: ${preloadFinding.detail ?: preloadFinding.value}")
        }
        runtimeFindings.forEach { finding ->
            add("Runtime mountinfo: ${finding.detail ?: finding.value}")
        }
    }

    return MountFinding(
        id = if (runtimeFindings.isNotEmpty()) {
            "mount_id_loophole"
        } else {
            "early_preload_mount_id_loophole"
        },
        label = MOUNT_ID_OBSERVATION_LABEL,
        value = when {
            runtimeFindings.isNotEmpty() && preloadFinding != null -> "Startup + runtime"
            runtimeFindings.size > 1 -> "Multiple observations"
            preloadFinding != null -> preloadFinding.value
            else -> runtimeFindings.firstOrNull()?.value ?: "Detected"
        },
        group = MountFindingGroup.CONSISTENCY,
        severity = MountFindingSeverity.INFO,
        detail = detailParts.joinToString(separator = ". ", postfix = "."),
        detailMonospace = runtimeFindings.any { it.detailMonospace } || preloadFinding?.detailMonospace == true,
        origin = when {
            preloadFinding == null -> MountFindingOrigin.RUNTIME
            runtimeFindings.isEmpty() -> MountFindingOrigin.STARTUP_PRELOAD
            else -> MountFindingOrigin.STARTUP_AND_RUNTIME
        },
        kind = when {
            runtimeFindings.isNotEmpty() && preloadFinding != null ->
                MountFindingKind.MERGED_MOUNT_ID_STARTUP_RUNTIME
            runtimeFindings.size > 1 -> MountFindingKind.MERGED_MOUNT_ID_MULTIPLE
            preloadFinding != null ->
                preloadFinding.kind ?: MountFindingKind.PRELOAD_MOUNT_ID
            else -> MountFindingKind.MERGED_MOUNT_ID_DETECTED
        },
    )
}

private fun preloadSignalDetail(
    result: EarlyMountPreloadResult,
    signal: EarlyMountPreloadSignal,
    extras: List<String> = emptyList(),
): String {
    val parts = mutableListOf("Source=startup preload")
    if (!result.isContextValid) {
        parts += "context=stale"
    }
    parts += result.messagesFor(signal)
    parts += extras.filter { it.isNotBlank() }
    if (parts.size == 1 && result.details.isNotBlank()) {
        parts += result.details
    }
    return parts.joinToString(separator = " | ")
}

internal const val MOUNT_ID_OBSERVATION_LABEL = "Mount ID discontinuity"
private const val MOUNT_ID_OBSERVATION_EXPLANATION =
    "Mount IDs need not be consecutive. Repeated startup/runtime observations do not establish hidden mounts."

private fun MountFinding.isMountIdObservation(): Boolean =
    label == MOUNT_ID_OBSERVATION_LABEL || label == "Mount ID loophole"

// Stored/legacy payloads may still carry the former label and DANGER severity.
private fun normalizeMountIdObservation(finding: MountFinding): MountFinding =
    if (finding.isMountIdObservation()) {
        finding.copy(
            label = MOUNT_ID_OBSERVATION_LABEL,
            severity = MountFindingSeverity.INFO,
            detail = if (finding.label == "Mount ID loophole") {
                listOfNotNull(finding.detail, MOUNT_ID_OBSERVATION_EXPLANATION).joinToString(" | ")
            } else {
                finding.detail
            },
        )
    } else {
        finding
    }
