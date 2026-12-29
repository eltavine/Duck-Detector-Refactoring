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

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyVirtualizationPreloadResult
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessProfile
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationNativeFinding
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationNativeSnapshot
import com.eltavine.duckdetector.features.virtualization.data.probes.DexPathProbeResult
import com.eltavine.duckdetector.features.virtualization.data.probes.UidIdentityProbeResult
import com.eltavine.duckdetector.features.virtualization.data.rules.VirtualizationHostAppsCatalog
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.domain.textArg

internal fun buildConsistencySignals(
    nativeSnapshot: VirtualizationNativeSnapshot,
    preloadResult: EarlyVirtualizationPreloadResult,
    remoteSnapshot: HelperProcessSnapshot,
    isolatedSnapshot: HelperProcessSnapshot,
    mainProcessInfo: VirtualizationProcessInfo,
    dexPathResult: DexPathProbeResult,
    uidIdentityResult: UidIdentityProbeResult,
): ConsistencyComputation {
    val crossSignals = mutableListOf<VirtualizationSignal>()
    val isolatedSignals = mutableListOf<VirtualizationSignal>()
    var mountAnchorDriftCount = 0

    if (remoteSnapshot.available && remoteSnapshot.profile == HelperProcessProfile.REGULAR) {
        val pathMismatches = buildList {
            if (
                mainProcessInfo.filesDir.isNotBlank() &&
                remoteSnapshot.filesDir.isNotBlank() &&
                mainProcessInfo.filesDir != remoteSnapshot.filesDir
            ) add("filesDir main=${mainProcessInfo.filesDir} helper=${remoteSnapshot.filesDir}")
            if (
                mainProcessInfo.cacheDir.isNotBlank() &&
                remoteSnapshot.cacheDir.isNotBlank() &&
                mainProcessInfo.cacheDir != remoteSnapshot.cacheDir
            ) add("cacheDir main=${mainProcessInfo.cacheDir} helper=${remoteSnapshot.cacheDir}")
            if (
                mainProcessInfo.codePath.isNotBlank() &&
                remoteSnapshot.codePath.isNotBlank() &&
                mainProcessInfo.codePath != remoteSnapshot.codePath
            ) add("codePath main=${mainProcessInfo.codePath} helper=${remoteSnapshot.codePath}")
        }
        if (pathMismatches.isNotEmpty()) {
            crossSignals += VirtualizationSignal(
                id = "virt_consistency_paths",
                label = "Cross-process path drift",
                value = "Review",
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.WARNING,
                detail = pathMismatches.joinToString(separator = "\n"),
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.CONSISTENCY_LABEL_PATH_DRIFT),
                valueCopy = message(VirtualizationCopyId.VALUE_REVIEW),
            )
        }

        val mainComparableArtifacts = comparableArtifactKeys(nativeSnapshot.findings)
        val helperComparableArtifacts = comparableArtifactKeys(remoteSnapshot.findings)
        val onlyInMain = (mainComparableArtifacts - helperComparableArtifacts).take(6)
        val onlyInHelper = (helperComparableArtifacts - mainComparableArtifacts).take(6)
        if (onlyInMain.isNotEmpty() || onlyInHelper.isNotEmpty()) {
            val mainCopy = if (onlyInMain.isNotEmpty()) {
                listOf<VirtualizationCopyText>(
                    message(
                        VirtualizationCopyId.CONSISTENCY_ARTIFACT_ONLY_MAIN,
                        rawArg(onlyInMain.joinToString(separator = "\n")),
                    ),
                )
            } else {
                emptyList()
            }
            val helperCopy = if (onlyInHelper.isNotEmpty()) {
                listOf<VirtualizationCopyText>(
                    message(
                        VirtualizationCopyId.CONSISTENCY_ARTIFACT_ONLY_HELPER,
                        rawArg(onlyInHelper.joinToString(separator = "\n")),
                    ),
                )
            } else {
                emptyList()
            }
            crossSignals += VirtualizationSignal(
                id = "virt_consistency_artifacts",
                label = "Cross-process artifact drift",
                value = "Review",
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.WARNING,
                detail = buildString {
                    if (onlyInMain.isNotEmpty()) {
                        append("Only in main:\n")
                        append(onlyInMain.joinToString(separator = "\n"))
                    }
                    if (onlyInHelper.isNotEmpty()) {
                        if (isNotEmpty()) append("\n\n")
                        append("Only in helper:\n")
                        append(onlyInHelper.joinToString(separator = "\n"))
                    }
                },
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.CONSISTENCY_LABEL_ARTIFACT_DRIFT),
                valueCopy = message(VirtualizationCopyId.VALUE_REVIEW),
                detailCopy = DomainCopyText.Join(
                    mainCopy + helperCopy,
                    VirtualizationCopySeparator.BLOCK,
                ),
            )
        }
    }

    if (
        preloadResult.hasDangerSignal &&
        nativeSnapshot.findings.none { it.severity.equals("DANGER", ignoreCase = true) }
    ) {
        crossSignals += VirtualizationSignal(
            id = "virt_consistency_preload_drift",
            label = "Startup/runtime drift",
            value = "Review",
            group = VirtualizationSignalGroup.CONSISTENCY,
            severity = VirtualizationSignalSeverity.WARNING,
            detail = "Startup preload saw virtualization artifacts that were not visible from the later runtime snapshot.",
            labelCopy = message(VirtualizationCopyId.CONSISTENCY_LABEL_PRELOAD_DRIFT),
            valueCopy = message(VirtualizationCopyId.VALUE_REVIEW),
            detailCopy = message(VirtualizationCopyId.CONSISTENCY_PRELOAD_DETAIL),
        )
    }

    val mainHasHostResidue = dexPathResult.hostPathHit || uidIdentityResult.hostPackageHit
    val helperHasHostResidue =
        remoteSnapshot.classPathEntries.any(VirtualizationHostAppsCatalog::containsHostToken) ||
                remoteSnapshot.packagesForUid.any {
                    VirtualizationHostAppsCatalog.targetByPackage.containsKey(it)
                }
    val isolatedHasHostResidue =
        isolatedSnapshot.classPathEntries.any(VirtualizationHostAppsCatalog::containsHostToken) ||
                isolatedSnapshot.packagesForUid.any {
                    VirtualizationHostAppsCatalog.targetByPackage.containsKey(it)
                }

    if ((mainHasHostResidue || helperHasHostResidue) && isolatedSnapshot.available && !isolatedHasHostResidue) {
        isolatedSignals += VirtualizationSignal(
            id = "virt_isolated_host_residue",
            label = "Isolated process stayed clean",
            value = "Danger",
            group = VirtualizationSignalGroup.CONSISTENCY,
            severity = VirtualizationSignalSeverity.DANGER,
            detail = buildString {
                append("Main/helper showed host classpath or UID residue while isolated process did not.\n")
                append("mainHost=")
                append(mainHasHostResidue)
                append(" helperHost=")
                append(helperHasHostResidue)
                append(" isolatedHost=")
                append(isolatedHasHostResidue)
            },
            detailMonospace = true,
            labelCopy = message(VirtualizationCopyId.CONSISTENCY_LABEL_ISOLATED_CLEAN),
            valueCopy = message(VirtualizationCopyId.VALUE_DANGER),
            detailCopy = message(
                VirtualizationCopyId.CONSISTENCY_RESIDUE_DETAIL,
                textArg(message(VirtualizationCopyId.CONSISTENCY_RESIDUE_HEADING)),
                rawArg(mainHasHostResidue.toString()),
                rawArg(helperHasHostResidue.toString()),
                rawArg(isolatedHasHostResidue.toString()),
            ),
        )
    }

    if (remoteSnapshot.available) {
        val regularAnchorResult = compareMountAnchors(
            prefix = "Cross-process",
            // A separately specialized process can legitimately unshare its mounts. With a
            // verified same-UID peer the namespace row handles this as context, even when
            // comparable mount contents are missing. Keep the legacy fallback for other pairs.
            warnOnNamespaceOnly = !remoteSnapshot.matchesApp(uidIdentityResult),
            prefixCopyId = VirtualizationCopyId.CONSISTENCY_PREFIX_CROSS_PROCESS,
            mainNamespace = nativeSnapshot.mountNamespaceInode,
            mainApex = nativeSnapshot.apexMountKey,
            mainSystem = nativeSnapshot.systemMountKey,
            mainVendor = nativeSnapshot.vendorMountKey,
            otherNamespace = remoteSnapshot.mountNamespaceInode,
            otherApex = remoteSnapshot.apexMountKey,
            otherSystem = remoteSnapshot.systemMountKey,
            otherVendor = remoteSnapshot.vendorMountKey,
            severity = VirtualizationSignalSeverity.DANGER,
        )
        crossSignals += regularAnchorResult.crossProcessSignals
        mountAnchorDriftCount += regularAnchorResult.mountAnchorDriftCount
    }

    if (isolatedSnapshot.available) {
        val isolatedAnchorResult = compareMountAnchors(
            prefix = "Isolated",
            prefixCopyId = VirtualizationCopyId.CONSISTENCY_PREFIX_ISOLATED,
            mainNamespace = nativeSnapshot.mountNamespaceInode,
            mainApex = nativeSnapshot.apexMountKey,
            mainSystem = nativeSnapshot.systemMountKey,
            mainVendor = nativeSnapshot.vendorMountKey,
            otherNamespace = isolatedSnapshot.mountNamespaceInode,
            otherApex = isolatedSnapshot.apexMountKey,
            otherSystem = isolatedSnapshot.systemMountKey,
            otherVendor = isolatedSnapshot.vendorMountKey,
            severity = VirtualizationSignalSeverity.DANGER,
        )
        isolatedSignals += isolatedAnchorResult.crossProcessSignals
        mountAnchorDriftCount += isolatedAnchorResult.mountAnchorDriftCount
    }

    if (preloadResult.hasRun) {
        val preloadAnchorResult = compareMountAnchors(
            prefix = "Startup/runtime",
            prefixCopyId = VirtualizationCopyId.CONSISTENCY_PREFIX_STARTUP_RUNTIME,
            mainNamespace = preloadResult.mountNamespaceInode,
            mainApex = preloadResult.apexMountKey,
            mainSystem = preloadResult.systemMountKey,
            mainVendor = preloadResult.vendorMountKey,
            otherNamespace = nativeSnapshot.mountNamespaceInode,
            otherApex = nativeSnapshot.apexMountKey,
            otherSystem = nativeSnapshot.systemMountKey,
            otherVendor = nativeSnapshot.vendorMountKey,
            severity = VirtualizationSignalSeverity.WARNING,
        )
        crossSignals += preloadAnchorResult.crossProcessSignals
        mountAnchorDriftCount += preloadAnchorResult.mountAnchorDriftCount
    }

    return ConsistencyComputation(
        crossProcessSignals = crossSignals.distinctBy { it.id },
        isolatedSignals = isolatedSignals.distinctBy { it.id },
        mountAnchorDriftCount = mountAnchorDriftCount,
    )
}

private fun compareMountAnchors(
    prefix: String,
    prefixCopyId: VirtualizationCopyId,
    mainNamespace: String,
    mainApex: String,
    mainSystem: String,
    mainVendor: String,
    otherNamespace: String,
    otherApex: String,
    otherSystem: String,
    otherVendor: String,
    severity: VirtualizationSignalSeverity,
    warnOnNamespaceOnly: Boolean = true,
): ConsistencyComputation {
    if (
        mainNamespace.isBlank() &&
        mainApex.isBlank() &&
        mainSystem.isBlank() &&
        mainVendor.isBlank()
    ) {
        return ConsistencyComputation()
    }

    val driftLines = buildList {
        compareSingleMountAnchor("/apex", mainApex, otherApex)?.let(::add)
        compareSingleMountAnchor("/system", mainSystem, otherSystem)?.let(::add)
        compareSingleMountAnchor("/vendor", mainVendor, otherVendor)?.let(::add)
    }
    val comparableAnchorCount = listOf(
        mainApex to otherApex,
        mainSystem to otherSystem,
        mainVendor to otherVendor,
    ).count { (mainRaw, otherRaw) -> hasComparableMountAnchors(mainRaw, otherRaw) }
    val namespaceDrift = mainNamespace.isNotBlank() &&
            otherNamespace.isNotBlank() &&
            mainNamespace != otherNamespace
    val signals = mutableListOf<VirtualizationSignal>()

    if (driftLines.isNotEmpty()) {
        signals += VirtualizationSignal(
            id = "virt_mount_drift_${prefix.lowercase().replace(" ", "_")}",
            label = "$prefix mount anchor drift",
            value = "Danger",
            group = VirtualizationSignalGroup.CONSISTENCY,
            severity = severity,
            detail = driftLines.joinToString(separator = "\n"),
            detailMonospace = true,
            labelCopy = message(
                VirtualizationCopyId.CONSISTENCY_ANCHOR_DRIFT_FORMAT,
                textArg(message(prefixCopyId)),
            ),
            valueCopy = message(VirtualizationCopyId.VALUE_DANGER),
        )
    } else if (warnOnNamespaceOnly && namespaceDrift && comparableAnchorCount == 0) {
        signals += VirtualizationSignal(
            id = "virt_namespace_drift_${prefix.lowercase().replace(" ", "_")}",
            label = "$prefix namespace drift",
            value = "Review",
            group = VirtualizationSignalGroup.CONSISTENCY,
            severity = VirtualizationSignalSeverity.WARNING,
            detail = "mnt namespace main=$mainNamespace other=$otherNamespace",
            detailMonospace = true,
            labelCopy = message(
                VirtualizationCopyId.CONSISTENCY_NAMESPACE_DRIFT_FORMAT,
                textArg(message(prefixCopyId)),
            ),
            valueCopy = message(VirtualizationCopyId.VALUE_REVIEW),
        )
    }

    return ConsistencyComputation(
        crossProcessSignals = signals,
        mountAnchorDriftCount = driftLines.size,
    )
}

private fun compareSingleMountAnchor(
    label: String,
    mainRaw: String,
    otherRaw: String,
): String? {
    if (mainRaw.isBlank() && otherRaw.isBlank()) {
        return null
    }
    if (mainRaw.isBlank() || otherRaw.isBlank()) {
        return "$label main=${mainRaw.ifBlank { "<missing>" }} other=${otherRaw.ifBlank { "<missing>" }}"
    }

    val mainAnchor = ParsedMountAnchor.parse(mainRaw) ?: return null
    val otherAnchor = ParsedMountAnchor.parse(otherRaw) ?: return null
    if (mainAnchor.semanticKey == otherAnchor.semanticKey) {
        return null
    }
    return "$label main=${mainAnchor.semanticSummary()} other=${otherAnchor.semanticSummary()}"
}

private fun hasComparableMountAnchors(
    mainRaw: String,
    otherRaw: String,
): Boolean {
    return ParsedMountAnchor.parse(mainRaw) != null && ParsedMountAnchor.parse(otherRaw) != null
}

private fun comparableArtifactKeys(
    findings: List<VirtualizationNativeFinding>,
): Set<String> {
    return findings.asSequence()
        .filterNot { it.severity.equals("INFO", ignoreCase = true) }
        .filterNot { it.label.equals("Graphics renderer", ignoreCase = true) }
        .map { "${it.group}:${it.label}:${it.value}" }
        .toCollection(linkedSetOf())
}
