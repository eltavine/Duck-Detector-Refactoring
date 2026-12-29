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
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.capability.helperprocess.data.SacrificialSyscallPackResult
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapResult
import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.features.virtualization.data.probes.DexPathProbeResult
import com.eltavine.duckdetector.features.virtualization.data.probes.UidIdentityProbeResult
import com.eltavine.duckdetector.features.virtualization.data.probes.VirtualizationHostAppProbeResult
import com.eltavine.duckdetector.features.virtualization.data.probes.VirtualizationServiceProbeResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.plural
import com.eltavine.duckdetector.features.virtualization.domain.rawArg

internal fun buildMethods(
    propertySignals: List<VirtualizationSignal>,
    dexPathResult: DexPathProbeResult,
    uidIdentityResult: UidIdentityProbeResult,
    runtimeSignals: List<VirtualizationSignal>,
    graphicsSignals: List<VirtualizationSignal>,
    translationSignals: List<VirtualizationSignal>,
    preloadSignals: List<VirtualizationSignal>,
    preloadResult: EarlyVirtualizationPreloadResult,
    crossProcessSignals: List<VirtualizationSignal>,
    isolatedSignals: List<VirtualizationSignal>,
    remoteSnapshot: HelperProcessSnapshot,
    isolatedSnapshot: HelperProcessSnapshot,
    hostAppResult: VirtualizationHostAppProbeResult,
    nativeTimingTrap: VirtualizationTrapResult,
    nativeSyscallParityTrap: VirtualizationTrapResult,
    asmCounterTrap: VirtualizationTrapResult,
    asmRawSyscallTrap: VirtualizationTrapResult,
    syscallPackResult: SacrificialSyscallPackResult,
    serviceResult: VirtualizationServiceProbeResult,
): List<VirtualizationMethodResult> {
    val nativeTrapResults = listOf(nativeTimingTrap, nativeSyscallParityTrap)
    val asmTrapResults = listOf(asmCounterTrap, asmRawSyscallTrap)
    return listOf(
        VirtualizationMethodResult(
            label = "Properties and build",
            summary = if (propertySignals.isEmpty() && !serviceResult.available) "Partial" else methodSummary(propertySignals),
            outcome = if (propertySignals.isEmpty() && !serviceResult.available) {
                VirtualizationMethodOutcome.SUPPORT
            } else {
                methodOutcome(propertySignals)
            },
            detail = buildString {
                append("Checks system properties, Build fields, and ServiceManager guest services.\n")
                serviceResult.failure?.let { failure ->
                    append("ServiceManager lookups failed with ")
                    append(failure)
                    append(", so guest services may be missing from this result.")
                } ?: append("Listed services: ${serviceResult.listedServiceCount}")
            },
            labelCopy = message(VirtualizationCopyId.METHOD_PROPERTIES_BUILD),
            summaryCopy = if (propertySignals.isEmpty() && !serviceResult.available) {
                message(VirtualizationCopyId.VALUE_PARTIAL)
            } else {
                methodSummaryCopy(propertySignals)
            },
            detailCopy = DomainCopyText.Join(
                listOf(
                    message(VirtualizationCopyId.METHOD_PROPERTIES_DETAIL),
                    serviceResult.failure?.let { failure ->
                        message(VirtualizationCopyId.METHOD_PROPERTIES_DETAIL_FAILURE, rawArg(failure))
                    } ?: message(
                        VirtualizationCopyId.METHOD_PROPERTIES_DETAIL_SERVICES,
                        countArg(serviceResult.listedServiceCount),
                    ),
                ),
                VirtualizationCopySeparator.LINE,
            ),
        ),
        VirtualizationMethodResult(
            label = "Dex and classpath",
            summary = if (dexPathResult.signals.isEmpty()) "Clean" else methodSummary(
                dexPathResult.signals
            ),
            outcome = methodOutcome(dexPathResult.signals),
            detail = buildString {
                append("Class path entries: ")
                append(dexPathResult.entryCount)
                if (dexPathResult.classPathEntries.isNotEmpty()) {
                    append("\n")
                    append(dexPathResult.classPathEntries.joinToString(separator = "\n"))
                }
            },
            labelCopy = message(VirtualizationCopyId.METHOD_DEX_CLASSPATH),
            summaryCopy = if (dexPathResult.signals.isEmpty()) {
                message(VirtualizationCopyId.VALUE_CLEAN)
            } else {
                methodSummaryCopy(dexPathResult.signals)
            },
            detailCopy = message(
                VirtualizationCopyId.METHOD_DEX_DETAIL_ENTRIES,
                countArg(dexPathResult.entryCount),
                rawArg(
                    if (dexPathResult.classPathEntries.isEmpty()) {
                        ""
                    } else {
                        "\n" + dexPathResult.classPathEntries.joinToString(separator = "\n")
                    },
                ),
            ),
        ),
        VirtualizationMethodResult(
            label = "UID identity",
            summary = if (uidIdentityResult.signals.isEmpty()) "Clean" else methodSummary(
                uidIdentityResult.signals
            ),
            outcome = methodOutcome(uidIdentityResult.signals),
            detail = buildString {
                append("uid=")
                append(uidIdentityResult.uid)
                append(" applicationUid=")
                append(uidIdentityResult.applicationUid)
                append("\nprocessName=")
                append(uidIdentityResult.processName)
                append("\nuidName=")
                append(uidIdentityResult.uidName.ifBlank { "<empty>" })
                append("\npackagesForUid=\n")
                append(
                    uidIdentityResult.packagesForUid.joinToString(separator = "\n")
                        .ifBlank { "<empty>" })
            },
            labelCopy = message(VirtualizationCopyId.METHOD_UID_IDENTITY),
            summaryCopy = if (uidIdentityResult.signals.isEmpty()) {
                message(VirtualizationCopyId.VALUE_CLEAN)
            } else {
                methodSummaryCopy(uidIdentityResult.signals)
            },
        ),
        VirtualizationMethodResult(
            label = "Runtime artifacts",
            summary = if (runtimeSignals.isEmpty()) "Clean" else methodSummary(runtimeSignals),
            outcome = if (runtimeSignals.isEmpty()) VirtualizationMethodOutcome.CLEAN else methodOutcome(
                runtimeSignals
            ),
            detail = "Collects /proc/self/maps, /proc/self/fd, mountinfo, direct device nodes, and raw mount anchors from the current process.",
            labelCopy = message(VirtualizationCopyId.METHOD_RUNTIME_ARTIFACTS),
            summaryCopy = if (runtimeSignals.isEmpty()) {
                message(VirtualizationCopyId.VALUE_CLEAN)
            } else {
                methodSummaryCopy(runtimeSignals)
            },
            detailCopy = message(VirtualizationCopyId.METHOD_RUNTIME_DETAIL),
        ),
        VirtualizationMethodResult(
            label = "Graphics renderer",
            summary = if (graphicsSignals.isEmpty()) "Clean" else methodSummary(graphicsSignals),
            outcome = if (graphicsSignals.isEmpty()) VirtualizationMethodOutcome.CLEAN else methodOutcome(
                graphicsSignals
            ),
            detail = "Builds an off-screen EGL context and inspects GL_VENDOR, GL_RENDERER, and GL_VERSION.",
            labelCopy = message(VirtualizationCopyId.METHOD_GRAPHICS_RENDERER),
            summaryCopy = if (graphicsSignals.isEmpty()) {
                message(VirtualizationCopyId.VALUE_CLEAN)
            } else {
                methodSummaryCopy(graphicsSignals)
            },
            detailCopy = message(VirtualizationCopyId.METHOD_GRAPHICS_DETAIL),
        ),
        VirtualizationMethodResult(
            label = "Native bridge",
            summary = methodSummary(translationSignals),
            outcome = methodOutcome(translationSignals),
            detail = "Checks ART native bridge properties and translated runtime libraries such as libhoudini, libnb, and libndk_translation.",
            labelCopy = message(VirtualizationCopyId.METHOD_NATIVE_BRIDGE),
            summaryCopy = methodSummaryCopy(translationSignals),
            detailCopy = message(VirtualizationCopyId.METHOD_NATIVE_BRIDGE_DETAIL),
        ),
        VirtualizationMethodResult(
            label = "Startup preload",
            summary = when {
                !preloadResult.hasRun -> "Unavailable"
                preloadSignals.isEmpty() -> "Clean"
                else -> methodSummary(preloadSignals)
            },
            outcome = when {
                !preloadResult.hasRun -> VirtualizationMethodOutcome.SUPPORT
                preloadSignals.isEmpty() -> VirtualizationMethodOutcome.CLEAN
                else -> methodOutcome(preloadSignals)
            },
            detail = preloadResult.details,
            labelCopy = message(VirtualizationCopyId.METHOD_STARTUP_PRELOAD),
            summaryCopy = when {
                !preloadResult.hasRun -> message(VirtualizationCopyId.VALUE_UNAVAILABLE)
                preloadSignals.isEmpty() -> message(VirtualizationCopyId.VALUE_CLEAN)
                else -> methodSummaryCopy(preloadSignals)
            },
        ),
        VirtualizationMethodResult(
            label = "Cross-process consistency",
            summary = when {
                !remoteSnapshot.available -> "Unavailable"
                crossProcessSignals.isEmpty() -> "Clean"
                else -> "${crossProcessSignals.size} drift hit(s)"
            },
            outcome = when {
                !remoteSnapshot.available -> VirtualizationMethodOutcome.SUPPORT
                crossProcessSignals.isEmpty() -> VirtualizationMethodOutcome.CLEAN
                else -> methodOutcome(crossProcessSignals)
            },
            detail = remoteSnapshot.errorDetail.ifBlank {
                "Compares regular helper-process paths, mount anchors, and artifact sets against the main process and startup preload."
            },
            labelCopy = message(VirtualizationCopyId.METHOD_CROSS_PROCESS),
            summaryCopy = when {
                !remoteSnapshot.available -> message(VirtualizationCopyId.VALUE_UNAVAILABLE)
                crossProcessSignals.isEmpty() -> message(VirtualizationCopyId.VALUE_CLEAN)
                else -> plural(
                    VirtualizationCopyId.METHOD_SUMMARY_DRIFT_HITS,
                    crossProcessSignals.size,
                    countArg(crossProcessSignals.size),
                )
            },
            detailCopy = helperFailureCopy(remoteSnapshot) ?: if (remoteSnapshot.errorDetail.isBlank()) {
                message(VirtualizationCopyId.METHOD_CROSS_PROCESS_DETAIL_FALLBACK)
            } else {
                null
            },
        ),
        VirtualizationMethodResult(
            label = "Isolated-process consistency",
            summary = when {
                !isolatedSnapshot.available -> "Unavailable"
                isolatedSignals.isEmpty() -> "Clean"
                else -> "${isolatedSignals.size} drift hit(s)"
            },
            outcome = when {
                !isolatedSnapshot.available -> VirtualizationMethodOutcome.SUPPORT
                isolatedSignals.isEmpty() -> VirtualizationMethodOutcome.CLEAN
                else -> methodOutcome(isolatedSignals)
            },
            detail = isolatedSnapshot.errorDetail.ifBlank {
                "Compares the isolated process against the main process for host residue, namespace drift, and anchor-mount divergence."
            },
            labelCopy = message(VirtualizationCopyId.METHOD_ISOLATED_PROCESS),
            summaryCopy = when {
                !isolatedSnapshot.available -> message(VirtualizationCopyId.VALUE_UNAVAILABLE)
                isolatedSignals.isEmpty() -> message(VirtualizationCopyId.VALUE_CLEAN)
                else -> plural(
                    VirtualizationCopyId.METHOD_SUMMARY_DRIFT_HITS,
                    isolatedSignals.size,
                    countArg(isolatedSignals.size),
                )
            },
            detailCopy = helperFailureCopy(isolatedSnapshot) ?: if (isolatedSnapshot.errorDetail.isBlank()) {
                message(VirtualizationCopyId.METHOD_ISOLATED_DETAIL_FALLBACK)
            } else {
                null
            },
        ),
        VirtualizationMethodResult(
            label = "Host apps",
            summary = when {
                hostAppResult.findings.isNotEmpty() -> "${hostAppResult.findings.size} corroborating app(s)"
                hostAppResult.packageVisibility == InstalledPackageVisibility.RESTRICTED -> "Scoped"
                hostAppResult.packageVisibility == InstalledPackageVisibility.UNKNOWN -> "Unavailable"
                else -> "Clean"
            },
            outcome = when {
                hostAppResult.findings.isNotEmpty() -> VirtualizationMethodOutcome.INFO
                hostAppResult.packageVisibility != InstalledPackageVisibility.FULL -> VirtualizationMethodOutcome.SUPPORT
                else -> VirtualizationMethodOutcome.CLEAN
            },
            detail = hostAppResult.issues.joinToString(separator = "\n").ifBlank {
                "Checks known virtualization host packages via PackageManager, FUSE paths, native /data stats, and special paths."
            },
            labelCopy = message(VirtualizationCopyId.METHOD_HOST_APPS),
            summaryCopy = when {
                hostAppResult.findings.isNotEmpty() -> plural(
                    VirtualizationCopyId.METHOD_SUMMARY_CORROBORATING_APPS,
                    hostAppResult.findings.size,
                    countArg(hostAppResult.findings.size),
                )
                hostAppResult.packageVisibility == InstalledPackageVisibility.RESTRICTED ->
                    message(VirtualizationCopyId.VALUE_SCOPED)
                hostAppResult.packageVisibility == InstalledPackageVisibility.UNKNOWN ->
                    message(VirtualizationCopyId.VALUE_UNAVAILABLE)
                else -> message(VirtualizationCopyId.VALUE_CLEAN)
            },
            detailCopy = if (hostAppResult.issues.isEmpty()) {
                message(VirtualizationCopyId.METHOD_HOST_APPS_DETAIL_FALLBACK)
            } else if (hostAppResult.issuesCopy.isNotEmpty()) {
                DomainCopyText.Join(hostAppResult.issuesCopy, VirtualizationCopySeparator.LINE)
            } else {
                null
            },
        ),
        VirtualizationMethodResult(
            label = "Native honeypots",
            summary = honeypotSummary(nativeTrapResults),
            outcome = honeypotOutcome(nativeTrapResults),
            detail = listOf(nativeTimingTrap.detail, nativeSyscallParityTrap.detail)
                .filter { it.isNotBlank() }
                .joinToString(separator = "\n\n"),
            labelCopy = message(VirtualizationCopyId.METHOD_NATIVE_HONEYPOTS),
            summaryCopy = honeypotSummaryCopy(nativeTrapResults),
            detailCopy = joinedCopy(
                listOf(
                    trapDetailCopy(VirtualizationHoneypotKind.TIMING, nativeTimingTrap),
                    trapDetailCopy(VirtualizationHoneypotKind.SYSCALL_PARITY, nativeSyscallParityTrap),
                ),
                VirtualizationCopySeparator.BLOCK,
            ),
        ),
        VirtualizationMethodResult(
            label = "ASM honeypots",
            summary = honeypotSummary(asmTrapResults),
            outcome = honeypotOutcome(asmTrapResults),
            detail = listOf(asmCounterTrap.detail, asmRawSyscallTrap.detail)
                .filter { it.isNotBlank() }
                .joinToString(separator = "\n\n"),
            labelCopy = message(VirtualizationCopyId.METHOD_ASM_HONEYPOTS),
            summaryCopy = honeypotSummaryCopy(asmTrapResults),
            detailCopy = joinedCopy(
                listOf(
                    trapDetailCopy(VirtualizationHoneypotKind.ASM_COUNTER, asmCounterTrap),
                    trapDetailCopy(VirtualizationHoneypotKind.ASM_RAW_SYSCALL, asmRawSyscallTrap),
                ),
                VirtualizationCopySeparator.BLOCK,
            ),
        ),
        VirtualizationMethodResult(
            label = "Sacrificial syscall pack",
            summary = syscallPackSummary(syscallPackResult),
            outcome = syscallPackOutcome(syscallPackResult),
            detail = buildString {
                append(syscallPackResult.detail)
                if (syscallPackResult.items.isNotEmpty()) {
                    if (isNotEmpty()) append("\n\n")
                    append(
                        syscallPackResult.items.joinToString(separator = "\n\n") { item ->
                            buildString {
                                append(item.label)
                                append(": ")
                                append(item.suspiciousAttempts)
                                append("/")
                                append(item.completedAttempts)
                                append(" suspicious")
                                if (item.detail.isNotBlank()) {
                                    append("\n")
                                    append(item.detail)
                                }
                            }
                        },
                    )
                }
            }.trim(),
            labelCopy = message(VirtualizationCopyId.METHOD_SYSCALL_PACK),
            summaryCopy = syscallPackSummaryCopy(syscallPackResult),
            detailCopy = joinedCopy(
                listOf<VirtualizationCopyText?>(sacrificialPackDetailCopy(syscallPackResult)) +
                    syscallPackResult.items.map(::sacrificialItemDetailCopy),
                VirtualizationCopySeparator.BLOCK,
            ),
        ),
    )
}
