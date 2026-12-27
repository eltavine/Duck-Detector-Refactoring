/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeSnapshot
import com.eltavine.duckdetector.features.lsposed.data.probes.LegacyBinderObservation
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedBridgeFieldProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedClassLoaderProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedDirtyPolicyProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.detailCopy
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedHookCallbackProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedLogcatProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedRuntimeArtifactProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedZygotePermissionProbeResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedClassLoaderCensus
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapAssessment
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStartupIo
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.copyLabel
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedCountedText

@Suppress("LongMethod")
internal fun LSPosedRepository.buildMethods(
    classHitCount: Int,
    classLoaderResult: LSPosedClassLoaderProbeResult,
    bridgeFieldResult: LSPosedBridgeFieldProbeResult,
    managerPackageCount: Int,
    moduleAppCount: Int,
    packageVisibility: LSPosedPackageVisibility,
    stackHitCount: Int,
    hookCallbackResult: LSPosedHookCallbackProbeResult,
    binderHitCount: Int,
    serverObservation: LegacyBinderObservation,
    timingObservation: LegacyBinderObservation,
    zygotePermissionResult: LSPosedZygotePermissionProbeResult,
    runtimeArtifactResult: LSPosedRuntimeArtifactProbeResult,
    logcatResult: LSPosedLogcatProbeResult,
    dirtyPolicyResult: LSPosedDirtyPolicyProbeResult,
    startupIo: LSPosedStartupIo,
    nativeSnapshot: LSPosedNativeSnapshot,
    heapAssessment: LSPosedHeapAssessment,
    loaderCensus: LSPosedClassLoaderCensus,
    signals: List<LSPosedSignal>,
    packageManagerObservation: LSPosedPackageManagerObservation = LSPosedPackageManagerObservation(),
): List<LSPosedMethodResult> {
    val reduced = !nativeSnapshot.available ||
            !nativeSnapshot.mapsAvailable ||
            !nativeSnapshot.hasCompleteEarlyHeapCoverage() ||
            !nativeSnapshot.artClassLoaderAvailable ||
            !zygotePermissionResult.available ||
            !runtimeArtifactResult.available ||
            !logcatResult.available ||
            startupIo.coverageLimited || serverObservation.coverageLimited || timingObservation.coverageLimited ||
            !packageManagerObservation.hasCompleteCoverage ||
            packageVisibility != LSPosedPackageVisibility.FULL
    return listOf(
        LSPosedMethod.CLASS_LOAD.result(
            summary = if (classHitCount > 0) "$classHitCount hit(s)" else "Clean",
            summaryCopy = if (classHitCount > 0) {
                lsposedPlural(LSPosedCopyKey.MS_HIT, classHitCount)
            } else lsposedText(LSPosedCopyKey.VALUE_CLEAN),
            outcome = if (classHitCount > 0) LSPosedMethodOutcome.DETECTED else LSPosedMethodOutcome.CLEAN,
            detail = "Resolve known Xposed, libXposed, and LSPosed runtime classes through boot and app-facing class loaders.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_CLASS_LOAD),
        ),
        LSPosedMethod.CLASS_LOADER_CHAIN.result(
            summary = probeSummary(classLoaderResult.signals),
            summaryCopy = probeSummaryCopy(classLoaderResult.signals),
            outcome = probeOutcome(classLoaderResult.signals, available = true),
            detail = "Walks app-facing ClassLoader parent chains and flags loader names or chain depth that resemble LSPosed/Xposed injection.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_CLASS_LOADER_CHAIN),
        ),
        LSPosedMethod.XPOSED_BRIDGE_FIELDS.result(
            summary = probeSummary(bridgeFieldResult.signals),
            summaryCopy = probeSummaryCopy(bridgeFieldResult.signals),
            outcome = probeOutcome(bridgeFieldResult.signals, available = true),
            detail = "Reflects XposedBridge.disableHooks and XposedBridge.sHookedMethodCallbacks to confirm live bridge state rather than class residue alone.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_XPOSED_BRIDGE_FIELDS),
        ),
        LSPosedMethod.PACKAGE_CATALOG.result(
            summary = when {
                managerPackageCount > 0 -> "$managerPackageCount installed"
                packageVisibility == LSPosedPackageVisibility.FULL -> "Clean"
                packageVisibility == LSPosedPackageVisibility.RESTRICTED -> "Restricted"
                else -> "Unknown"
            },
            summaryCopy = when {
                managerPackageCount > 0 -> lsposedPlural(LSPosedCopyKey.MS_PACKAGE_INSTALLED, managerPackageCount)
                packageVisibility == LSPosedPackageVisibility.FULL -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
                packageVisibility == LSPosedPackageVisibility.RESTRICTED -> lsposedText(LSPosedCopyKey.VALUE_RESTRICTED)
                else -> lsposedText(LSPosedCopyKey.VALUE_UNKNOWN)
            },
            outcome = when {
                managerPackageCount > 0 -> LSPosedMethodOutcome.WARNING
                packageVisibility == LSPosedPackageVisibility.FULL -> LSPosedMethodOutcome.CLEAN
                else -> LSPosedMethodOutcome.SUPPORT
            },
            detail = "Checks for LSPosed, LSPatch, EdXposed, Xposed installer, TaiChi, VirtualXposed, and common module-manager packages.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_PACKAGE_CATALOG),
        ),
        LSPosedMethod.XPOSED_META_DATA.result(
            summary = when {
                moduleAppCount > 0 -> "$moduleAppCount module(s)"
                packageVisibility == LSPosedPackageVisibility.FULL -> "Clean"
                packageVisibility == LSPosedPackageVisibility.RESTRICTED -> "Restricted"
                else -> "Unknown"
            },
            summaryCopy = when {
                moduleAppCount > 0 -> lsposedPlural(LSPosedCopyKey.MS_MODULE_COUNT, moduleAppCount)
                packageVisibility == LSPosedPackageVisibility.FULL -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
                packageVisibility == LSPosedPackageVisibility.RESTRICTED -> lsposedText(LSPosedCopyKey.VALUE_RESTRICTED)
                else -> lsposedText(LSPosedCopyKey.VALUE_UNKNOWN)
            },
            outcome = when {
                moduleAppCount > 0 -> LSPosedMethodOutcome.WARNING
                packageVisibility == LSPosedPackageVisibility.FULL -> LSPosedMethodOutcome.CLEAN
                else -> LSPosedMethodOutcome.SUPPORT
            },
            detail = "Scans installed app manifest meta-data such as xposedmodule, xposedminversion, and xposedscope.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_XPOSED_META_DATA),
        ),
        LSPosedMethod.STACK_TRACE.result(
            summary = if (stackHitCount > 0) "$stackHitCount matched" else "Clean",
            summaryCopy = if (stackHitCount > 0) {
                lsposedPlural(LSPosedCopyKey.MS_STACK_MATCHED, stackHitCount)
            } else lsposedText(LSPosedCopyKey.VALUE_CLEAN),
            outcome = if (stackHitCount > 0) LSPosedMethodOutcome.DETECTED else LSPosedMethodOutcome.CLEAN,
            detail = "Analyzes current-thread and synthetic throwable stacks for XposedBridge, LSPosedBridge, LSPHooker_, and related hook callback tokens.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_STACK_TRACE),
        ),
        LSPosedMethod.HOOK_CALLBACKS.result(
            summary = probeSummary(hookCallbackResult.signals),
            summaryCopy = probeSummaryCopy(hookCallbackResult.signals),
            outcome = probeOutcome(hookCallbackResult.signals, available = true),
            detail = "Checks whether the default uncaught-exception handler class points back to Xposed or LSPosed runtime code.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_HOOK_CALLBACKS),
        ),
        LSPosedMethod.BINDER_BRIDGE.result(
            summary = if (binderHitCount > 0) "$binderHitCount hit(s)" else "Clean",
            summaryCopy = if (binderHitCount > 0) {
                lsposedPlural(LSPosedCopyKey.MS_HIT, binderHitCount)
            } else lsposedText(LSPosedCopyKey.VALUE_CLEAN),
            outcome = if (binderHitCount > 0) LSPosedMethodOutcome.DETECTED else LSPosedMethodOutcome.CLEAN,
            detail = "Probes activity and serial Binder services for LSPosed bridge transaction behavior and descriptors.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_BINDER_BRIDGE),
        ),
        LSPosedMethod.SYSTEM_SERVER_OUTPUT.result(
            summary = serverObservation.summary,
            summaryCopy = serverObservation.summaryCopy(),
            outcome = serverObservation.outcome,
            detail = serverObservation.detail,
            detailCopy = serverObservation.detailCopy(),
        ),
        LSPosedMethod.BINDER_TIMING.result(
            summary = timingObservation.summary,
            summaryCopy = timingObservation.summaryCopy(),
            outcome = timingObservation.outcome,
            detail = timingObservation.detail,
            detailCopy = timingObservation.detailCopy(),
        ),
        zygotePermissionMethod(zygotePermissionResult),
        LSPosedMethod.RUNTIME_ARTIFACTS.result(
            summary = runtimeProbeSummary(runtimeArtifactResult),
            summaryCopy = runtimeProbeSummaryCopy(runtimeArtifactResult),
            outcome = probeOutcome(runtimeArtifactResult.signals, runtimeArtifactResult.available),
            detail = runtimeArtifactResult.failureReason
                ?: "Scans /proc/self/net/unix, /proc/self/fd, and environment variables for LSPosed/Xposed runtime residue that leaks into the current app process.",
            detailCopy = runtimeArtifactResult.failureCopy
                ?: lsposedText(LSPosedCopyKey.MD_RUNTIME_ARTIFACTS),
        ),
        LSPosedMethod.LOGCAT_LEAKS.result(
            summary = runtimeProbeSummary(logcatResult),
            summaryCopy = runtimeProbeSummaryCopy(logcatResult),
            outcome = probeOutcome(logcatResult.signals, logcatResult.available),
            detail = logcatResult.failureReason
                ?: "Samples recent logcat buffers for LSPosed tags, control messages, bridge traces, and org.lsposed.daemon process leakage without requesting extra permissions.",
            detailCopy = logcatResult.failureCopy
                ?: lsposedText(LSPosedCopyKey.MD_LOGCAT_LEAKS),
        ),
        LSPosedMethod.DIRTY_SEPOLICY.result(
            summary = dirtyPolicyResult.summary,
            summaryCopy = dirtyPolicyResult.summaryCopy(),
            outcome = dirtyPolicyResult.outcome,
            detail = dirtyPolicyResult.detail,
            detailCopy = dirtyPolicyResult.detailCopy,
        ),
        startupIo.method(),
        LSPosedMethod.NATIVE_MAPS.result(
            summary = when {
                nativeSnapshot.mapsHitCount > 0 -> "${nativeSnapshot.mapsHitCount} hit(s)"
                nativeSnapshot.mapsAvailable -> "Clean"
                else -> "Unavailable"
            },
            summaryCopy = when {
                nativeSnapshot.mapsHitCount > 0 -> lsposedPlural(LSPosedCopyKey.MS_HIT, nativeSnapshot.mapsHitCount)
                nativeSnapshot.mapsAvailable -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
                else -> lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
            },
            outcome = when {
                nativeSnapshot.mapsHitCount > 0 -> LSPosedMethodOutcome.DETECTED
                nativeSnapshot.mapsAvailable -> LSPosedMethodOutcome.CLEAN
                else -> LSPosedMethodOutcome.SUPPORT
            },
            detail = "Scans /proc/self/maps for LSPosed, XposedBridge, libXposed, LSPlant, EdXposed, and LSPatch runtime mappings.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_NATIVE_MAPS),
        ),
        LSPosedMethod.NATIVE_HEAP.result(
            summary = when {
                nativeSnapshot.earlyHeap.hitCount > 0 ->
                    "Early ${nativeSnapshot.earlyHeap.hitCount} / Runtime ${nativeSnapshot.heapHitCount}"
                nativeSnapshot.heapHitCount > 0 ->
                    (if (nativeSnapshot.hasCompleteEarlyHeapCoverage()) "Early clean; "
                    else "Early limited; ") +
                            "Runtime ${nativeSnapshot.heapHitCount} diagnostic hit(s)"
                nativeSnapshot.hasCompleteEarlyHeapCoverage() -> "No early hits"
                else -> "Early coverage limited"
            },
            summaryCopy = when {
                nativeSnapshot.earlyHeap.hitCount > 0 -> lsposedText(
                    LSPosedCopyKey.MS_EARLY_RUNTIME,
                    lsposedLiteral(nativeSnapshot.earlyHeap.hitCount.toString()),
                    lsposedLiteral(nativeSnapshot.heapHitCount.toString()),
                )
                nativeSnapshot.heapHitCount > 0 -> lsposedPlural(
                    if (nativeSnapshot.hasCompleteEarlyHeapCoverage()) LSPosedCopyKey.MS_EARLY_CLEAN_DIAG
                    else LSPosedCopyKey.MS_EARLY_LIMITED_DIAG,
                    nativeSnapshot.heapHitCount,
                )
                nativeSnapshot.hasCompleteEarlyHeapCoverage() ->
                    lsposedText(LSPosedCopyKey.MS_NO_EARLY_HITS)
                else -> lsposedText(LSPosedCopyKey.MS_EARLY_LIMITED)
            },
            outcome = when {
                heapAssessment.heapSeverity == LSPosedSignalSeverity.DANGER -> LSPosedMethodOutcome.DETECTED
                heapAssessment.heapSeverity == LSPosedSignalSeverity.WARNING -> LSPosedMethodOutcome.WARNING
                nativeSnapshot.hasCompleteEarlyHeapCoverage() -> LSPosedMethodOutcome.CLEAN
                else -> LSPosedMethodOutcome.SUPPORT
            },
            detail = "Only Early Heap generates a detection signal; Runtime Heap " +
                "(${nativeSnapshot.heapPhase}) is diagnostic-only and does not affect severity. " +
                "${heapAssessment.classification.label}: ${heapAssessment.reasoning}",
            detailCopy = lsposedText(
                LSPosedCopyKey.MD_NATIVE_HEAP,
                lsposedLiteral(nativeSnapshot.heapPhase),
                heapAssessment.classification.copyLabel(),
                heapAssessment.reasoningCopy ?: lsposedLiteral(heapAssessment.reasoning),
            ),
        ),
        LSPosedMethod.ART_CLASSLOADERS.result(
            summary = when {
                !nativeSnapshot.available || !nativeSnapshot.artClassLoaderAvailable -> "Unavailable"
                loaderCensus.censusGapCount > 0 ->
                    "${nativeSnapshot.artClassLoaderCount} (${loaderCensus.censusGapCount} count gap)"
                else -> "${nativeSnapshot.artClassLoaderCount} observed"
            },
            summaryCopy = when {
                !nativeSnapshot.available || !nativeSnapshot.artClassLoaderAvailable ->
                    lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
                loaderCensus.censusGapCount > 0 -> lsposedText(
                    LSPosedCopyKey.MS_ART_GAP,
                    lsposedLiteral(nativeSnapshot.artClassLoaderCount.toString()),
                    lsposedLiteral(loaderCensus.censusGapCount.toString()),
                )
                else -> lsposedText(
                    LSPosedCopyKey.MS_ART_OBSERVED,
                    lsposedLiteral(nativeSnapshot.artClassLoaderCount.toString()),
                )
            },
            outcome = when {
                !nativeSnapshot.available || !nativeSnapshot.artClassLoaderAvailable -> LSPosedMethodOutcome.SUPPORT
                signals.any {
                    it.probe == LSPosedProbe.ART_CLASSLOADER &&
                        it.severity == LSPosedSignalSeverity.DANGER
                } -> LSPosedMethodOutcome.DETECTED
                signals.any { it.probe == LSPosedProbe.ART_CLASSLOADER } -> LSPosedMethodOutcome.WARNING
                loaderCensus.censusGapCount > 0 -> LSPosedMethodOutcome.INFO
                else -> LSPosedMethodOutcome.CLEAN
            },
            detail = "Compares ART ClassLinker entries with JVM parent chains. " +
                "Their count difference is heuristic and not a confirmed number of hidden loaders.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_ART_CLASSLOADERS),
        ),
        LSPosedMethod.NATIVE_LIBRARY.result(
            summary = if (nativeSnapshot.available) "Loaded" else "Unavailable",
            summaryCopy = lsposedText(
                if (nativeSnapshot.available) LSPosedCopyKey.VALUE_LOADED
                else LSPosedCopyKey.VALUE_UNAVAILABLE,
            ),
            outcome = if (nativeSnapshot.available) LSPosedMethodOutcome.CLEAN else LSPosedMethodOutcome.SUPPORT,
            detail = "JNI-backed maps and heap probes for LSPosed-specific runtime evidence.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_NATIVE_LIBRARY),
        ),
        LSPosedMethodResult(
            method = LSPosedMethod.PACKAGE_MANAGER_PROBE,
            summary = packageManagerSummary(packageManagerObservation),
            outcome = when {
                packageManagerObservation.anomalous -> LSPosedMethodOutcome.WARNING
                packageManagerObservation.state == LSPosedPackageManagerState.CLEAN_REJECTED ->
                    LSPosedMethodOutcome.CLEAN

                else -> LSPosedMethodOutcome.SUPPORT
            },
            detail = packageManagerDetail(packageManagerObservation),
        ),
        LSPosedMethod.SIGNAL_SUMMARY.result(
            summary = when {
                signals.any { it.severity == LSPosedSignalSeverity.DANGER } ->
                    "${signals.count { it.severity == LSPosedSignalSeverity.DANGER }} strong"
                signals.any { it.severity == LSPosedSignalSeverity.WARNING } ->
                    "${signals.count { it.severity == LSPosedSignalSeverity.WARNING }} weak"
                reduced -> "Partial"
                else -> "Clean"
            },
            summaryCopy = when {
                signals.any { it.severity == LSPosedSignalSeverity.DANGER } -> lsposedPlural(
                    LSPosedCopyKey.MS_STRONG,
                    signals.count { it.severity == LSPosedSignalSeverity.DANGER },
                )
                signals.any { it.severity == LSPosedSignalSeverity.WARNING } -> lsposedPlural(
                    LSPosedCopyKey.MS_WEAK,
                    signals.count { it.severity == LSPosedSignalSeverity.WARNING },
                )
                reduced -> lsposedText(LSPosedCopyKey.VALUE_PARTIAL)
                else -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
            },
            outcome = when {
                signals.any { it.severity == LSPosedSignalSeverity.DANGER } -> LSPosedMethodOutcome.DETECTED
                signals.any { it.severity == LSPosedSignalSeverity.WARNING } -> LSPosedMethodOutcome.WARNING
                reduced -> LSPosedMethodOutcome.SUPPORT
                else -> LSPosedMethodOutcome.CLEAN
            },
            detail = "Runtime classes, stacks, Binder replies and native mappings are distinct from indirect package and cold-start observations.",
            detailCopy = lsposedText(LSPosedCopyKey.MD_SIGNAL_SUMMARY),
        ),
    )
}
