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

package com.eltavine.duckdetector.features.lsposed.data.repository

import android.content.Context
import android.os.SystemClock
import com.eltavine.duckdetector.capability.helperprocess.data.IsolatedHelperProbeManager
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.scan.ScanExecutionGate
import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeBridge
import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeTrace
import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeHeapEvidence
import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeHeapSample
import com.eltavine.duckdetector.features.lsposed.data.probes.LegacySystemServerProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LegacyBinderTimingProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.pm.PackageManagerProbePolicy
import com.eltavine.duckdetector.features.lsposed.data.probes.pm.PackageManagerValidationProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedBinderProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedClassLoaderCensusCorrelator
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedBridgeFieldProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedClassProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedClassLoaderProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedDirtyPolicyProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedHookCallbackProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedLogcatProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedPackageProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedRuntimeArtifactProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedStackProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedZygotePermissionProbe
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValidityCarrierManager
import com.eltavine.duckdetector.features.lsposed.data.startup.StartupIoProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidence
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapAssessment
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidenceEvaluator
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException

class LSPosedRepository(
    context: Context,
    private val nativeBridge: LSPosedNativeBridge = LSPosedNativeBridge(),
    private val classProbe: LSPosedClassProbe = LSPosedClassProbe(),
    private val classLoaderProbe: LSPosedClassLoaderProbe = LSPosedClassLoaderProbe(),
    private val bridgeFieldProbe: LSPosedBridgeFieldProbe = LSPosedBridgeFieldProbe(),
    private val packageProbe: LSPosedPackageProbe = LSPosedPackageProbe(),
    private val stackProbe: LSPosedStackProbe = LSPosedStackProbe(),
    private val hookCallbackProbe: LSPosedHookCallbackProbe = LSPosedHookCallbackProbe(),
    private val binderProbe: LSPosedBinderProbe = LSPosedBinderProbe(),
    private val zygotePermissionProbe: LSPosedZygotePermissionProbe = LSPosedZygotePermissionProbe(),
    private val runtimeArtifactProbe: LSPosedRuntimeArtifactProbe = LSPosedRuntimeArtifactProbe(),
    private val logcatProbe: LSPosedLogcatProbe = LSPosedLogcatProbe(),
    private val dirtyPolicyProbe: LSPosedDirtyPolicyProbe = LSPosedDirtyPolicyProbe(),
    private val isolatedProbeManager: IsolatedHelperProbeManager = IsolatedHelperProbeManager(context.applicationContext),
    private val packageManagerProbe: PackageManagerValidationProbe =
        PackageManagerValidationProbe(context.applicationContext),
) : DetectorScanner<LSPosedReport> {

    private val appContext = context.applicationContext
    private val dirtyPolicyCarrierManager =
        SelinuxContextValidityCarrierManager(appContext)

    override suspend fun scan(): LSPosedReport = withContext(Dispatchers.IO) {
        runCatching { scanInternal() }
            .getOrElse { throwable ->
                if (throwable is CancellationException) throw throwable
                LSPosedReport.failed(throwable.message ?: "LSPosed scan failed.")
            }
    }

    private suspend fun scanInternal(): LSPosedReport {
        val scan = ScanEpoch.current(SystemClock::elapsedRealtimeNanos)
        val heapSnapshot = nativeBridge.collectHeapSnapshot()
        val classResult = classProbe.run()
        val bridgeFieldResult = bridgeFieldProbe.run()
        val packageResult = packageProbe.run(appContext)
        val stackResult = stackProbe.run()
        val hookCallbackResult = hookCallbackProbe.run()
        val binderResult = binderProbe.run()
        val serverObservation = LegacySystemServerProbe.run(appContext)
        val timingObservation = ScanExecutionGate.exclusivePhase { LegacyBinderTimingProbe.run() }
        val packageManagerObservation = runCatching { packageManagerProbe.observe() }
            .getOrElse { failure ->
                if (failure is CancellationException) throw failure
                PackageManagerProbePolicy.unavailable(failure.message)
            }
        val zygotePermissionResult = zygotePermissionProbe.run(appContext, isolatedProbeManager.collectProcessGroups())
        val runtimeArtifactResult = runtimeArtifactProbe.run(appContext.packageName)
        val logcatResult = logcatProbe.run()
        val selinuxSnapshot = dirtyPolicyCarrierManager.collectSnapshot(scan)
        val dirtyPolicyResult = dirtyPolicyProbe.run(selinuxSnapshot)
        // Sample JVM loader roots next to ART census to reduce sampling skew.
        val classLoaderResult = classLoaderProbe.run()
        // Maps must retain their original late observation point: the Java
        // probes can legitimately cause new mappings to appear.
        val nativeSnapshot = nativeBridge.mergeSnapshots(
            heapSnapshot, nativeBridge.collectMapsSnapshot(), nativeBridge.collectArtSnapshot()
        )
        val loaderCensus = LSPosedClassLoaderCensusCorrelator.correlate(
            probeResult = classLoaderResult,
            nativeSnapshot = nativeSnapshot,
        )
        val independentSignals = buildList {
            addAll(classResult.signals)
            addAll(bridgeFieldResult.signals)
            addAll(hookCallbackResult.signals)
            addAll(binderResult.signals)
            nativeSnapshot.traces.forEachIndexed { index, trace ->
                if (trace.group == "MAPS") add(nativeSignal(index, trace))
            }
        }
        val heapAssessment = LSPosedHeapEvidenceEvaluator.evaluate(
            early = nativeSnapshot.earlyHeap.toDomain(),
            runtime = nativeSnapshot.runtimeHeap.toDomain(),
            independentSignals = independentSignals,
        )
        // Runtime Heap is retained in runtimeHeap for diagnostics, never as
        // an LSPosed detection signal. Host Maps retain their original severity.
        val nativeSignals = nativeSnapshot.traces.mapIndexedNotNull { index, trace ->
            if (trace.group == "MAPS") nativeSignal(index, trace) else null
        }
        val earlyHeap = nativeSnapshot.earlyHeap.toDomain()
        val earlySignal = buildEarlyHeapSignal(earlyHeap, heapAssessment)
        val dirtyPolicySignals = dirtyPolicyResult.signals
        val startupIo = StartupIoProbe(appContext).collect()

        val signals = buildList {
            addAll(classResult.signals)
            addAll(classLoaderResult.signals)
            addAll(bridgeFieldResult.signals)
            addAll(packageResult.signals)
            addAll(stackResult.signals)
            addAll(hookCallbackResult.signals)
            addAll(binderResult.signals)
            addAll(serverObservation.signals)
            addAll(packageManagerSignal(packageManagerObservation))
            addAll(timingObservation.signals)
            addAll(zygotePermissionResult.signals)
            addAll(runtimeArtifactResult.signals)
            addAll(logcatResult.signals)
            addAll(dirtyPolicySignals)
            startupIo.signal()?.let(::add)
            addAll(nativeSignals)
            if (earlySignal != null) add(earlySignal)
            nativeSnapshot.traces.forEachIndexed { index, trace ->
                if (trace.group == "ART") add(nativeSignal(index, trace))
            }
        }

        return LSPosedReport(
            stage = LSPosedStage.READY,
            nativeAvailable = nativeSnapshot.available,
            nativeMapsAvailable = nativeSnapshot.mapsAvailable,
            nativeHeapAvailable = nativeSnapshot.heapAvailable,
            zygotePermissionAvailable = zygotePermissionResult.available,
            runtimeArtifactAvailable = runtimeArtifactResult.available,
            logcatAvailable = logcatResult.available,
            dirtyPolicyAvailable = dirtyPolicyResult.available,
            startupIo = startupIo,
            packageManagerObservation = packageManagerObservation,
            legacyServerCoverageLimited = serverObservation.coverageLimited,
            legacyTimingCoverageLimited = timingObservation.coverageLimited,
            lsposedPolicyRuleExposed = dirtyPolicyResult.lsposedFileReadAllowed == true &&
                dirtyPolicyResult.lsposedFileReadTrusted,
            packageVisibility = packageResult.packageVisibility,
            signals = signals,
            methods = buildMethods(
                classHitCount = classResult.hitCount,
                classLoaderResult = classLoaderResult,
                bridgeFieldResult = bridgeFieldResult,
                managerPackageCount = packageResult.managerPackageCount,
                moduleAppCount = packageResult.moduleAppCount,
                packageVisibility = packageResult.packageVisibility,
                stackHitCount = stackResult.hitCount,
                hookCallbackResult = hookCallbackResult,
                binderHitCount = binderResult.hitCount,
                serverObservation = serverObservation,
                timingObservation = timingObservation,
                zygotePermissionResult = zygotePermissionResult,
                runtimeArtifactResult = runtimeArtifactResult,
                logcatResult = logcatResult,
                dirtyPolicyResult = dirtyPolicyResult,
                startupIo = startupIo,
                nativeSnapshot = nativeSnapshot,
                heapAssessment = heapAssessment,
                loaderCensus = loaderCensus,
                signals = signals,
                packageManagerObservation = packageManagerObservation,
            ),
            managerPackageCount = packageResult.managerPackageCount,
            moduleAppCount = packageResult.moduleAppCount,
            classHitCount = classResult.hitCount,
            classLoaderHitCount = classLoaderResult.hitCount,
            bridgeFieldHitCount = bridgeFieldResult.hitCount,
            stackHitCount = stackResult.hitCount,
            callbackHitCount = hookCallbackResult.hitCount,
            binderHitCount = binderResult.hitCount,
            runtimeArtifactHitCount = runtimeArtifactResult.hitCount,
            logcatHitCount = logcatResult.hitCount,
            nativeMapsHitCount = nativeSnapshot.mapsHitCount,
            nativeHeapHitCount = nativeSnapshot.heapHitCount,
            nativeHeapScannedRegions = nativeSnapshot.heapScannedRegions,
            earlyHeap = nativeSnapshot.earlyHeap.toDomain(),
            runtimeHeap = nativeSnapshot.runtimeHeap.toDomain(),
            heapAssessment = heapAssessment,
            nativeArtClassLoaderAvailable = nativeSnapshot.available && nativeSnapshot.artClassLoaderAvailable,
            nativeArtClassLoaderCount = nativeSnapshot.artClassLoaderCount,
            nativeArtClassLoaderHitCount = nativeSnapshot.artClassLoaderHitCount,
            classLoaderCensus = loaderCensus,
        )
    }

    private fun nativeSignal(
        index: Int,
        trace: LSPosedNativeTrace,
    ): LSPosedSignal {
        return LSPosedSignal(
            id = "native_${trace.group.lowercase()}_$index",
            probe = if (trace.group == "ART") LSPosedProbe.ART_CLASSLOADER else LSPosedProbe.NATIVE_TRACE,
            label = trace.label,
            value = if (trace.group == "ART") "ART registry" else "Mapped",
            group = LSPosedSignalGroup.NATIVE,
            severity = if (trace.severity == "DANGER") LSPosedSignalSeverity.DANGER
            else LSPosedSignalSeverity.WARNING,
            detail = "${trace.group}\n${trace.detail}",
            detailMonospace = true,
        ).localized(
            label = nativeTraceLabelCopy(trace.label),
            value = lsposedText(
                if (trace.group == "ART") LSPosedCopyKey.SV_ART_REGISTRY else LSPosedCopyKey.SV_MAPPED,
            ),
        )
    }

    private fun LSPosedNativeHeapEvidence.toDomain() = LSPosedHeapEvidence(
        keyword = keyword,
        identifier = identifier,
        region = region,
        phase = phase,
        sample = sample,
        regionOffset = regionOffset,
        startupArgumentLike = startupArgumentLike,
        surroundingToken = surroundingToken,
    )

    private fun LSPosedNativeHeapSample.toDomain() = LSPosedHeapSample(
        phase = phase,
        captured = captured,
        available = available,
        hitCount = hitCount,
        scannedRegions = scannedRegions,
        matches = matches.map { it.toDomain() },
        mappedBytes = mappedBytes,
        residentBytes = residentBytes,
        readBytes = readBytes,
        budgetExhausted = budgetExhausted,
        coverageComplete = coverageComplete,
        coverageKnown = coverageKnown,
    )
}

internal fun buildEarlyHeapSignal(
    early: LSPosedHeapSample,
    assessment: LSPosedHeapAssessment,
): LSPosedSignal? {
    if (!early.captured || early.hitCount == 0) return null
    return LSPosedSignal(
        id = "native_heap_early",
        probe = LSPosedProbe.NATIVE_TRACE,
        label = "Early heap residual",
        value = early.matches.firstNotNullOfOrNull { it.identifier }
            ?: early.matches.firstOrNull()?.keyword?.let { "$it (keyword only)" }
            ?: "Residual",
        group = LSPosedSignalGroup.NATIVE,
        severity = assessment.heapSeverity ?: LSPosedSignalSeverity.WARNING,
        detail = buildString {
            append("EARLY HEAP: ")
            append(early.hitCount)
            append(" region(s) matched, ")
            append(early.scannedRegions)
            append(" sampled")
            for (match in early.matches) {
                appendLine()
                append(match.describeMatch())
            }
            appendLine()
            append("Assessment: ")
            append(assessment.classification.label)
            append(". ")
            append(assessment.reasoning)
        },
        detailMonospace = true,
        heapEvidence = early.matches.firstOrNull(),
    ).localized(LSPosedCopyKey.SL_EARLY_HEAP)
}

private fun LSPosedHeapEvidence.describeMatch(): String = buildString {
    if (identifier != null) {
        append("完整候选标识: ")
        append(identifier)
    } else {
        append("仅命中关键词: ")
        append(keyword)
        append("（没有提取出完整包名或类名）")
    }
    appendLine()
    if (surroundingToken != null) {
        append("Contiguous token (diagnostic only): ")
        append(surroundingToken)
        appendLine()
    }
    append("匹配关键词: ")
    append(keyword)
    appendLine()
    append("内存区域: ")
    append(region)
    appendLine()
    append("阶段: ")
    append(phase)
    append("; 采样: ")
    append(sample)
    append("; 区域偏移: ")
    append(regionOffset)
    if (startupArgumentLike) append("; 参数形式相似（来源未证实）")
}
