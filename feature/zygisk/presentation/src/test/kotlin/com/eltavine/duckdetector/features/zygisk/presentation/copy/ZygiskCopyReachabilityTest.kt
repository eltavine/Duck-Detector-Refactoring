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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.StartupProcfsTiming
import com.eltavine.duckdetector.features.zygisk.domain.ProviderContext
import com.eltavine.duckdetector.features.zygisk.domain.ProviderFamily
import com.eltavine.duckdetector.features.zygisk.domain.ProviderPolicyFailure
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceVerdict
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapSignalMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskNativeTraceKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReferenceKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskCopyReachabilityTest {
    private val keys = mutableSetOf<ZygiskCopyKey>()

    private fun collect(text: UiText) {
        collectKeys(text, keys)
    }

    private fun collect(copy: com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskCardCopy) {
        keys += copy.allKeys()
    }

    private fun collect(report: ZygiskReport) {
        collect(ZygiskCardCopyMapper().map(report))
    }

    @Test
    fun `every key is reachable through production copy paths`() {
        val provider = ZygiskProviderCopyMapper()
        val startup = ZygiskStartupCopyMapper()
        val configs = listOf(
            ZygiskProviderObservation(),
            ZygiskProviderObservation(
                requested = true,
                bridgePrefix = false,
                unshareLock = ProviderRuleState.DENIED,
                zygiskSocket = ProviderRuleState.DENIED,
            ),
            ZygiskProviderObservation(
                requested = true,
                bridgePrefix = true,
                unshareLock = ProviderRuleState.ALLOWED,
                zygiskSocket = ProviderRuleState.DENIED,
            ),
            ZygiskProviderObservation(
                requested = true,
                bridgePrefix = true,
                unshareLock = ProviderRuleState.ALLOWED,
                zygiskSocket = ProviderRuleState.DENIED,
                policyError = "raw policy error",
            ),
            ZygiskProviderObservation(
                requested = true,
                bridgePrefix = true,
                unshareLock = ProviderRuleState.ALLOWED,
                zygiskSocket = ProviderRuleState.ALLOWED,
            ),
            ZygiskProviderObservation(
                requested = true,
                bridgePrefix = null,
                unshareLock = ProviderRuleState.UNAVAILABLE,
                zygiskSocket = ProviderRuleState.UNAVAILABLE,
            ),
        )
        configs.forEach { config ->
            collect(provider.summary(config))
            provider.detailLines(config).forEach(::collect)
        }
        ProviderRuleState.entries.forEach { collect(ruleValueText(it)) }
        collect(ruleValueText(null))
        collect(flagText(true))
        collect(flagText(false))
        ProviderPolicyFailure.entries.forEach { failure ->
            val observation = ZygiskProviderObservation(
                requested = true,
                bridgePrefix = false,
                policyFailure = failure,
                policyError = "raw policy error",
            )
            provider.detailLines(observation).forEach(::collect)
        }
        ProviderFamily.entries.forEach { collect(providerFamilyText(it)) }
        ProviderContext.entries.forEach { collect(missingHintReason(it)) }
        ZygiskMethod.entries.forEach { collect(methodLabelText(it)) }
        ZygiskMethodSummaryKey.entries.forEach { collect(methodSummaryText(it)) }
        ZygiskSignalGroup.entries.forEach { collect(signalGroupLabel(it)) }
        ZygiskAtexitState.entries.forEach { collect(atexitStateText(it)) }
        ZygiskPthreadKeyState.entries.forEach { collect(pthreadStateText(it)) }
        ZygiskSimdStackState.entries.forEach { collect(simdStateText(it)) }

        val startupCases = listOf(
            StartupIoState.UNSUPPORTED to ZygiskProviderObservation(),
            StartupIoState.UNAVAILABLE to ZygiskProviderObservation(),
            StartupIoState.UNCALIBRATED to ZygiskProviderObservation(),
            StartupIoState.INCONCLUSIVE to ZygiskProviderObservation(),
            StartupIoState.NO_MATCH to ZygiskProviderObservation(),
            StartupIoState.NAME_RESPONSE to ZygiskProviderObservation(
                requested = true, bridgePrefix = true, unshareLock = ProviderRuleState.DENIED,
                zygiskSocket = ProviderRuleState.DENIED,
            ),
            StartupIoState.NAME_RESPONSE to configs[0],
            StartupIoState.NAME_RESPONSE to configs[1],
            StartupIoState.NAME_RESPONSE to configs[4],
            StartupIoState.NAME_RESPONSE to ZygiskProviderObservation(requested = true, bridgePrefix = true, unshareLock = ProviderRuleState.CONFLICT),
            StartupIoState.SHORT_WRITES to ZygiskProviderObservation(requested = true, bridgePrefix = false, unshareLock = ProviderRuleState.ALLOWED, zygiskSocket = ProviderRuleState.DENIED),
            StartupIoState.SHORT_WRITES to ZygiskProviderObservation(requested = true, bridgePrefix = false, unshareLock = ProviderRuleState.DENIED, zygiskSocket = ProviderRuleState.DENIED),
        )
        startupCases.forEach { (state, config) ->
            val io = testStartupIo(state)
            collect(startup.summary(io, null))
            ProviderFamily.entries.forEach { collect(startup.summary(io, it)) }
            startup.detailLines(io, state, config).forEach(::collect)
        }
        val unavailable = ZygiskStartupIo(emptyList(), error = "raw startup error")
        startup.detailLines(unavailable, StartupIoState.UNAVAILABLE, ZygiskProviderObservation()).forEach(::collect)

        SystemPtraceVerdict.entries.forEach { verdict ->
            ZygiskSystemPtraceCopyMapper().map(testPtrace(verdict)).forEach { row ->
                collect(row.label); collect(row.value); row.detail.forEach(::collect)
            }
        }

        ZygiskNativeTraceKind.entries.filter { it != ZygiskNativeTraceKind.UNKNOWN }.forEach { kind ->
            val severity = if (kind.ordinal % 2 == 0) ZygiskSignalSeverity.DANGER else ZygiskSignalSeverity.WARNING
            val report = testReport(signals = listOf(testSignal(semantic = ZygiskSignalSemantic.NativeTrace(kind), severity = severity)))
            collect(report)
        }
        collect(testReport())
        collect(testReport(nativeStrongHitCount = 1))
        collect(testReport(nativeStrongHitCount = 2))
        collect(testReport(heuristicHitCount = 2))
        collect(testReport(heuristicHitCount = 1))
        collect(testReport(heuristicHitCount = 1, startup = testStartupIo(StartupIoState.NAME_RESPONSE)))
        collect(testReport(fdTrapDetected = true))
        collect(testReport(tracerPid = -1))
        collect(testReport(nativeAvailable = false))
        collect(testReport(simd = ZygiskSimdStackObservation(state = ZygiskSimdStackState.COLLECTED, descriptors = 1)))
        collect(testReport(atexit = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED, anchoredGaps = 1)))
        collect(testReport(pthread = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED, staleUnmappedDestructors = 1)))
        collect(testReport(ptrace = testPtrace(SystemPtraceVerdict.TRACED)))
        collect(testReport(ptrace = testPtrace(SystemPtraceVerdict.UNTRACED), references = ZygiskReport.defaultReferences(), referenceKinds = ZygiskReferenceKind.entries))
        collect(testReport(startup = testStartupIo(StartupIoState.NO_MATCH), provider = configs[2]))
        collect(testReport(startup = testStartupIo(StartupIoState.INCONCLUSIVE)))
        collect(testReport(startup = testStartupIo(StartupIoState.UNCALIBRATED)))
        collect(testReport(startup = testStartupIo(StartupIoState.UNAVAILABLE)))
        collect(testReport(startup = testStartupIo(StartupIoState.SHORT_WRITES), provider = configs[3]))
        collect(testReport(provider = configs[2]))
        collect(testReport(provider = configs[5]))
        collect(testReport(provider = configs[4], startup = testStartupIo(StartupIoState.NAME_RESPONSE)))
        ZygiskReport.loading().let(::collect)
        collect(testReport(stage = ZygiskStage.FAILED, errorMessage = null))
        ZygiskReport.failed("raw failure detail").let(::collect)

        val rawSignalReport = testReport(
            signals = listOf(
                testSignal(detail = "", direct = true, group = ZygiskSignalGroup.RUNTIME, severity = ZygiskSignalSeverity.DANGER),
                testSignal(semantic = ZygiskSignalSemantic.Raw),
            ),
        )
        collect(rawSignalReport)
        ZygiskFdTrapSignalMethod.entries.forEach { method ->
            collect(testReport(signals = listOf(testSignal(semantic = ZygiskSignalSemantic.FdTrap(method), severity = ZygiskSignalSeverity.DANGER))))
        }
        ZygiskFdTrapDetailKind.entries.forEach { kind ->
            val semantic = ZygiskSignalSemantic.FdTrap(
                method = ZygiskFdTrapSignalMethod.EBADF,
                detailKind = kind,
                detailParameter = "raw parameter",
            )
            collect(testReport(signals = listOf(testSignal(semantic = semantic, detail = "raw signal detail", severity = ZygiskSignalSeverity.DANGER))))
        }
        collect(testReport(signals = listOf(testSignal(semantic = ZygiskSignalSemantic.SimdResidue, severity = ZygiskSignalSeverity.WARNING))))
        ProviderFamily.entries.forEach { family ->
            collect(testReport(signals = listOf(testSignal(semantic = ZygiskSignalSemantic.StartupIo(StartupIoState.NAME_RESPONSE, family), severity = ZygiskSignalSeverity.WARNING))))
        }
        collect(testReport(signals = listOf(testSignal(semantic = ZygiskSignalSemantic.NativeTrace(ZygiskNativeTraceKind.UNKNOWN)))))
        val ptraceAndSignals = testReport(
            ptrace = testPtrace(SystemPtraceVerdict.TRACED),
            signals = listOf(testSignal(semantic = ZygiskSignalSemantic.NativeTrace(ZygiskNativeTraceKind.TRACER_PID), severity = ZygiskSignalSeverity.DANGER)),
        )
        collect(ptraceAndSignals)

        val methods = mutableListOf<com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult>()
        ZygiskMethod.entries.forEachIndexed { index, method ->
            val semantic: ZygiskMethodSemantic = when (index % 4) {
                0 -> ZygiskMethodSemantic.FdTrap(ZygiskMethodSummaryKey.FD_CLOSED_DURING_SPECIALIZATION, null)
                1 -> ZygiskMethodSemantic.NativeSnapshot(ZygiskMethodSummaryKey.CLEAN)
                2 -> ZygiskMethodSemantic.AtexitHandlers(ZygiskMethodSummaryKey.RESIDUE_OBSERVED, ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED, entries = 2, anchoredGaps = 1))
                else -> ZygiskMethodSemantic.ProviderConfiguration(configs[2])
            }
            methods += testMethod(method, semantic, ZygiskMethodOutcome.entries[index % ZygiskMethodOutcome.entries.size])
        }
        methods += testMethod(ZygiskMethod.CROSS_PROCESS_FD_TRAP, ZygiskMethodSemantic.Raw, summary = "raw method summary", detail = "raw method detail")
        methods += testMethod(ZygiskMethod.CROSS_PROCESS_FD_TRAP, ZygiskMethodSemantic.FdTrap(ZygiskMethodSummaryKey.FD_SKIPPED, "raw fd detail"))
        ZygiskFdTrapDetailKind.entries.forEach { kind ->
            methods += testMethod(
                ZygiskMethod.CROSS_PROCESS_FD_TRAP,
                ZygiskMethodSemantic.FdTrap(ZygiskMethodSummaryKey.FD_SERVICE_TIMEOUT, "raw fd detail", kind, "raw parameter"),
            )
        }
        methods += testMethod(ZygiskMethod.NATIVE_SNAPSHOT, ZygiskMethodSemantic.NativeSnapshot(ZygiskMethodSummaryKey.SIGNALS_CAPTURED))
        methods += testMethod(ZygiskMethod.LINKER_AND_NAMESPACE, ZygiskMethodSemantic.LinkerNamespace(ZygiskMethodSummaryKey.BYPASSED))
        methods += testMethod(ZygiskMethod.MAPS_AND_SMAPS, ZygiskMethodSemantic.MapsSmaps(ZygiskMethodSummaryKey.ANOMALIES))
        methods += testMethod(ZygiskMethod.THREADS_AND_FDS, ZygiskMethodSemantic.ThreadsFds(ZygiskMethodSummaryKey.PARTIAL_COVERAGE))
        methods += testMethod(ZygiskMethod.PTHREAD_KEY_DESTRUCTORS, ZygiskMethodSemantic.PthreadKeyDestructors(ZygiskMethodSummaryKey.RESIDUE_OBSERVED, ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED, activeKeys = 2, deletedKeys = 1)))
        listOf(ZygiskSolistAccountingState.NOT_EVALUATED, ZygiskSolistAccountingState.EVALUATED, ZygiskSolistAccountingState.PARTIAL, ZygiskSolistAccountingState.UNAVAILABLE).forEachIndexed { index, state ->
            val accounting = ZygiskSolistAccountingSemantic(state, true, true, 1, 2, 3, 4, 5, 6, if (index % 2 == 0) "" else "raw reason")
            methods += testMethod(ZygiskMethod.SOLIST_ATEXIT_HEAP, ZygiskMethodSemantic.SolistAtexitHeap(ZygiskMethodSummaryKey.DRIFT, accounting))
        }
        methods += testMethod(ZygiskMethod.SIMD_STACK_RESIDUE, ZygiskMethodSemantic.SimdStackResidue(ZygiskMethodSummaryKey.DESCRIPTOR_RESIDUE_OBSERVED, ZygiskSimdStackObservation(state = ZygiskSimdStackState.COLLECTED, locators = 1, descriptors = 2)))
        methods += testMethod(ZygiskMethod.PROVIDER_STARTUP_IO, ZygiskMethodSemantic.ProviderStartupIo(StartupIoState.NAME_RESPONSE, ProviderFamily.MAGISK, configs[2], testStartupIo(StartupIoState.NAME_RESPONSE)))
        methods += testMethod(ZygiskMethod.PROVIDER_CONFIGURATION, ZygiskMethodSemantic.ProviderConfiguration(configs[2]))
        val pair = listOf(ProcfsTimingSample.Pair(2, 1, 11, 12), ProcfsTimingSample.Pair(2, 3, 22, 21))
        methods += testMethod(
            ZygiskMethod.STARTUP_PROCFS_TIMING,
            ZygiskMethodSemantic.StartupProcfs(StartupProcfsTiming(pair, pair, pair)),
        )
        val absent = List(2) { ProcfsTimingSample.ReferenceMissing(2) }
        methods += testMethod(
            ZygiskMethod.STARTUP_PROCFS_TIMING,
            ZygiskMethodSemantic.StartupProcfs(StartupProcfsTiming(absent, absent, absent)),
        )
        val reportWithMethods = testReport(methods = methods, references = ZygiskReport.defaultReferences(), referenceKinds = ZygiskReferenceKind.entries)
        collect(reportWithMethods)

        val english = ZygiskEnglishResources.load()
        val missing = ZygiskCopyKey.entries.toSet() - keys
        assertEquals("Copy keys missing a production path: $missing", emptySet<ZygiskCopyKey>(), missing)
        assertTrue(english.render(text(ZygiskCopyKey.TITLE)).isNotEmpty())
    }
}
