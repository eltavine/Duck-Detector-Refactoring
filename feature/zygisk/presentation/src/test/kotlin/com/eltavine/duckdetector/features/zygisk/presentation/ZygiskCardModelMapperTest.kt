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

package com.eltavine.duckdetector.features.zygisk.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.zygisk.domain.StartupPair
import com.eltavine.duckdetector.features.zygisk.domain.StartupReading
import com.eltavine.duckdetector.features.zygisk.domain.StartupReference
import com.eltavine.duckdetector.features.zygisk.domain.WriteControl
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskRowIcon
import org.junit.Assert.assertEquals
import org.junit.Test

class ZygiskCardModelMapperTest {

    private val mapper = ZygiskCardModelMapper()

    @Test
    fun `fd trap positive maps to danger`() {
        val model = mapper.map(report(fdTrapDetected = true))
        assertEquals(DetectorStatus.danger(), model.status)
    }

    @Test
    fun `one direct native signal maps to danger`() {
        val model = mapper.map(report(nativeStrongHitCount = 1))
        assertEquals(DetectorStatus.danger(), model.status)
    }

    @Test
    fun `NeoZygisk TMP_PATH marker renders as danger signal`() {
        val model = mapper.map(
            report(
                nativeStrongHitCount = 1,
                signals = listOf(
                    ZygiskSignal(
                        id = "zygisk_trace_0",
                        label = "NeoZygisk environment marker",
                        value = "Danger",
                        group = ZygiskSignalGroup.RUNTIME,
                        severity = ZygiskSignalSeverity.DANGER,
                        detail = "Environment contains NeoZygisk marker: TMP_PATH=/data/adb/neozygisk.",
                        direct = true,
                        detailMonospace = true,
                    ),
                ),
            ),
        )

        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals("NeoZygisk environment marker", model.signalRows.single().label)
        assertEquals(DetectorStatus.danger(), model.signalRows.single().status)
        assertEquals(true, model.signalRows.single().detailMonospace)
    }

    @Test
    fun `one heuristic signal maps to warning`() {
        val model = mapper.map(report(heuristicHitCount = 1))
        assertEquals(DetectorStatus.warning(), model.status)
    }

    @Test
    fun `two heuristic signals escalate to danger`() {
        val model = mapper.map(report(heuristicHitCount = 2))
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals("2 heuristic families converged", model.verdict)
        assertEquals(
            "Multiple heuristic families surfaced in the current process. Review the individual findings and benign causes; these observations do not establish Zygisk injection.",
            model.summary,
        )
        assertEquals(
            "Multiple heuristic families need review. Their convergence does not establish Zygisk injection.",
            model.impactItems.first().text,
        )
    }

    @Test
    fun `no hits with full coverage maps to all clear`() {
        val model = mapper.map(report())
        assertEquals(DetectorStatus.allClear(), model.status)
    }

    @Test
    fun `unavailable fd trap and native support maps to info`() {
        val model = mapper.map(
            report(
                fdTrapAvailable = false,
                nativeAvailable = false,
            ),
        )
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.status)
    }

    @Test
    fun `signal rows take their icon from their group`() {
        val model = mapper.map(
            report(
                signals = ZygiskSignalGroup.entries.mapIndexed { index, group ->
                    ZygiskSignal(
                        id = "zygisk_trace_$index",
                        label = group.name,
                        value = "Warning",
                        group = group,
                        severity = ZygiskSignalSeverity.WARNING,
                        detail = "detail",
                        direct = false,
                    )
                },
            ),
        )

        assertEquals(
            listOf(
                ZygiskRowIcon.CROSS_PROCESS,
                null,
                ZygiskRowIcon.LINKER,
                ZygiskRowIcon.MEMORY,
                ZygiskRowIcon.MEMORY,
                null,
                null,
            ),
            model.signalRows.map { it.icon },
        )
    }

    @Test
    fun `loading placeholders keep their labels and icons`() {
        val model = mapper.map(ZygiskReport.loading())

        assertEquals(
            listOf(
                "Cross-process FD trap" to ZygiskRowIcon.CROSS_PROCESS,
                "Native snapshot" to null,
                "Linker and namespace" to ZygiskRowIcon.LINKER,
                "Maps and smaps" to ZygiskRowIcon.MEMORY,
                "Threads and FDs" to null,
                "Solist, atexit, heap" to ZygiskRowIcon.MEMORY,
                "Exit-handler table" to ZygiskRowIcon.LINKER,
                "Thread-key table" to ZygiskRowIcon.LINKER,
                "Initial-stack SIMD residue" to ZygiskRowIcon.MEMORY,
                "Startup read I/O self-calibration" to ZygiskRowIcon.CROSS_PROCESS,
                "Startup procfs metadata timing" to ZygiskRowIcon.CROSS_PROCESS,
                "Zygisk startup I/O" to ZygiskRowIcon.CROSS_PROCESS,
                "Zygisk provider configuration" to null,
            ),
            model.methodRows.map { it.label to it.icon },
        )
        assertEquals(
            listOf(
                "Cross-process" to ZygiskRowIcon.CROSS_PROCESS,
                "Runtime" to null,
                "Linker" to ZygiskRowIcon.LINKER,
                "Maps" to ZygiskRowIcon.MEMORY,
                "Heap" to ZygiskRowIcon.MEMORY,
                "Threads" to null,
                "FDs" to null,
            ),
            model.signalRows.map { it.label to it.icon },
        )
    }

    @Test
    fun `configuration alone only gives context and does not promote another weak signal`() {
        val provider = ZygiskProviderObservation(requested = true, bridgePrefix = true)
        val alone = report().copy(provider = provider)
        assertEquals(0, alone.effectiveHeuristicHitCount)
        assertEquals("Configuration only", mapper.map(alone).signalRows.single().value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), mapper.map(alone).status)
        val residue = report(heuristicHitCount = 1).copy(provider = provider)
        assertEquals(1, residue.effectiveHeuristicHitCount)
        assertEquals(DetectorStatus.warning(), mapper.map(residue).status)
        val missing = report().copy(provider = ZygiskProviderObservation(requested = true))
        val card = mapper.map(missing)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), card.status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), card.stateRows.single { it.label == "Heuristic signals" }.status)
    }

    @Test fun `paired writes with or without a configuration hint contribute at most one review`() {
        val panel = listOf(13L, 14L, 14L, 15L).map { WriteControl(it, 100 + 8 * it) }
        val startup = ZygiskStartupIo(
            pairs = listOf(106, 80, 88).map { length ->
                StartupPair(StartupReading(10, 17, 350, 30), StartupReading(12, 16, 310L + length, length))
            },
            reference = StartupReference("example", panel, panel),
        )
        val method = ZygiskMethodResult(
            ZygiskMethod.PROVIDER_STARTUP_IO, "Name-dependent writes", ZygiskMethodOutcome.WARNING, "samples",
        )
        for (configuration in listOf(ZygiskProviderObservation(), ZygiskProviderObservation(true, true))) {
            for (count in 0..1) {
                val result = report(heuristicHitCount = count).copy(
                    provider = configuration, startupIo = startup, methods = listOf(method),
                )
                val model = mapper.map(result)
                assertEquals(1, result.effectiveHeuristicHitCount)
                assertEquals(DetectorStatus.warning(), model.status)
                assertEquals(ZygiskRowIcon.CROSS_PROCESS, model.methodRows.single().icon)
                val exported = model.toDetectorReport().blocks.filterIsInstance<ReportBlock.Rows>()
                    .single { it.title == "Methods" }.rows.single()
                assertEquals(method.summary, exported.value)
                assertEquals(method.detail, exported.detail)
            }
        }
        assertEquals(DetectorStatus.danger(), mapper.map(report(fdTrapDetected = true).copy(startupIo = startup)).status)
    }

    @Test fun `residual configuration with measured controls stays informational in the export`() {
        val controls = listOf(13L, 14L, 14L, 15L).map { WriteControl(it, 100 + 8 * it) }
        val result = report().copy(
            provider = ZygiskProviderObservation(
                true, true,
                com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState.INVALID_CONTEXT,
                com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState.INVALID_CONTEXT,
            ),
            startupIo = ZygiskStartupIo(
                listOf(85, 106, 134).map { length ->
                    StartupPair(StartupReading(11, 14, 212, 30), StartupReading(11, 14, 212, length))
                },
                reference = StartupReference("example", controls, controls),
            ),
        )
        val card = mapper.map(result)
        val detail = "Provider settings were present, but paired startup writes matched the controls."
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), card.status)
        assertEquals(detail, card.summary)
        assertEquals(detail, card.stateRows.single { it.label == "Confidence" }.detail)
        val guidance = card.toDetectorReport().blocks.filterIsInstance<ReportBlock.Bullets>().single()
        assertEquals(detail, guidance.items.first())
    }

    @Test fun `incomplete paired data with no other hits reduces coverage`() {
        val result = report().copy(startupIo = ZygiskStartupIo(emptyList(), "timeout"))
        assertEquals(true, result.supportOnly)
        assertEquals(false, result.fullyClean)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), mapper.map(result).status)
        assertEquals("Limited coverage", mapper.map(result).signalRows.single().value)
        assertEquals("The startup comparison could not collect three valid pairs.", mapper.map(result).summary)
    }

    @Test fun `early startup read residual maps to warning while isolated startup read stays danger`() {
        val early = report().copy(
            startupReadDiff = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation(
                state = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadState.DETECTED,
                trigger = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY,
                earlyDeltaSyscr = 8L,
                earlyDeltaReadRes = 846L,
            ),
        )
        val earlyModel = mapper.map(early)
        assertEquals(DetectorStatus.warning(), earlyModel.status)
        assertEquals("One heuristic family needs review", earlyModel.verdict)

        val isolated = report().copy(
            startupReadDiff = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation(
                state = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadState.DETECTED,
                trigger = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadTrigger.ISOLATED_VS_APP_ZYGOTE,
                deltaSyscr = 1530L,
                syscrRatio = 37.4,
            ),
        )
        val isolatedModel = mapper.map(isolated)
        assertEquals(DetectorStatus.danger(), isolatedModel.status)
        assertEquals("Startup read I/O anomaly detected", isolatedModel.verdict)
    }

    private fun report(
        fdTrapAvailable: Boolean = true,
        fdTrapDetected: Boolean = false,
        nativeAvailable: Boolean = true,
        nativeStrongHitCount: Int = 0,
        heuristicHitCount: Int = 0,
        signals: List<ZygiskSignal> = emptyList(),
    ): ZygiskReport {
        return ZygiskReport(
            stage = ZygiskStage.READY,
            fdTrapAvailable = fdTrapAvailable,
            fdTrapDetected = fdTrapDetected,
            nativeAvailable = nativeAvailable,
            heapAvailable = true,
            nativeStrongHitCount = nativeStrongHitCount,
            heuristicHitCount = heuristicHitCount,
            tracerPid = 0,
            signals = signals,
            methods = emptyList(),
            references = ZygiskReport.defaultReferences(),
            simdStack = com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation(
                com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState.COLLECTED, 1, 0,
            ),
            atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
            pthreadKeyTable = com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation(
                state = com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState.COLLECTED,
            ),
        )
    }
}
