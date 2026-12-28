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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeFailureKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadCategory
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadEntry
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFact
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeMetricKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ArtRuntimeCardCopyMapperTest {
    private val mapper = ArtRuntimeCardCopyMapper()

    @Test
    fun `loading and failed cards localize headers, placeholders, summaries, and sections`() {
        val loading = mapper.map(ArtRuntimeReport.loading())
        assertMessage(loading.title, ArtRuntimeCopyKey.TITLE)
        assertMessage(loading.subtitle, ArtRuntimeCopyKey.SUBTITLE_LOADING)
        assertMessage(loading.verdict, ArtRuntimeCopyKey.VERDICT_LOADING)
        assertMessage(loading.summary, ArtRuntimeCopyKey.SUMMARY_LOADING)
        assertEquals(ArtRuntimeHeaderFact.entries, loading.headerFacts.map { it.fact })
        loading.headerFacts.forEach {
            assertMessage(it.value, ArtRuntimeCopyKey.VALUE_PENDING)
            assertStatus(it.status, DetectorStatus.info(InfoKind.SUPPORT))
        }
        assertTrue(loading.metrics.isEmpty())
        assertEquals(
            listOf(
                ArtRuntimeSectionKind.TELEMETRY,
                ArtRuntimeSectionKind.SIGNALS,
                ArtRuntimeSectionKind.METHODS,
                ArtRuntimeSectionKind.SCAN,
            ),
            loading.sections.map { it.kind },
        )
        assertMessage(loading.sections[0].title, ArtRuntimeCopyKey.SECTION_TELEMETRY)
        assertMessage(loading.sections[1].title, ArtRuntimeCopyKey.SECTION_SIGNALS)
        assertMessage(loading.sections[2].title, ArtRuntimeCopyKey.SECTION_METHODS)
        assertMessage(loading.sections[3].title, ArtRuntimeCopyKey.SECTION_SCAN)
        assertMessage(loading.inspectorAction, ArtRuntimeCopyKey.INSPECTOR_ACTION, counted(0))

        val failed = mapper.map(ArtRuntimeReport.failed("probe error: errno=13"))
        assertMessage(failed.subtitle, ArtRuntimeCopyKey.SUBTITLE_FAILED)
        assertMessage(failed.verdict, ArtRuntimeCopyKey.VERDICT_FAILED)
        assertLiteral(failed.summary, "probe error: errno=13")
        failed.headerFacts.forEach {
            assertMessage(it.value, ArtRuntimeCopyKey.VALUE_ERROR)
            assertStatus(it.status, DetectorStatus.info(InfoKind.ERROR))
        }
        assertTrue(failed.metrics.isEmpty())

        val fallback = mapper.map(ArtRuntimeReport(stage = ArtRuntimeStage.FAILED, probed = false))
        assertMessage(fallback.summary, ArtRuntimeCopyKey.SUMMARY_FAILED_FALLBACK)
    }

    @Test
    fun `probe failure keeps its technical exception inside typed copy while unknown diagnostics stay raw`() {
        val detail = "IllegalStateException: ArtMethod lookup failed (errno=13)"
        val failed = mapper.map(ArtRuntimeReport.failed(detail, ArtRuntimeFailureKind.PROBE_FAILED))
        assertMessage(failed.subtitle, ArtRuntimeCopyKey.SUBTITLE_FAILED)
        assertMessage(failed.verdict, ArtRuntimeCopyKey.VERDICT_FAILED)
        assertMessage(failed.summary, ArtRuntimeCopyKey.SUMMARY_FAILED_PROBE, raw(detail))

        val blank = mapper.map(ArtRuntimeReport.failed("   ", ArtRuntimeFailureKind.PROBE_FAILED))
        assertMessage(blank.summary, ArtRuntimeCopyKey.SUMMARY_FAILED_FALLBACK)

        val unknown = mapper.map(ArtRuntimeReport.failed(detail))
        assertLiteral(unknown.summary, detail)
    }

    @Test
    fun `verdict and summary prioritize danger, then warning, then coverage, then clean`() {
        val danger = signal(severity = ArtRuntimeSeverity.DANGER)
        val warning = signal(severity = ArtRuntimeSeverity.WARNING)

        val dangerCard = mapper.map(cleanReport().copy(signals = listOf(danger, warning, danger)))
        assertPlural(dangerCard.verdict, ArtRuntimeCopyKey.VERDICT_DANGER, 2, counted(2))
        assertMessage(dangerCard.summary, ArtRuntimeCopyKey.SUMMARY_DANGER)

        val warningCard = mapper.map(cleanReport().copy(probed = false, signals = listOf(warning)))
        assertMessage(warningCard.verdict, ArtRuntimeCopyKey.VERDICT_REVIEW)
        assertMessage(warningCard.summary, ArtRuntimeCopyKey.SUMMARY_WARNING)

        val reduced = cleanReport().copy(probed = false)
        val reducedCard = mapper.map(reduced)
        assertMessage(reducedCard.verdict, ArtRuntimeCopyKey.VERDICT_NOT_EVALUATED)
        assertMessage(reducedCard.summary, ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_FALLBACK)

        val typedUnavailable = mapper.map(reduced.copy(unavailableKind = ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED))
        assertMessage(typedUnavailable.summary, ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_RUNTIME_FILES)

        val rawUnavailable = mapper.map(reduced.copy(unavailableReason = "vendor /proc policy denied access"))
        assertLiteral(rawUnavailable.summary, "vendor /proc policy denied access")

        val clean = mapper.map(cleanReport())
        assertMessage(clean.verdict, ArtRuntimeCopyKey.VERDICT_CLEAN)
        assertMessage(clean.summary, ArtRuntimeCopyKey.SUMMARY_CLEAN)
    }

    @Test
    fun `method header fact maps hooked, unavailable, partial, and clean branches`() {
        val clean = mapper.map(cleanReport()).headerFact(ArtRuntimeHeaderFact.METHODS)
        assertMessage(clean.label, ArtRuntimeCopyKey.FACT_METHODS)
        assertMessage(clean.value, ArtRuntimeCopyKey.VALUE_CLEAN)
        assertStatus(clean.status, DetectorStatus.allClear())

        val hooked = mapper.map(cleanReport().copy(
            nativeFlaggedMethodCount = 2,
            auditedMethodCount = 5,
            expectedMethodCount = 5,
        )).headerFact(ArtRuntimeHeaderFact.METHODS)
        assertMessage(hooked.value, ArtRuntimeCopyKey.VALUE_HOOKED, counted(2))
        assertStatus(hooked.status, DetectorStatus.danger())

        val unavailable = mapper.map(cleanReport().copy(
            expectedMethodCount = 5,
            auditedMethodCount = 0,
        )).headerFact(ArtRuntimeHeaderFact.METHODS)
        assertMessage(unavailable.value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
        assertStatus(unavailable.status, DetectorStatus.info(InfoKind.SUPPORT))

        val partial = mapper.map(cleanReport().copy(
            expectedMethodCount = 5,
            auditedMethodCount = 4,
            failedMethodCount = 1,
        )).headerFact(ArtRuntimeHeaderFact.METHODS)
        assertMessage(partial.value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(4), counted(5))
        assertStatus(partial.status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `debugger and tracer facts keep evidence-specific values and statuses`() {
        val attachedDanger = mapper.map(cleanReport().copy(debuggerConnected = true, isAppDebuggable = false))
        assertMessage(attachedDanger.headerFact(ArtRuntimeHeaderFact.DEBUGGER).value, ArtRuntimeCopyKey.VALUE_ATTACHED)
        assertStatus(attachedDanger.headerFact(ArtRuntimeHeaderFact.DEBUGGER).status, DetectorStatus.danger())

        val waitingWarning = mapper.map(cleanReport().copy(waitingForDebugger = true, isAppDebuggable = true))
        assertMessage(waitingWarning.headerFact(ArtRuntimeHeaderFact.DEBUGGER).value, ArtRuntimeCopyKey.VALUE_WAITING)
        assertStatus(waitingWarning.headerFact(ArtRuntimeHeaderFact.DEBUGGER).status, DetectorStatus.warning())

        val attachedWarning = mapper.map(cleanReport().copy(debuggerConnected = true, isAppDebuggable = true))
        assertMessage(attachedWarning.headerFact(ArtRuntimeHeaderFact.DEBUGGER).value, ArtRuntimeCopyKey.VALUE_ATTACHED)
        assertStatus(attachedWarning.headerFact(ArtRuntimeHeaderFact.DEBUGGER).status, DetectorStatus.warning())

        val off = mapper.map(cleanReport())
        assertMessage(off.headerFact(ArtRuntimeHeaderFact.DEBUGGER).value, ArtRuntimeCopyKey.VALUE_OFF)
        assertStatus(off.headerFact(ArtRuntimeHeaderFact.DEBUGGER).status, DetectorStatus.allClear())
        assertLiteral(off.headerFact(ArtRuntimeHeaderFact.TRACER).value, "0")
        assertStatus(off.headerFact(ArtRuntimeHeaderFact.TRACER).status, DetectorStatus.allClear())

        val tracer = mapper.map(cleanReport().copy(tracerPid = 42))
        assertLiteral(tracer.headerFact(ArtRuntimeHeaderFact.TRACER).value, "42")
        assertStatus(tracer.headerFact(ArtRuntimeHeaderFact.TRACER).status, DetectorStatus.danger())

        val unreadable = mapper.map(cleanReport().copy(statusReadable = false, tracerPid = -1))
        assertMessage(unreadable.headerFact(ArtRuntimeHeaderFact.TRACER).value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
        assertStatus(unreadable.headerFact(ArtRuntimeHeaderFact.TRACER).status, DetectorStatus.info(InfoKind.SUPPORT))

        val inconsistent = mapper.map(cleanReport().copy(statusReadable = true, tracerPid = -1))
        assertMessage(inconsistent.headerFact(ArtRuntimeHeaderFact.TRACER).value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
    }

    @Test
    fun `thread fact covers unavailable, signal, partial, count, and severity branches`() {
        val unreadable = mapper.map(cleanReport().copy(taskListReadable = false, totalTaskCount = 7))
            .headerFact(ArtRuntimeHeaderFact.THREADS)
        assertMessage(unreadable.value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
        assertStatus(unreadable.status, DetectorStatus.info(InfoKind.SUPPORT))

        val empty = mapper.map(cleanReport().copy(totalTaskCount = 0))
            .headerFact(ArtRuntimeHeaderFact.THREADS)
        assertMessage(empty.value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)

        val warning = signal(probe = ArtRuntimeProbeKind.TASK_THREADS, severity = ArtRuntimeSeverity.WARNING)
        val withWarning = mapper.map(cleanReport().copy(signals = listOf(warning)))
            .headerFact(ArtRuntimeHeaderFact.THREADS)
        assertMessage(withWarning.value, ArtRuntimeCopyKey.VALUE_COUNT, counted(5))
        assertStatus(withWarning.status, DetectorStatus.warning())

        val danger = signal(probe = ArtRuntimeProbeKind.TASK_THREADS, severity = ArtRuntimeSeverity.DANGER)
        val withDanger = mapper.map(cleanReport().copy(signals = listOf(danger)))
            .headerFact(ArtRuntimeHeaderFact.THREADS)
        assertStatus(withDanger.status, DetectorStatus.danger())

        val partial = mapper.map(cleanReport().copy(unreadableTaskCount = 2))
            .headerFact(ArtRuntimeHeaderFact.THREADS)
        assertMessage(partial.value, ArtRuntimeCopyKey.VALUE_PARTIAL, counted(5))
        assertStatus(partial.status, DetectorStatus.info(InfoKind.SUPPORT))

        val complete = mapper.map(cleanReport()).headerFact(ArtRuntimeHeaderFact.THREADS)
        assertMessage(complete.value, ArtRuntimeCopyKey.VALUE_COUNT, counted(5))
        assertStatus(complete.status, DetectorStatus.allClear())
    }

    @Test
    fun `metrics map audited ratio, seccomp modes, and daemon availability without parsing text`() {
        val clean = mapper.map(cleanReport())
        assertEquals(
            listOf(
                ArtRuntimeMetricKind.AUDITED_METHODS,
                ArtRuntimeMetricKind.SECCOMP_MODE,
                ArtRuntimeMetricKind.ART_DAEMONS,
            ),
            clean.metrics.map { it.kind },
        )
        val ratio = clean.metric(ArtRuntimeMetricKind.AUDITED_METHODS)
        assertMessage(ratio.label, ArtRuntimeCopyKey.METRIC_JAVA_METHODS)
        assertMessage(ratio.value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(5), counted(5))
        assertStatus(ratio.status, DetectorStatus.allClear())

        val hooked = mapper.map(cleanReport().copy(nativeFlaggedMethodCount = 2))
            .metric(ArtRuntimeMetricKind.AUDITED_METHODS)
        assertMessage(hooked.value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(3), counted(5))
        assertStatus(hooked.status, DetectorStatus.danger())

        val clamped = mapper.map(cleanReport().copy(auditedMethodCount = 6, expectedMethodCount = 4))
            .metric(ArtRuntimeMetricKind.AUDITED_METHODS)
        assertMessage(clamped.value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(6), counted(6))
        assertStatus(clamped.status, DetectorStatus.info(InfoKind.SUPPORT))

        val seccomp = clean.metric(ArtRuntimeMetricKind.SECCOMP_MODE)
        assertMessage(seccomp.label, ArtRuntimeCopyKey.METRIC_SECCOMP)
        assertMessage(seccomp.value, ArtRuntimeCopyKey.VALUE_SECCOMP_BPF)
        assertStatus(seccomp.status, DetectorStatus.allClear())
        val expectedSeccomp = mapOf(
            1 to (ArtRuntimeCopyKey.VALUE_SECCOMP_STRICT to DetectorStatus.allClear()),
            0 to (ArtRuntimeCopyKey.VALUE_SECCOMP_OFF to DetectorStatus.warning()),
            9 to (ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE to DetectorStatus.info(InfoKind.SUPPORT)),
        )
        for ((mode, expected) in expectedSeccomp) {
            val metric = mapper.map(cleanReport().copy(seccompMode = mode))
                .metric(ArtRuntimeMetricKind.SECCOMP_MODE)
            assertMessage(metric.value, expected.first)
            assertStatus(metric.status, expected.second)
        }

        val daemons = clean.metric(ArtRuntimeMetricKind.ART_DAEMONS)
        assertMessage(daemons.label, ArtRuntimeCopyKey.METRIC_ART_DAEMONS)
        assertMessage(daemons.value, ArtRuntimeCopyKey.VALUE_COUNT, counted(1))
        assertStatus(daemons.status, DetectorStatus.allClear())

        val partial = mapper.map(cleanReport().copy(unreadableTaskCount = 1))
            .metric(ArtRuntimeMetricKind.ART_DAEMONS)
        assertMessage(partial.value, ArtRuntimeCopyKey.VALUE_COUNT, counted(1))
        assertStatus(partial.status, DetectorStatus.info(InfoKind.SUPPORT))

        for (report in listOf(
            cleanReport().copy(taskListReadable = false),
            cleanReport().copy(totalTaskCount = 0),
        )) {
            val metric = mapper.map(report).metric(ArtRuntimeMetricKind.ART_DAEMONS)
            assertMessage(metric.value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
            assertStatus(metric.status, DetectorStatus.info(InfoKind.SUPPORT))
        }
    }

    @Test
    fun `sections retain typed order and inspector action counts captured entries`() {
        val entries = listOf(
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.APP_AND_NATIVE, "main", "raw main"),
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.ART_DAEMON, "Daemon", "raw daemon"),
        )
        val card = mapper.map(cleanReport().copy(
            signals = listOf(signal(severity = ArtRuntimeSeverity.WARNING)),
            threadEntries = entries,
        ))
        assertEquals(
            listOf(
                ArtRuntimeSectionKind.TELEMETRY,
                ArtRuntimeSectionKind.SIGNALS,
                ArtRuntimeSectionKind.METHODS,
                ArtRuntimeSectionKind.SCAN,
            ),
            card.sections.map { it.kind },
        )
        assertEquals(1, card.sections.single { it.kind == ArtRuntimeSectionKind.SIGNALS }.rows.size)
        assertEquals(3, card.sections.single { it.kind == ArtRuntimeSectionKind.SCAN }.rows.size)
        assertMessage(card.inspectorAction, ArtRuntimeCopyKey.INSPECTOR_ACTION, counted(2))
    }

    private fun ArtRuntimeCardCopy.headerFact(fact: ArtRuntimeHeaderFact): ArtRuntimeHeaderFactCopy =
        headerFacts.single { it.fact == fact }

    private fun ArtRuntimeCardCopy.metric(kind: ArtRuntimeMetricKind): ArtRuntimeMetricCopy =
        metrics.single { it.kind == kind }
}
