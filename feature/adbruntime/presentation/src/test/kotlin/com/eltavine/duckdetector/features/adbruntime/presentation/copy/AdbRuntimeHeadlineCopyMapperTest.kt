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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import com.eltavine.duckdetector.features.adbruntime.presentation.AdbRuntimeCardModelMapper
import org.junit.Assert.assertEquals
import org.junit.Test

class AdbRuntimeHeadlineCopyMapperTest {

    @Test
    fun `title subtitle and section titles are typed messages`() {
        val copy = loadingReport().cardCopy()
        assertMessage(copy.title, AdbRuntimeCopyKey.TITLE)
        assertMessage(copy.subtitle, AdbRuntimeCopyKey.SUBTITLE)
        assertMessage(copy.inconsistenciesSectionTitle, AdbRuntimeCopyKey.SECTION_INCONSISTENCIES)
        assertMessage(copy.impactSectionTitle, AdbRuntimeCopyKey.SECTION_IMPACT)
        assertMessage(copy.detectionMethodsSectionTitle, AdbRuntimeCopyKey.SECTION_DETECTION_METHODS)
        assertMessage(copy.scanSummarySectionTitle, AdbRuntimeCopyKey.SECTION_SCAN_SUMMARY)
    }

    @Test
    fun `loading uses scanning headline with supporting status`() {
        val report = loadingReport()
        val copy = report.cardCopy()
        assertMessage(copy.verdict, AdbRuntimeCopyKey.VERDICT_SCANNING)
        assertMessage(copy.summary, AdbRuntimeCopyKey.SUMMARY_LOADING)
        assertStatus(modelStatus(report), DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `failed uses localized summary fallback or raw error verbatim`() {
        val fallbackReport = failedReport(null)
        val fallback = fallbackReport.cardCopy()
        assertMessage(fallback.verdict, AdbRuntimeCopyKey.VERDICT_SCAN_FAILED)
        assertMessage(fallback.summary, AdbRuntimeCopyKey.SUMMARY_FAILED)
        assertStatus(modelStatus(fallbackReport), DetectorStatus.info(InfoKind.ERROR))

        val raw = "Probe exploded: 权限 denied\n第二行"
        val failedReport = failedReport(raw)
        val failed = failedReport.cardCopy()
        assertMessage(failed.verdict, AdbRuntimeCopyKey.VERDICT_SCAN_FAILED)
        assertLiteral(failed.summary, raw)
        assertStatus(modelStatus(failedReport), DetectorStatus.info(InfoKind.ERROR))
    }

    @Test
    fun `ready contradictions use a count plural and danger summary`() {
        val oneReport = adbReport(samples = listOf(stoppedSample(), stoppedSample()))
        val one = oneReport.cardCopy()
        assertEquals(
            UiText.Plural(AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS, 1, listOf(TextArg.Count(1))),
            one.verdict,
        )
        assertMessage(one.summary, AdbRuntimeCopyKey.SUMMARY_FINDINGS)
        assertStatus(modelStatus(oneReport), DetectorStatus.danger())

        val two = stoppedSample(jdwpObserved = true)
        val bothReport = adbReport(samples = listOf(two, two))
        val both = bothReport.cardCopy()
        assertEquals(
            UiText.Plural(AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS, 2, listOf(TextArg.Count(2))),
            both.verdict,
        )
        assertStatus(modelStatus(bothReport), DetectorStatus.danger())
    }

    @Test
    fun `ready active evidence uses warning headline and active summary`() {
        val report = adbReport(samples = listOf(adbSample(initAdbdState = "running")))
        val copy = report.cardCopy()
        assertMessage(copy.verdict, AdbRuntimeCopyKey.VERDICT_ADB_ENABLED)
        assertMessage(copy.summary, AdbRuntimeCopyKey.SUMMARY_ACTIVE)
        assertStatus(modelStatus(report), DetectorStatus.warning())
    }

    @Test
    fun `ready unprobed report uses not evaluated headline and evidence limit summary`() {
        val unprobed = adbReport(samples = emptyList(), probed = false, unavailableReason = "raw binder denied")
        val copy = unprobed.cardCopy()
        assertMessage(copy.verdict, AdbRuntimeCopyKey.VERDICT_NOT_EVALUATED)
        assertLiteral(copy.summary, "raw binder denied")
        assertStatus(modelStatus(unprobed), DetectorStatus.info(InfoKind.SUPPORT))

        val noReason = adbReport(samples = emptyList(), probed = false).cardCopy()
        assertMessage(noReason.verdict, AdbRuntimeCopyKey.VERDICT_NOT_EVALUATED)
        assertMessage(noReason.summary, AdbRuntimeCopyKey.SUMMARY_UNPROBED)
    }

    @Test
    fun `ready clean evidence uses consistent verdict and clean summary`() {
        val report = adbReport(samples = listOf(cleanSample()))
        val copy = report.cardCopy()
        assertMessage(copy.verdict, AdbRuntimeCopyKey.VERDICT_CONSISTENT)
        assertMessage(copy.summary, AdbRuntimeCopyKey.SUMMARY_CLEAN)
        assertStatus(modelStatus(report), DetectorStatus.allClear())
    }

    @Test
    fun `canonical fields stay unchanged and copy is attached by the card mapper`() {
        val report = adbReport(samples = listOf(stoppedSample(), stoppedSample()))
        val model = AdbRuntimeCardModelMapper().map(report)
        assertEquals("ADB Runtime", model.title)
        assertEquals("Cross-check debugging state across independent Android subsystems", model.subtitle)
        assertEquals("1 runtime contradiction(s)", model.verdict)
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals(report.cardCopy(), model.copy)
        assertEquals("Contradiction", model.signalRows.single().value)
    }

    private fun modelStatus(report: AdbRuntimeReport): DetectorStatus =
        AdbRuntimeCardModelMapper().map(report).status

    private fun stoppedSample(jdwpObserved: Boolean = false) = adbSample(
        initAdbdState = "stopped",
        initSocket = AdbInitSocketSnapshot(
            state = AdbProbeState.OBSERVED,
            presence = AdbSocketPresence.PRESENT,
        ),
        jdwpSocket = AdbJdwpSocketSnapshot(
            if (jdwpObserved) AdbProbeState.OBSERVED else AdbProbeState.NOT_OBSERVED,
        ),
    )

    private fun cleanSample() = adbSample(
        initAdbdState = "stopped",
        sysUsbState = "none",
        usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = true, configured = false),
        initSocket = AdbInitSocketSnapshot(
            state = AdbProbeState.OBSERVED,
            presence = AdbSocketPresence.UNKNOWN,
        ),
    )
}
