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

package com.eltavine.duckdetector.features.dashboard.presentation.model

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.scan.DetectorSummary
import org.junit.Assert.assertThrows
import org.junit.Test

class DashboardIntegrityTest {
    private class Terminated : RuntimeException()

    private fun summary(
        id: String,
        verdict: Int,
        status: DetectorStatus = DomainVerdict.toStatus(verdict),
        ready: Boolean = true,
    ) = DetectorSummary(DetectorId(id), id, status, "Headline", "Summary", ready, domainVerdict = verdict)

    private fun dashboard(items: List<DetectorSummary>) = DashboardUiState(
        overview = buildDashboardOverview(items),
        topFindings = buildDashboardFindings(items),
        cardOrder = dashboardCardOrder(items),
        isLoading = items.any { !it.ready },
    )

    private fun expectStop(items: List<DetectorSummary>, state: DashboardUiState = dashboard(items)) {
        assertThrows(Terminated::class.java) {
            state.enforceVerdictConsistency(items) { throw Terminated() }
        }
    }

    @Test
    fun `legitimate verdicts including errors and more than three risks are accepted`() {
        val reports = listOf(
            summary("tee", DomainVerdict.DANGER),
            summary("bootloader", DomainVerdict.DANGER),
            summary("memory", DomainVerdict.WARNING),
            summary("network", DomainVerdict.ERROR),
            summary("limited", DomainVerdict.SUPPORT),
            summary("clean", DomainVerdict.ALL_CLEAR),
            summary("legacy", 0, DetectorStatus.allClear()),
        )
        for (i in 0..reports.size) {
            val items = reports.drop(i)
            dashboard(items).enforceVerdictConsistency(items) { throw Terminated() }
        }
    }

    @Test
    fun `published all clear or support cannot replace a danger verdict`() {
        expectStop(listOf(summary("bootloader", DomainVerdict.DANGER, DetectorStatus.allClear())))
        expectStop(listOf(summary("memory", DomainVerdict.DANGER, DetectorStatus.info(InfoKind.SUPPORT))))
        expectStop(listOf(summary("tee", DomainVerdict.ERROR, DetectorStatus.info(InfoKind.SUPPORT))))
    }

    @Test
    fun `loading and detector rows outside the summary do not trigger fail stop`() {
        val high = List(3) { summary("high$it", DomainVerdict.DANGER) }
        val items = high + summary("other", DomainVerdict.WARNING, DetectorStatus.allClear())
        val state = dashboard(items)
        state.copy(cardOrder = state.cardOrder.reversed()).enforceVerdictConsistency(items) { throw Terminated() }
        val loading = listOf(summary("memory", DomainVerdict.DANGER, DetectorStatus.allClear(), ready = false))
        dashboard(loading).enforceVerdictConsistency(loading) { throw Terminated() }
    }

    @Test
    fun `reject changes to the hero or its status even when the source is intact`() {
        val items = listOf(summary("memory", DomainVerdict.DANGER))
        val state = dashboard(items)
        expectStop(items, state.copy(overview = state.overview.copy(verdict = OverviewVerdict.OK)))
        expectStop(items, state.copy(overview = state.overview.copy(status = DetectorStatus.allClear())))
    }

    @Test
    fun `reject inconsistent counts highlights and missing metrics`() {
        val items = listOf(summary("memory", DomainVerdict.DANGER))
        val state = dashboard(items)
        val metrics = state.overview.metrics
        fun changed(first: DashboardOverviewMetricModel) = state.copy(
            overview = state.overview.copy(metrics = listOf(first) + metrics.drop(1)),
        )
        expectStop(items, changed(metrics.first().copy(value = "0")))
        expectStop(items, changed(metrics.first().copy(isHighlighted = false)))
        expectStop(items, changed(metrics.last()))
    }

    @Test
    fun `reject removed reordered or relabeled summary findings`() {
        val items = listOf(summary("memory", DomainVerdict.WARNING), summary("tee", DomainVerdict.DANGER))
        val state = dashboard(items)
        val findings = state.topFindings
        expectStop(items, state.copy(topFindings = emptyList()))
        expectStop(items, state.copy(topFindings = findings.reversed()))
        expectStop(items, state.copy(topFindings = listOf(
            findings.first().copy(displaySeverity = DetectionSeverity.ALL_CLEAR), findings.last(),
        )))
        val clean = listOf(summary("memory", DomainVerdict.SUPPORT))
        expectStop(clean, dashboard(clean).copy(topFindings = findings))
    }
}
