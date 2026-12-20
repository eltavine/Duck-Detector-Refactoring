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

package com.eltavine.duckdetector.integration.dashboard

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardReportRenderer
import com.eltavine.duckdetector.features.dashboard.presentation.export.ExportHeader
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.sdk.DetectorCatalog
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TamperExportIntegrationTest {

    private val header = ExportHeader(
        versionName = "2026.01.02-0123456789ab",
        versionCode = 321,
        buildHash = "0123456789ab",
        buildTime = "2026-01-02 03:04:05",
        reportTime = "2026-01-02 03:04:05 (UTC)",
    )

    @Test
    fun `split-brain overview OK with non-clean cataloged detector report emits integrity warning`() {
        val base = ExportScenario(seed = 0, detectors = DetectorCatalog.all).export(header)
        assertTrue(
            "expected at least one DANGER or WARNING report in seeded catalog scenario",
            base.detectors.any {
                it.severity == DetectionSeverity.DANGER || it.severity == DetectionSeverity.WARNING
            },
        )
        val spoofedOverview = base.overview.copy(
            headline = "OK",
            status = DetectorStatus.allClear(),
            verdict = OverviewVerdict.OK,
            integrity = ConsistencyReport.notEvaluated(),
        )
        val rendered = DashboardReportRenderer.render(
            base.copy(overview = spoofedOverview, integrity = spoofedOverview.integrity),
        )
        assertTrue(rendered.contains("[INTEGRITY VERIFICATION]"))
        assertTrue(
            rendered.contains(
                "Overview Check   : Inconsistent state observed (overview OK with non-clean detector report)",
            ),
        )
    }

    @Test
    fun `consistency report mismatch renders proportional native floor and audit counts`() {
        val base = ExportScenario(seed = 1, detectors = DetectorCatalog.all).export(header)
        val flaggedKeys = DetectorCatalog.all.take(2).map { it.id.value }
        val consistency = ConsistencyReport(
            outcome = IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR,
            flaggedDetectorKeys = flaggedKeys,
            artAuditFlaggedCount = 1,
            stackMismatchCount = 1,
            nativeDowngradeCount = 2,
            unavailableCount = 0,
            verifiedCount = (DetectorCatalog.all.size - 2).coerceAtLeast(0),
        )
        val rendered = DashboardReportRenderer.render(
            base.copy(
                overview = base.overview.copy(integrity = consistency),
                integrity = consistency,
            ),
        )
        assertTrue(rendered.contains("[INTEGRITY VERIFICATION]"))
        assertTrue(rendered.contains("Outcome          : MISMATCH_NATIVE_FLOOR"))
        assertTrue(rendered.contains("Flagged Detectors: ${flaggedKeys.joinToString(", ")}"))
        assertTrue(rendered.contains("Native Floor     : 2 inconsistent"))
        assertTrue(rendered.contains("ART Observations : 1 flagged"))
        assertTrue(rendered.contains("Stack Resolution : 1 mismatch"))
    }

    @Test
    fun `clean verified catalog export omits integrity warning block`() {
        val base = ExportScenario(seed = 0, detectors = DetectorCatalog.all).export(header)
        val verified = ConsistencyReport(
            outcome = IntegrityCheckOutcome.VERIFIED,
            flaggedDetectorKeys = emptyList(),
            artAuditFlaggedCount = 0,
            stackMismatchCount = 0,
            nativeDowngradeCount = 0,
            unavailableCount = 0,
            verifiedCount = DetectorCatalog.all.size,
        )
        val rendered = DashboardReportRenderer.render(
            base.copy(
                overview = base.overview.copy(integrity = verified),
                integrity = verified,
            ),
        )
        assertFalse(rendered.contains("[INTEGRITY VERIFICATION]"))
    }
}
