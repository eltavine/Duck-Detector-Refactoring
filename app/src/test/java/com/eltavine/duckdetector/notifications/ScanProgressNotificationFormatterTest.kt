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

package com.eltavine.duckdetector.notifications

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetricModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanProgressNotificationFormatterTest {

    private val formatter = ScanProgressNotificationFormatter()

    @Test
    fun `scanning snapshot uses progress title and dashboard summary`() {
        val model = formatter.format(
            ScanProgressNotificationSnapshot(
                totalDetectorCount = 15,
                readyDetectorCount = 6,
                dashboardOverview = overview("Security overview", "Danger", "Start with Mount and TEE.", OverviewVerdict.DANGER, false),
                scanning = true,
            ),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )

        assertEquals("Scanning 6/15", model.title)
        assertEquals("Danger · Start with Mount and TEE.", model.text)
        assertEquals("6/15", model.shortCriticalText)
        assertEquals(40, model.progressPercent)
    }

    @Test
    fun `finished snapshot reuses dashboard headline and summary`() {
        val model = formatter.format(
            ScanProgressNotificationSnapshot(
                totalDetectorCount = 15,
                readyDetectorCount = 15,
                dashboardOverview = overview("Scan time 4.2s", "OK", "Use the detector cards below.", OverviewVerdict.OK, true),
                scanning = false,
            ),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )

        assertEquals("OK", model.title)
        assertEquals("Use the detector cards below.", model.text)
        assertEquals("Scan time 4.2s", model.subText)
        assertEquals("OK", model.shortCriticalText)
        assertEquals(100, model.progressPercent)
    }

    @Test
    fun `pending verdicts carry no short critical text and sub text follows completed flag`() {
        listOf(OverviewVerdict.READY to "Ready", OverviewVerdict.PENDING to "Pending").forEach { (verdict, headline) ->
            val model = formatter.format(
                ScanProgressNotificationSnapshot(15, 15, overview("Security overview", headline, "summary", verdict, false), false),
                scanningTitle = { ready, total -> "Scanning $ready/$total" },
            )
            assertNull(model.shortCriticalText)
            assertNull(model.subText)
        }
        val warning = formatter.format(
            ScanProgressNotificationSnapshot(15, 15, overview("Any title", "Warning", "summary", OverviewVerdict.WARNING, false), false),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )
        assertNull(warning.subText)
        assertEquals("Warning", warning.shortCriticalText)
    }

    @Test
    fun `integrity mismatch and audit review surface proportional review notes`() {
        val mismatch = ConsistencyReport(IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR, listOf("d1"), 0, 0, 1, 0, 14)
        val finished = formatter.format(
            ScanProgressNotificationSnapshot(
                15, 15,
                overview("Scan time 2.0s", "OK", "Inspect details.", OverviewVerdict.OK, true, mismatch),
                scanning = false,
            ),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )
        assertEquals("OK \u00b7 Integrity review", finished.title)
        assertTrue(finished.text.contains("Integrity review: inconsistent state observed."))
        assertEquals("Review", finished.shortCriticalText)

        val review = ConsistencyReport(IntegrityCheckOutcome.AUDIT_REVIEW, listOf("d1"), 1, 0, 0, 0, 14)
        val scanning = formatter.format(
            ScanProgressNotificationSnapshot(
                15, 5,
                overview("Security overview", "OK", "Collecting evidence.", OverviewVerdict.PENDING, false, review),
                scanning = true,
            ),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )
        assertTrue(scanning.text.startsWith("Pending \u00b7 Collecting evidence."))
        assertTrue(scanning.text.contains("runtime audit observations require review."))
        assertEquals("5/15", scanning.shortCriticalText)
    }

    private fun overview(
        title: String,
        headline: String,
        summary: String,
        verdict: OverviewVerdict,
        completedScan: Boolean,
        integrity: ConsistencyReport = ConsistencyReport.notEvaluated(),
    ) = DashboardOverviewModel(
        title = title,
        headline = headline,
        summary = summary,
        status = DetectorStatus.allClear(),
        verdict = verdict,
        titleDescribesCompletedScan = completedScan,
        metrics = listOf(DashboardOverviewMetricModel(DashboardOverviewMetric.READY, "15", DetectorStatus.allClear())),
        integrity = integrity,
    )
}
