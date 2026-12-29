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

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardOverviewCopy
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetricModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ScanProgressNotificationFormatterTest {

    private val formatter = ScanProgressNotificationFormatter()

    @Test
    fun `scanning snapshot renders typed headline and summary with progress title`() {
        val model = formatter.format(
            ScanProgressNotificationSnapshot(
                totalDetectorCount = 15,
                readyDetectorCount = 6,
                dashboardOverview = typedOverview(
                    verdict = OverviewVerdict.DANGER,
                    completedScan = false,
                ),
                scanning = true,
            ),
            resolver("Security overview", "Danger", "Start with Mount and TEE."),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )

        assertEquals("Scanning 6/15", model.title)
        assertEquals("Danger \u00b7 Start with Mount and TEE.", model.text)
        assertEquals("Duck Detector", model.subText)
        assertEquals("6/15", model.shortCriticalText)
        assertEquals(40, model.progressPercent)
    }

    @Test
    fun `finished snapshot renders typed headline summary and completed-scan title`() {
        val model = formatter.format(
            ScanProgressNotificationSnapshot(
                totalDetectorCount = 15,
                readyDetectorCount = 15,
                dashboardOverview = typedOverview(
                    verdict = OverviewVerdict.OK,
                    completedScan = true,
                ),
                scanning = false,
            ),
            resolver("Scan time 4.2s", "OK", "Use the detector cards below."),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )

        assertEquals("OK", model.title)
        assertEquals("Use the detector cards below.", model.text)
        assertEquals("Scan time 4.2s", model.subText)
        assertNull(model.shortCriticalText)
        assertEquals(100, model.progressPercent)
    }

    @Test
    fun `pending verdicts render typed headline without short critical text`() {
        listOf(OverviewVerdict.READY to "Ready", OverviewVerdict.PENDING to "Pending").forEach { (verdict, headline) ->
            val model = formatter.format(
                ScanProgressNotificationSnapshot(
                    15,
                    15,
                    typedOverview(verdict, false),
                    false,
                ),
                resolver("Any title", headline, "Any summary"),
                scanningTitle = { ready, total -> "Scanning $ready/$total" },
            )
            assertEquals(headline, model.title)
            assertEquals("Any summary", model.text)
            assertNull(model.subText)
            assertNull(model.shortCriticalText)
        }
        val warning = formatter.format(
            ScanProgressNotificationSnapshot(
                15,
                15,
                typedOverview(OverviewVerdict.WARNING, false),
                false,
            ),
            resolver("Any title", "Warning", "Any summary"),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )
        assertNull(warning.subText)
        assertEquals("Warning", warning.title)
        assertNull(warning.shortCriticalText)
    }

    @Test
    fun `verdict drives the typed headline even if canonical status fields disagree`() {
        val model = formatter.format(
            ScanProgressNotificationSnapshot(
                15, 15,
                typedOverview(
                    verdict = OverviewVerdict.DANGER,
                    completedScan = true,
                ),
                scanning = false,
            ),
            resolver("Scan time 2.0s", "Danger", "Start with TEE."),
            scanningTitle = { ready, total -> "Scanning $ready/$total" },
        )
        assertEquals("Danger", model.title)
        assertEquals("Start with TEE.", model.text)
        assertEquals("Scan time 2.0s", model.subText)
        assertNull(model.shortCriticalText)
    }

    private fun typedOverview(
        verdict: OverviewVerdict,
        completedScan: Boolean,
    ) = DashboardOverviewModel(
        title = "Canonical title must not be rendered",
        headline = "Canonical headline must not be rendered",
        summary = "Canonical summary must not be rendered",
        status = DetectorStatus.allClear(),
        verdict = verdict,
        titleDescribesCompletedScan = completedScan,
        metrics = listOf(DashboardOverviewMetricModel(DashboardOverviewMetric.READY, "15", isHighlighted = true)),
        copy = DashboardOverviewCopy(
            title = UiText.Message(NotificationCopyKey.TITLE),
            headline = UiText.Message(NotificationCopyKey.HEADLINE),
            summary = UiText.Message(NotificationCopyKey.SUMMARY),
            metrics = emptyList(),
        ),
    )

    private fun resolver(title: String, headline: String, summary: String) = CopyResolver { text ->
        when (text) {
            is UiText.Literal -> text.value
            is UiText.Message -> when (text.key) {
                NotificationCopyKey.TITLE -> title
                NotificationCopyKey.HEADLINE -> headline
                NotificationCopyKey.SUMMARY -> summary
                else -> error("Unexpected copy key: ${text.key}")
            }
            is UiText.Plural -> error("Unexpected plural copy")
        }
    }

    private enum class NotificationCopyKey : CopyKey { TITLE, HEADLINE, SUMMARY }
}
