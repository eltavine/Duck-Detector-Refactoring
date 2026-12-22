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

import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.isMismatch
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewModel
import kotlin.math.roundToInt

data class ScanProgressNotificationSnapshot(
    val totalDetectorCount: Int,
    val readyDetectorCount: Int,
    val dashboardOverview: DashboardOverviewModel,
    val scanning: Boolean,
)

data class ScanProgressNotificationModel(
    val title: String,
    val text: String,
    val subText: String?,
    val shortCriticalText: String?,
    val progressPercent: Int,
)

class ScanProgressNotificationFormatter {

    fun format(
        snapshot: ScanProgressNotificationSnapshot,
        scanningTitle: (ready: Int, total: Int) -> String,
    ): ScanProgressNotificationModel {
        val clampedTotal = snapshot.totalDetectorCount.coerceAtLeast(1)
        val clampedReady = snapshot.readyDetectorCount.coerceIn(0, clampedTotal)
        val progressPercent = ((clampedReady * 100f) / clampedTotal)
            .roundToInt()
            .coerceIn(0, 100)
        val overview = snapshot.dashboardOverview
        // Drive headline and integrity notes from OverviewVerdict and ConsistencyReport rather
        // than overview.status so DetectorStatus.<init> interception cannot mask review states.
        val baseHeadline = overview.verdict.englishHeadline
        val summary = integrityReviewNote(overview.integrity)
            ?.let { "${overview.summary} $it" }
            ?: overview.summary
        return if (snapshot.scanning) {
            ScanProgressNotificationModel(
                title = scanningTitle(clampedReady, clampedTotal),
                text = "$baseHeadline \u00b7 $summary",
                subText = "Duck Detector",
                shortCriticalText = "$clampedReady/$clampedTotal",
                progressPercent = progressPercent,
            )
        } else {
            val title = if (overview.integrity.hasTamperEvidence) {
                "$baseHeadline \u00b7 Integrity review"
            } else {
                baseHeadline
            }
            ScanProgressNotificationModel(
                title = title,
                text = summary,
                subText = overview.title.takeIf { overview.titleDescribesCompletedScan },
                shortCriticalText = null,
                progressPercent = progressPercent,
            )
        }
    }

    private fun integrityReviewNote(integrity: ConsistencyReport): String? = when {
        integrity.outcome.isMismatch() -> "Integrity review: inconsistent state observed."
        integrity.hasTamperEvidence -> "Integrity review: runtime audit observations require review."
        else -> null
    }
}
