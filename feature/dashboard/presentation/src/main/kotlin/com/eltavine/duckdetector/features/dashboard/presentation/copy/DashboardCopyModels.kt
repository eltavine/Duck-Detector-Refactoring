/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.dashboard.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric

/** Typed copy for one overview metric; [value] is the canonical count already shown today. */
data class DashboardMetricCopy(
    val metric: DashboardOverviewMetric,
    val value: String,
    val isHighlighted: Boolean,
    val label: UiText,
)

/** Typed copy the overview card resolves through the dashboard catalog. */
data class DashboardOverviewCopy(
    val title: UiText,
    val headline: UiText,
    val summary: UiText,
    val metrics: List<DashboardMetricCopy>,
)

/** Typed copy for the static overview chrome around the build information. */
data class DashboardOverviewChromeCopy(
    val versionLabel: UiText,
    val buildTimeLabel: UiText,
    val exportHint: UiText,
    val rescan: UiText,
)

/** Typed source of the three text slots in a finding row. */
sealed interface DashboardFindingContentCopy {
    /** Copy the dashboard owns and resolves through [DashboardCopyKey]. */
    data class DashboardOwned(
        val title: UiText,
        val headline: UiText,
        val detail: UiText,
    ) : DashboardFindingContentCopy

    /**
     * Typed copy published by a detector through its shared headline contract. [detail] holds the
     * display paragraphs in order; consumers join the resolved paragraphs with blank lines.
     * A typed detector may briefly fall back to canonical strings as [UiText.Literal] until its
     * card wires the contract, so this route never performs locale-specific string lookup.
     */
    data class DetectorSourced(
        val title: UiText,
        val headline: UiText,
        val detail: List<UiText>,
    ) : DashboardFindingContentCopy
}

/** Typed copy for one finding row: its dashboard-owned severity label plus its text route. */
data class DashboardFindingCopy(
    val severityLabel: UiText,
    val content: DashboardFindingContentCopy,
)

/** Typed copy for the dashboard loading overlay. */
data class DashboardLoadingCopy(
    val title: UiText,
    val summary: UiText,
)

/** Typed copy for the Fluent detector-section header above the detector cards. */
data class DashboardDetectorSectionCopy(
    val title: UiText,
    val count: UiText,
)
