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

package com.eltavine.duckdetector.features.dangerousapps.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory

/**
 * Complete localizable copy for one Dangerous Apps card. Fixed sentences and labels are messages or
 * plurals; app names, package names, issues and generated probe narratives stay [UiText.Literal].
 */
data class DangerousAppsCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<DangerousAppsHeaderFactCopy>,
    val hmaAlert: DangerousAppsHmaAlertCopy?,
    val packageItems: List<DangerousAppsPackageItemCopy>,
    val contextRows: List<DangerousAppsDetailRowCopy>,
    val impactRows: List<DangerousAppsDetailRowCopy>,
    val methodRows: List<DangerousAppsDetailRowCopy>,
    val packageHistory: DangerousAppsPackageHistoryCopy?,
    val targetsDialog: DangerousAppsTargetsDialogCopy,
    val sections: DangerousAppsSectionsCopy,
    val noPackageHits: UiText,
    val viewTargetsAction: UiText,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class DangerousAppsHeaderFactCopy(
    val fact: DangerousAppsHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class DangerousAppsDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailAppendix: List<UiText> = emptyList(),
)

data class DangerousAppsPackageItemCopy(
    val appName: UiText,
    val packageName: UiText,
    val methods: List<UiText>,
)

data class DangerousAppsTargetAppCopy(
    val appName: UiText,
    val packageName: UiText,
    val category: DangerousAppCategory,
    val categoryLabel: UiText,
)

data class DangerousAppsHmaAlertCopy(
    val title: UiText,
    val summary: UiText,
    val hiddenPackages: List<DangerousAppsPackageItemCopy>,
)

data class DangerousAppsTargetGroupCopy(
    val category: DangerousAppCategory,
    val label: UiText,
    val targets: List<DangerousAppsTargetAppCopy>,
)

data class DangerousAppsTargetsDialogCopy(
    val title: UiText,
    val summary: UiText,
    val closeLabel: UiText,
    val overviewLabel: UiText,
    val targetsMetricLabel: UiText,
    val categoriesMetricLabel: UiText,
    val targetsMetricValue: UiText,
    val categoriesMetricValue: UiText,
    val groups: List<DangerousAppsTargetGroupCopy>,
)

data class DangerousAppsPackageHistoryCopy(
    val summary: UiText,
    val packages: List<DangerousAppsTargetAppCopy>,
)

data class DangerousAppsSectionsCopy(
    val packages: UiText,
    val history: UiText,
    val impact: UiText,
    val methods: UiText,
    val scan: UiText,
)
