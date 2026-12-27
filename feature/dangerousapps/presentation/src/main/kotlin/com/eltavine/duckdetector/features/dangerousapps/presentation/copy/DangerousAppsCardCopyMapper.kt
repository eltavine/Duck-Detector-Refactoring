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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.toDetectorStatus
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsCardCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFactCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsSectionsCopy

/** Builds the complete typed copy for a Dangerous Apps report without touching Android resources. */
class DangerousAppsCardCopyMapper {

    fun map(report: DangerousAppsReport): DangerousAppsCardCopy {
        val sections = DangerousAppsSectionsCopy(
            packages = message(DangerousAppsCopyKey.SECTION_PACKAGES),
            history = message(DangerousAppsCopyKey.SECTION_HISTORY),
            impact = message(DangerousAppsCopyKey.SECTION_IMPACT),
            methods = message(DangerousAppsCopyKey.SECTION_METHODS),
            scan = message(DangerousAppsCopyKey.SECTION_SCAN),
        )
        return DangerousAppsCardCopy(
            title = message(DangerousAppsCopyKey.TITLE),
            subtitle = subtitleCopy(report),
            verdict = dangerousAppsVerdictCopy(report),
            summary = dangerousAppsSummaryCopy(report),
            headerFacts = headerFactsCopy(report),
            hmaAlert = dangerousAppsHmaAlertCopy(report),
            packageItems = dangerousAppsPackageItemsCopy(report),
            contextRows = dangerousAppsContextRowsCopy(report),
            impactRows = listOf(dangerousAppsImpactRowCopy(report)),
            methodRows = dangerousAppsMethodRowsCopy(report),
            packageHistory = dangerousAppsHistoryCopy(report),
            targetsDialog = dangerousAppsTargetsDialogCopy(report),
            sections = sections,
            noPackageHits = message(DangerousAppsCopyKey.NO_PACKAGE_HITS),
            viewTargetsAction = message(DangerousAppsCopyKey.ACTION_VIEW_TARGETS, count(report.targets.size)),
        )
    }

    private fun subtitleCopy(report: DangerousAppsReport): UiText {
        val base = plural(DangerousAppsCopyKey.SUBTITLE_TARGETS, report.targets.size, count(report.targets.size))
        return when (report.packageVisibility) {
            DangerousPackageVisibility.FULL -> if (report.packageManagerVisibleCount > 0) {
                message(
                    DangerousAppsCopyKey.SUBTITLE_FULL_VISIBLE,
                    nested(base),
                    count(report.packageManagerVisibleCount),
                )
            } else {
                message(DangerousAppsCopyKey.SUBTITLE_FULL, nested(base))
            }
            DangerousPackageVisibility.RESTRICTED -> if (report.packageManagerVisibleCount > 0) {
                message(
                    DangerousAppsCopyKey.SUBTITLE_SCOPED_VISIBLE,
                    nested(base),
                    count(report.packageManagerVisibleCount),
                )
            } else {
                message(DangerousAppsCopyKey.SUBTITLE_SCOPED, nested(base))
            }
            DangerousPackageVisibility.UNKNOWN -> base
        }
    }

    private fun headerFactsCopy(report: DangerousAppsReport): List<DangerousAppsHeaderFactCopy> {
        if (report.stage != DangerousAppsStage.READY) {
            val value = message(
                if (report.stage == DangerousAppsStage.LOADING) {
                    DangerousAppsCopyKey.VALUE_PENDING
                } else {
                    DangerousAppsCopyKey.VALUE_UNAVAILABLE
                },
            )
            return listOf(
                DangerousAppsHeaderFact.RUNTIME,
                DangerousAppsHeaderFact.PM,
                DangerousAppsHeaderFact.HITS,
                DangerousAppsHeaderFact.HIDDEN,
            ).map { fact ->
                DangerousAppsHeaderFactCopy(fact, message(fact.copyKey()), value, report.toDetectorStatus())
            }
        }
        val runtime = dangerousAppsRuntimeHeaderCopy(report)
        return listOf(
            DangerousAppsHeaderFactCopy(
                fact = DangerousAppsHeaderFact.RUNTIME,
                label = message(DangerousAppsHeaderFact.RUNTIME.copyKey()),
                value = runtime.value,
                status = runtime.status,
            ),
            DangerousAppsHeaderFactCopy(
                fact = DangerousAppsHeaderFact.PM,
                label = message(DangerousAppsHeaderFact.PM.copyKey()),
                value = visibilityFactValueCopy(report),
                status = dangerousAppsVisibilityStatus(report),
            ),
            DangerousAppsHeaderFactCopy(
                fact = DangerousAppsHeaderFact.HITS,
                label = message(DangerousAppsHeaderFact.HITS.copyKey()),
                value = message(DangerousAppsCopyKey.VALUE_COUNT, count(report.detectedCount)),
                status = if (report.detectedCount > 0) DetectorStatus.warning() else DetectorStatus.allClear(),
            ),
            DangerousAppsHeaderFactCopy(
                fact = DangerousAppsHeaderFact.HIDDEN,
                label = message(DangerousAppsHeaderFact.HIDDEN.copyKey()),
                value = message(DangerousAppsCopyKey.VALUE_COUNT, count(report.hiddenCount)),
                status = if (report.hiddenCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
            ),
        )
    }

    private fun visibilityFactValueCopy(report: DangerousAppsReport): UiText {
        val base = message(
            when (report.packageVisibility) {
                DangerousPackageVisibility.FULL -> DangerousAppsCopyKey.HEADER_PM_FULL
                DangerousPackageVisibility.RESTRICTED -> DangerousAppsCopyKey.HEADER_PM_SCOPED
                DangerousPackageVisibility.UNKNOWN -> DangerousAppsCopyKey.VALUE_PENDING
            },
        )
        return if (report.packageManagerVisibleCount > 0) {
            message(DangerousAppsCopyKey.HEADER_PM_WITH_COUNT, nested(base), count(report.packageManagerVisibleCount))
        } else {
            base
        }
    }
}
