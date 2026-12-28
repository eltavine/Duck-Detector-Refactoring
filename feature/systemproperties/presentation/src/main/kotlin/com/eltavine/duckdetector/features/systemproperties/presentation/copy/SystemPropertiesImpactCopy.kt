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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

internal fun buildImpactItemsCopy(report: SystemPropertiesReport): List<SystemPropertiesImpactCopy> =
    when (report.stage) {
        SystemPropertiesStage.LOADING -> listOf(
            SystemPropertiesImpactCopy(Text.message(Key.IMPACT_LOADING), DetectorStatus.info(InfoKind.SUPPORT)),
        )
        SystemPropertiesStage.FAILED -> listOf(
            SystemPropertiesImpactCopy(
                Text.failureText(
                    report,
                    noEvidence = Key.IMPACT_NO_EVIDENCE,
                    scanFailed = Key.IMPACT_SCAN_FAILED,
                    fallback = Key.IMPACT_FAILED_FALLBACK,
                ),
                DetectorStatus.info(InfoKind.ERROR),
            ),
        )
        SystemPropertiesStage.READY -> readyImpactItems(report)
    }

private fun readyImpactItems(report: SystemPropertiesReport): List<SystemPropertiesImpactCopy> = buildList {
    val crossChecks = report.crossCheckSignals
    if (crossChecks.isNotEmpty()) {
        add(
            SystemPropertiesImpactCopy(
                Text.message(Key.IMPACT_CROSS_CHECK),
                if (crossChecks.any { it.severity == SystemPropertySeverity.DANGER }) {
                    DetectorStatus.danger()
                } else {
                    DetectorStatus.warning()
                },
            ),
        )
    }
    if (report.propAreaHoleCount > 0) {
        add(
            SystemPropertiesImpactCopy(
                Text.message(Key.IMPACT_RAW_HOLE),
                if (report.hasDangerPropAreaHole) DetectorStatus.danger() else DetectorStatus.warning(),
            ),
        )
    }
    if (report.sourceMismatchCount > 0) {
        add(
            SystemPropertiesImpactCopy(
                Text.message(Key.IMPACT_API_MISMATCH),
                if (report.dangerSignals.any { it.category == SystemPropertyCategory.SOURCE_CONSISTENCY }) {
                    DetectorStatus.danger()
                } else {
                    DetectorStatus.warning()
                },
            ),
        )
    }
    if (isEmpty()) {
        add(
            if (report.hasReducedCoverage()) {
                SystemPropertiesImpactCopy(Text.message(Key.IMPACT_REDUCED), DetectorStatus.info(InfoKind.SUPPORT))
            } else {
                SystemPropertiesImpactCopy(Text.message(Key.IMPACT_CLEAR), DetectorStatus.allClear())
            },
        )
    }
    add(SystemPropertiesImpactCopy(Text.message(Key.IMPACT_CAVEAT), DetectorStatus.info(InfoKind.SUPPORT)))
}

internal val SystemPropertiesReport.crossCheckSignals: List<SystemPropertySignal>
    get() = propertySignals.filter { it.category == SystemPropertyCategory.PROPERTY_CONSISTENCY }

internal val SystemPropertiesReport.hasDangerPropAreaHole: Boolean
    get() = propAreaSignals.any { it.severity == SystemPropertySeverity.DANGER }
