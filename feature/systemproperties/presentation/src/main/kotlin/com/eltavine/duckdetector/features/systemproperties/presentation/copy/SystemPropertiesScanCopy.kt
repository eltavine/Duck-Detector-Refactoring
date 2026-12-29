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
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

internal fun buildScanRowsCopy(report: SystemPropertiesReport): List<SystemPropertiesRowCopy> {
    if (report.stage != SystemPropertiesStage.READY) {
        val value = if (report.stage == SystemPropertiesStage.FAILED) Key.VALUE_ERROR else Key.VALUE_PENDING
        val status = if (report.stage == SystemPropertiesStage.FAILED) {
            DetectorStatus.info(InfoKind.ERROR)
        } else {
            DetectorStatus.info(InfoKind.SUPPORT)
        }
        return SCAN_KEYS.map { scanRow(it, Text.message(value), status) }
    }
    val support = DetectorStatus.info(InfoKind.SUPPORT)
    val clear = DetectorStatus.allClear()
    val crossChecks = report.crossCheckSignals
    return listOf(
        scanRow(Key.SCAN_RULES_CHECKED, Text.number(report.checkedRuleCount), support),
        scanRow(Key.SCAN_RULES_OBSERVED, Text.number(report.observedRuleCount), if (report.observedRuleCount > 0) clear else support),
        scanRow(Key.SCAN_REFLECTION_HITS, Text.number(report.reflectionHitCount), if (report.reflectionHitCount > 0) clear else support),
        scanRow(Key.SCAN_GETPROP_HITS, Text.number(report.getpropHitCount), if (report.getpropHitCount > 0) clear else support),
        scanRow(Key.SCAN_JVM_HITS, Text.number(report.jvmHitCount), support),
        scanRow(Key.SCAN_NATIVE_HITS, Text.number(report.nativeHitCount), if (report.nativeHitCount > 0) clear else support),
        scanRow(Key.SCAN_BOOT_RAW, Text.number(report.bootParamHitCount), if (report.bootParamHitCount > 0) clear else support),
        scanRow(Key.SCAN_PROP_AREAS_SCANNED, Text.number(report.propAreaContextCount), if (report.propAreaAvailable) clear else support),
        scanRow(
            Key.SCAN_PROP_AREA_HOLES,
            Text.number(report.propAreaHoleCount),
            when {
                report.hasDangerPropAreaHole -> DetectorStatus.danger()
                report.propAreaHoleCount > 0 -> DetectorStatus.warning()
                report.propAreaAvailable -> clear
                else -> support
            },
        ),
        scanRow(
            Key.SCAN_SOURCE_MISMATCHES,
            Text.number(report.sourceMismatchCount),
            when {
                report.dangerSignals.any { it.category == SystemPropertyCategory.SOURCE_CONSISTENCY } -> DetectorStatus.danger()
                report.sourceMismatchCount > 0 -> DetectorStatus.warning()
                else -> clear
            },
        ),
        scanRow(
            Key.SCAN_CROSS_CHECKS,
            Text.number(crossChecks.size),
            when {
                crossChecks.any { it.severity == SystemPropertySeverity.DANGER } -> DetectorStatus.danger()
                crossChecks.isNotEmpty() -> DetectorStatus.warning()
                else -> clear
            },
        ),
        scanRow(Key.SCAN_INFO_PROPS, Text.number(report.infoPropertyCount), if (report.infoPropertyCount > 0) clear else support),
    )
}

private fun scanRow(key: Key, value: UiText, status: DetectorStatus): SystemPropertiesRowCopy =
    SystemPropertiesRowCopy(label = Text.message(key), value = value, status = status)

private val SCAN_KEYS = listOf(
    Key.SCAN_RULES_CHECKED,
    Key.SCAN_RULES_OBSERVED,
    Key.SCAN_REFLECTION_HITS,
    Key.SCAN_GETPROP_HITS,
    Key.SCAN_JVM_HITS,
    Key.SCAN_NATIVE_HITS,
    Key.SCAN_BOOT_RAW,
    Key.SCAN_PROP_AREAS_SCANNED,
    Key.SCAN_PROP_AREA_HOLES,
    Key.SCAN_SOURCE_MISMATCHES,
    Key.SCAN_CROSS_CHECKS,
    Key.SCAN_INFO_PROPS,
)
