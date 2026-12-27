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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage

/** Localizes the Scan summary section. */
internal class CustomRomScanCopyMapper {

    fun map(report: CustomRomReport): List<CustomRomRowCopy> = when (report.stage) {
        CustomRomStage.LOADING -> placeholderRows(
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = message(CustomRomCopyKey.VALUE_PENDING),
        )
        CustomRomStage.FAILED -> placeholderRows(
            status = DetectorStatus.info(InfoKind.ERROR),
            value = message(CustomRomCopyKey.VALUE_ERROR),
        )
        CustomRomStage.READY -> readyRows(report)
    }

    private fun readyRows(report: CustomRomReport): List<CustomRomRowCopy> {
        val support = DetectorStatus.info(InfoKind.SUPPORT)
        val rows = mutableListOf<CustomRomRowCopy>()
        rows += countRow(CustomRomCopyKey.LABEL_PROPERTIES_CHECKED, report.checkedPropertyCount)
        rows += countRow(CustomRomCopyKey.LABEL_BUILD_FIELDS_CHECKED, report.checkedBuildFieldCount)
        rows += if (report.propertyAreaAvailable) {
            countRow(CustomRomCopyKey.LABEL_MODIFICATION_PROPS_CHECKED, report.checkedModificationPropertyCount)
        } else {
            unavailableRow(CustomRomCopyKey.LABEL_MODIFICATION_PROPS_CHECKED)
        }
        rows += when {
            !report.propertyAreaAvailable -> unavailableRow(CustomRomCopyKey.LABEL_PROP_AREA_CONTEXTS)
            report.propertyAreaContextCount > 0 -> countRow(
                CustomRomCopyKey.LABEL_PROP_AREA_CONTEXTS,
                report.propertyAreaContextCount,
                DetectorStatus.allClear(),
            )
            else -> countRow(CustomRomCopyKey.LABEL_PROP_AREA_CONTEXTS, report.propertyAreaContextCount)
        }
        rows += if (report.propertyAreaAvailable) {
            countRow(
                CustomRomCopyKey.LABEL_PROP_AREA_ANOMALIES,
                report.propertyAreaAnomalyCount,
                if (report.propertyAreaAnomalyCount > 0) DetectorStatus.warning() else DetectorStatus.allClear(),
            )
        } else {
            unavailableRow(CustomRomCopyKey.LABEL_PROP_AREA_ANOMALIES)
        }
        rows += if (report.propertyAreaAvailable) {
            countRow(
                CustomRomCopyKey.LABEL_PROP_ITEM_ANOMALIES,
                report.propertyAreaItemAnomalyCount,
                if (report.propertyAreaItemAnomalyCount > 0) DetectorStatus.warning() else DetectorStatus.allClear(),
            )
        } else {
            unavailableRow(CustomRomCopyKey.LABEL_PROP_ITEM_ANOMALIES)
        }
        rows += countRow(CustomRomCopyKey.LABEL_PACKAGES_CHECKED, report.checkedPackageCount)
        rows += when (report.packageVisibility) {
            CustomRomPackageVisibility.FULL -> CustomRomRowCopy(
                message(CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY),
                message(CustomRomCopyKey.VALUE_FULL),
                DetectorStatus.allClear(),
            )
            CustomRomPackageVisibility.RESTRICTED -> CustomRomRowCopy(
                message(CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY),
                message(CustomRomCopyKey.VALUE_SCOPED),
                support,
            )
            CustomRomPackageVisibility.UNKNOWN -> CustomRomRowCopy(
                message(CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY),
                message(CustomRomCopyKey.VALUE_UNKNOWN),
                support,
            )
        }
        rows += countRow(CustomRomCopyKey.LABEL_NAMED_SERVICES_CHECKED, report.checkedServiceCount)
        rows += countRow(CustomRomCopyKey.LABEL_SERVICES_LISTED, report.listedServiceCount)
        rows += CustomRomRowCopy(
            message(CustomRomCopyKey.LABEL_NATIVE_LIBRARY),
            if (report.nativeAvailable) {
                message(CustomRomCopyKey.VALUE_LOADED)
            } else {
                message(CustomRomCopyKey.VALUE_UNAVAILABLE)
            },
            if (report.nativeAvailable) DetectorStatus.allClear() else support,
        )
        return rows
    }

    private fun countRow(
        label: CustomRomCopyKey,
        value: Int,
        status: DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT),
    ): CustomRomRowCopy = CustomRomRowCopy(
        label = message(label),
        value = literal(value.toString()),
        status = status,
    )

    private fun unavailableRow(label: CustomRomCopyKey): CustomRomRowCopy = CustomRomRowCopy(
        label = message(label),
        value = message(CustomRomCopyKey.VALUE_UNAVAILABLE),
        status = DetectorStatus.info(InfoKind.SUPPORT),
        detail = listOf(message(CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE)),
    )

    private fun placeholderRows(status: DetectorStatus, value: UiText): List<CustomRomRowCopy> =
        SCAN_LABELS.map { label -> CustomRomRowCopy(message(label), value, status) }

    private companion object {
        val SCAN_LABELS = listOf(
            CustomRomCopyKey.LABEL_PROPERTIES_CHECKED,
            CustomRomCopyKey.LABEL_BUILD_FIELDS_CHECKED,
            CustomRomCopyKey.LABEL_MODIFICATION_PROPS_CHECKED,
            CustomRomCopyKey.LABEL_PROP_AREA_CONTEXTS,
            CustomRomCopyKey.LABEL_PROP_AREA_ANOMALIES,
            CustomRomCopyKey.LABEL_PROP_ITEM_ANOMALIES,
            CustomRomCopyKey.LABEL_PACKAGES_CHECKED,
            CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY,
            CustomRomCopyKey.LABEL_NAMED_SERVICES_CHECKED,
            CustomRomCopyKey.LABEL_SERVICES_LISTED,
            CustomRomCopyKey.LABEL_NATIVE_LIBRARY,
        )
    }
}
