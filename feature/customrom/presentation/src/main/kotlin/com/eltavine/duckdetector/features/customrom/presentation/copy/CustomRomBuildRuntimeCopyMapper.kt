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
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage

/** Localizes the Build and Runtime signal sections. */
internal class CustomRomBuildRuntimeCopyMapper {

    fun buildRows(report: CustomRomReport): List<CustomRomRowCopy> = when (report.stage) {
        CustomRomStage.LOADING -> placeholderRows(
            labels = listOf(
                CustomRomCopyKey.LABEL_SYSTEM_PROPERTIES,
                CustomRomCopyKey.LABEL_BUILD_FIELDS,
            ),
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = message(CustomRomCopyKey.VALUE_PENDING),
        )
        CustomRomStage.FAILED -> placeholderRows(
            labels = listOf(
                CustomRomCopyKey.LABEL_SYSTEM_PROPERTIES,
                CustomRomCopyKey.LABEL_BUILD_FIELDS,
            ),
            status = DetectorStatus.info(InfoKind.ERROR),
            value = message(CustomRomCopyKey.VALUE_ERROR),
        )
        CustomRomStage.READY -> readyBuildRows(report)
    }

    fun runtimeRows(report: CustomRomReport): List<CustomRomRowCopy> = when (report.stage) {
        CustomRomStage.LOADING -> placeholderRows(
            labels = listOf(
                CustomRomCopyKey.LABEL_PACKAGES,
                CustomRomCopyKey.LABEL_SERVICES,
                CustomRomCopyKey.LABEL_REFLECTION,
            ),
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = message(CustomRomCopyKey.VALUE_PENDING),
        )
        CustomRomStage.FAILED -> placeholderRows(
            labels = listOf(
                CustomRomCopyKey.LABEL_PACKAGES,
                CustomRomCopyKey.LABEL_SERVICES,
                CustomRomCopyKey.LABEL_REFLECTION,
            ),
            status = DetectorStatus.info(InfoKind.ERROR),
            value = message(CustomRomCopyKey.VALUE_ERROR),
        )
        CustomRomStage.READY -> readyRuntimeRows(report)
    }

    private fun readyBuildRows(report: CustomRomReport): List<CustomRomRowCopy> = buildList {
        if (report.propertyFindings.isEmpty()) {
            add(CustomRomRowCopy(message(CustomRomCopyKey.LABEL_SYSTEM_PROPERTIES), message(CustomRomCopyKey.VALUE_CLEAN), DetectorStatus.allClear()))
        } else {
            addAll(report.propertyFindings.map { customRomFindingRow(report, it) })
        }
        if (report.buildFindings.isEmpty()) {
            add(CustomRomRowCopy(message(CustomRomCopyKey.LABEL_BUILD_FIELDS), message(CustomRomCopyKey.VALUE_CLEAN), DetectorStatus.allClear()))
        } else {
            addAll(report.buildFindings.map { customRomFindingRow(report, it) })
        }
        if (report.modificationFindings.isEmpty()) {
            val available = report.propertyAreaAvailable
            add(
                CustomRomRowCopy(
                    label = message(CustomRomCopyKey.LABEL_MODIFICATION),
                    value = if (available) message(CustomRomCopyKey.VALUE_CLEAN) else message(CustomRomCopyKey.VALUE_UNAVAILABLE),
                    status = if (available) DetectorStatus.allClear() else DetectorStatus.info(InfoKind.SUPPORT),
                    detail = if (available) {
                        listOf(
                            cleanModificationDetailCopy(
                                checkedModificationPropertyCount = report.checkedModificationPropertyCount,
                                propertyAreaContextCount = report.propertyAreaContextCount,
                            ),
                        )
                    } else {
                        listOf(message(CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE))
                    },
                ),
            )
        } else {
            addAll(report.modificationFindings.map(::modificationFindingRow))
        }
    }

    private fun readyRuntimeRows(report: CustomRomReport): List<CustomRomRowCopy> = buildList {
        if (report.packageFindings.isEmpty()) {
            val support = DetectorStatus.info(InfoKind.SUPPORT)
            add(
                when (report.packageVisibility) {
                    CustomRomPackageVisibility.FULL -> CustomRomRowCopy(
                        message(CustomRomCopyKey.LABEL_PACKAGES),
                        message(CustomRomCopyKey.VALUE_CLEAN),
                        DetectorStatus.allClear(),
                    )
                    CustomRomPackageVisibility.RESTRICTED -> CustomRomRowCopy(
                        message(CustomRomCopyKey.LABEL_PACKAGES),
                        message(CustomRomCopyKey.VALUE_SCOPED),
                        support,
                        listOf(message(CustomRomCopyKey.DETAIL_PACKAGE_SCOPED)),
                    )
                    CustomRomPackageVisibility.UNKNOWN -> CustomRomRowCopy(
                        message(CustomRomCopyKey.LABEL_PACKAGES),
                        message(CustomRomCopyKey.VALUE_UNAVAILABLE),
                        support,
                        listOf(message(CustomRomCopyKey.DETAIL_PACKAGE_UNAVAILABLE)),
                    )
                },
            )
        } else {
            addAll(report.packageFindings.map { customRomFindingRow(report, it) })
        }
        if (report.serviceFindings.isEmpty()) {
            add(
                CustomRomRowCopy(
                    label = message(CustomRomCopyKey.LABEL_SERVICES),
                    value = if (report.serviceScanAvailable) {
                        message(CustomRomCopyKey.VALUE_CLEAN)
                    } else {
                        message(CustomRomCopyKey.VALUE_UNAVAILABLE)
                    },
                    status = if (report.serviceScanAvailable) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                    detail = listOf(
                        if (report.serviceScanAvailable) {
                            message(CustomRomCopyKey.DETAIL_SERVICES_LISTED, count(report.listedServiceCount))
                        } else {
                            message(CustomRomCopyKey.DETAIL_SERVICES_UNAVAILABLE)
                        },
                    ),
                ),
            )
        } else {
            addAll(report.serviceFindings.map { customRomFindingRow(report, it) })
        }
        if (report.reflectionFindings.isEmpty()) {
            add(CustomRomRowCopy(message(CustomRomCopyKey.LABEL_REFLECTION), message(CustomRomCopyKey.VALUE_CLEAN), DetectorStatus.allClear()))
        } else {
            addAll(report.reflectionFindings.map { customRomFindingRow(report, it) })
        }
    }

    private fun modificationFindingRow(finding: CustomRomModificationFinding): CustomRomRowCopy {
        if (finding.copy == null) {
            return CustomRomRowCopy(
                label = literal(finding.signal),
                value = literal(finding.summary),
                status = DetectorStatus.warning(),
                detail = listOf(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.category), raw(finding.detail))),
                detailMonospace = true,
            )
        }
        return CustomRomRowCopy(
            label = literal(finding.signal),
            value = modificationSummaryCopy(finding) ?: literal(finding.summary),
            status = DetectorStatus.warning(),
            detail = listOf(
                message(
                    CustomRomCopyKey.DETAIL_METHOD_COLON,
                    nested(modificationCategoryCopy(finding) ?: literal(finding.category)),
                    nested(modificationDetailCopy(finding)),
                ),
            ),
            detailMonospace = true,
        )
    }

    private fun placeholderRows(
        labels: List<CustomRomCopyKey>,
        status: DetectorStatus,
        value: UiText,
    ): List<CustomRomRowCopy> = labels.map { key ->
        CustomRomRowCopy(label = message(key), value = value, status = status)
    }
}
