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

package com.eltavine.duckdetector.features.rootmanagers.presentation.copy

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersStage
import com.eltavine.duckdetector.features.rootmanagers.domain.toDetectorStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy

/** Typed copy for header facts, impact scope and detection-method rows. */
internal class RootManagersOverviewCopyMapper(
    private val rows: RootManagersRowsCopyMapper,
) {
    fun headerFacts(report: RootManagersReport): List<RootManagersDetailRowCopy> {
        if (report.stage != RootManagersStage.READY) {
            val value = message(
                if (report.stage == RootManagersStage.LOADING) {
                    RootManagersCopyKey.VALUE_PENDING
                } else {
                    RootManagersCopyKey.VALUE_UNAVAILABLE
                },
            )
            val status = report.toDetectorStatus()
            return listOf(
                RootManagersCopyKey.LABEL_MATCHES,
                RootManagersCopyKey.LABEL_CONCEALED,
                RootManagersCopyKey.LABEL_APPS_CHECKED,
                RootManagersCopyKey.LABEL_PROFILES,
            ).map { label -> RootManagersDetailRowCopy(message(label), value, status) }
        }
        val support = DetectorStatus.info(InfoKind.SUPPORT)
        val matches = when {
            report.entries.isNotEmpty() -> report.toDetectorStatus()
            report.complete -> DetectorStatus.allClear()
            else -> support
        }
        val concealed = report.entries.count { it.concealed }
        return listOf(
            RootManagersDetailRowCopy(message(RootManagersCopyKey.LABEL_MATCHES), countText(report.entries.size), matches),
            RootManagersDetailRowCopy(
                message(RootManagersCopyKey.LABEL_CONCEALED),
                countText(concealed),
                if (concealed > 0) DetectorStatus.danger() else if (report.complete) DetectorStatus.allClear() else support,
            ),
            RootManagersDetailRowCopy(
                message(RootManagersCopyKey.LABEL_APPS_CHECKED),
                countText(report.appsChecked),
                support,
            ),
            RootManagersDetailRowCopy(
                message(RootManagersCopyKey.LABEL_PROFILES),
                message(
                    RootManagersCopyKey.VALUE_COUNT_OF_COUNT,
                    countArg(report.profilesSearched),
                    countArg(report.profileScans.size),
                ),
                support,
            ),
        )
    }

    fun impactRows(report: RootManagersReport): List<RootManagersDetailRowCopy> = listOf(
        RootManagersDetailRowCopy(
            label = message(RootManagersCopyKey.LABEL_EVIDENCE_SCOPE),
            value = message(
                when {
                    report.entries.any { it.concealed } -> RootManagersCopyKey.VALUE_EVIDENCE_PRESENCE_CONCEALED
                    report.entries.any { it.confidence != RootManagerConfidence.LOW } ->
                        RootManagersCopyKey.VALUE_EVIDENCE_MANAGER_PRESENCE
                    report.entries.isNotEmpty() -> RootManagersCopyKey.VALUE_EVIDENCE_WEAK_ANCHORS_ONLY
                    report.complete -> RootManagersCopyKey.VALUE_EVIDENCE_NO_CATALOG_MATCH
                    else -> RootManagersCopyKey.VALUE_EVIDENCE_COVERAGE_INCOMPLETE
                },
            ),
            status = report.toDetectorStatus(),
            detail = message(RootManagersCopyKey.DETAIL_EVIDENCE_SCOPE),
        ),
    )

    fun methodRows(report: RootManagersReport): List<RootManagersDetailRowCopy> {
        if (report.stage != RootManagersStage.READY) {
            val value = message(
                if (report.stage == RootManagersStage.LOADING) {
                    RootManagersCopyKey.VALUE_PENDING
                } else {
                    RootManagersCopyKey.VALUE_UNAVAILABLE
                },
            )
            val status = report.toDetectorStatus()
            return listOf(
                RootManagersCopyKey.LABEL_LAUNCHER_ENUMERATION,
                RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES,
                RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES,
                RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE,
            ).map { label -> RootManagersDetailRowCopy(message(label), value, status) }
        }
        val coverage = report.coverage
        return listOf(
            RootManagersDetailRowCopy(
                label = message(RootManagersCopyKey.LABEL_LAUNCHER_ENUMERATION),
                value = rows.enumerationValue(report.enumerationState),
                status = rows.enumerationStatus(report.enumerationState),
                detail = message(RootManagersCopyKey.DETAIL_ACCESSIBLE_PROFILES),
            ),
            RootManagersDetailRowCopy(
                label = message(RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES),
                value = rows.readFailed(coverage.certificatesRead, coverage.certificateReadFailures),
                status = when {
                    report.entries.any { it.matchedCertificate != null } -> DetectorStatus.warning()
                    coverage.certificatesUnavailable -> DetectorStatus.info(InfoKind.ERROR)
                    coverage.certificateReadFailures > 0 || coverage.certificatesRead == 0 ->
                        DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
                detail = message(RootManagersCopyKey.DETAIL_SIGNING_FINGERPRINTS),
            ),
            RootManagersDetailRowCopy(
                label = message(RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES),
                value = rows.readFailed(coverage.payloadDirectoriesRead, coverage.payloadDirectoryFailures),
                status = when {
                    report.entries.any { it.matchedPayloads.isNotEmpty() } -> DetectorStatus.warning()
                    coverage.payloadDirectoryFailures > 0 || coverage.payloadDirectoriesRead == 0 ->
                        DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
                detail = message(RootManagersCopyKey.DETAIL_VISIBLE_PAYLOADS),
            ),
        ) + installerCanaryRowsCopy(report.installerCanary).take(1)
    }
}
