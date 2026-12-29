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

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerAnchor
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerEntry
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersEnumerationState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersProfileScan
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersStage
import com.eltavine.duckdetector.features.rootmanagers.domain.toDetectorStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.RootManagersRows
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy

/** Typed copy for entry, profile and scan rows; hidden diagnostics reuse raw canonical evidence. */
internal class RootManagersRowsCopyMapper {
    private val rawRows = RootManagersRows()
    private val issueCopy = RootManagersIssueCopyMapper()

    fun entryRow(entry: RootManagerEntry): RootManagersDetailRowCopy = RootManagersDetailRowCopy(
        label = UiText.Literal("${entry.displayName} (${entry.packageName})"),
        value = message(confidenceKey(entry.confidence)),
        status = entryStatus(entry),
        detail = entryDetail(entry),
        hiddenCopyText = rawRows.entryDiagnostics(entry),
    )

    fun profileRow(scan: RootManagersProfileScan, matched: List<RootManagerEntry>): RootManagersDetailRowCopy {
        val searched = scan.state == ProfileScanState.SEARCHED
        val value = when (scan.state) {
            ProfileScanState.SEARCHED -> if (matched.isEmpty()) {
                message(RootManagersCopyKey.PROFILE_VALUE_SEARCHED, countArg(scan.appsChecked))
            } else {
                message(
                    RootManagersCopyKey.PROFILE_VALUE_SEARCHED_MATCHED,
                    countArg(scan.appsChecked),
                    countArg(matched.size),
                )
            }
            ProfileScanState.EMPTY -> message(RootManagersCopyKey.VALUE_NOT_OBSERVED)
            ProfileScanState.DENIED -> message(RootManagersCopyKey.VALUE_DENIED)
        }
        val status = when {
            !searched || matched.isEmpty() -> when (scan.state) {
                ProfileScanState.SEARCHED -> DetectorStatus.allClear()
                ProfileScanState.EMPTY -> DetectorStatus.info(InfoKind.SUPPORT)
                ProfileScanState.DENIED -> DetectorStatus.info(InfoKind.ERROR)
            }
            matched.any { it.concealed } -> DetectorStatus.danger()
            matched.any { it.confidence != RootManagerConfidence.LOW } -> DetectorStatus.warning()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
        return RootManagersDetailRowCopy(
            label = message(RootManagersCopyKey.LABEL_USER, countArg(scan.profileUserId)),
            value = value,
            status = status,
            hiddenCopyText = rawRows.profileDiagnostics(scan),
        )
    }

    fun scanRows(report: RootManagersReport): List<RootManagersDetailRowCopy> {
        if (report.stage != RootManagersStage.READY) return emptyList()
        val diagnostics = rawRows.enumerationDiagnostics(report)
        val coverage = report.coverage
        fun row(
            label: RootManagersCopyKey,
            value: UiText,
            status: DetectorStatus,
            detail: UiText? = null,
        ) = RootManagersDetailRowCopy(
            label = message(label),
            value = value,
            status = status,
            detail = detail,
            detailMonospace = detail != null,
            hiddenCopyText = diagnostics,
        )
        val allProfilesSearched = report.profileScans.all { it.state == ProfileScanState.SEARCHED }
        return buildList {
            addAll(installerCanaryRowsCopy(report.installerCanary))
            add(row(RootManagersCopyKey.LABEL_ENUMERATION, enumerationValue(report.enumerationState),
                enumerationStatus(report.enumerationState)))
            add(row(
                label = RootManagersCopyKey.LABEL_PROFILES_SEARCHED,
                value = message(
                    RootManagersCopyKey.VALUE_COUNT_OF_COUNT,
                    countArg(report.profilesSearched),
                    countArg(report.profileScans.size),
                ),
                status = if (allProfilesSearched) DetectorStatus.allClear() else DetectorStatus.info(InfoKind.SUPPORT),
            ))
            add(row(RootManagersCopyKey.LABEL_APPS_CHECKED, countText(report.appsChecked), DetectorStatus.allClear()))
            add(row(
                label = RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES,
                value = readFailed(coverage.certificatesRead, coverage.certificateReadFailures),
                status = when {
                    coverage.certificatesUnavailable -> DetectorStatus.info(InfoKind.ERROR)
                    coverage.certificateReadFailures > 0 -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
            ))
            add(row(
                label = RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES,
                value = readFailed(coverage.payloadDirectoriesRead, coverage.payloadDirectoryFailures),
                status = if (coverage.payloadDirectoryFailures > 0) {
                    DetectorStatus.info(InfoKind.SUPPORT)
                } else {
                    DetectorStatus.allClear()
                },
            ))
            add(row(RootManagersCopyKey.LABEL_PACKAGE_VISIBILITY, visibilityValue(coverage.packageVisibility),
                visibilityStatus(coverage.packageVisibility)))
            add(row(RootManagersCopyKey.LABEL_LAUNCHER_SELF_CHECK, selfCheckValue(coverage.callerSelfObserved),
                selfCheckStatus(coverage.callerSelfObserved)))
            add(row(RootManagersCopyKey.LABEL_MATCHED_APPS, countText(report.entries.size), report.toDetectorStatus()))
            if (report.issues.isNotEmpty()) {
                add(row(
                    label = RootManagersCopyKey.LABEL_ISSUES,
                    value = countText(report.issues.size),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    detail = issueCopy.detail(report),
                ))
            }
        }
    }

    fun enumerationValue(state: RootManagersEnumerationState): UiText = message(
        when (state) {
            RootManagersEnumerationState.EVALUATED -> RootManagersCopyKey.VALUE_SEARCHED
            RootManagersEnumerationState.UNAVAILABLE -> RootManagersCopyKey.VALUE_UNAVAILABLE
            RootManagersEnumerationState.UNDECIDABLE -> RootManagersCopyKey.VALUE_NO_PROFILES
        },
    )

    fun enumerationStatus(state: RootManagersEnumerationState): DetectorStatus = when (state) {
        RootManagersEnumerationState.EVALUATED -> DetectorStatus.allClear()
        RootManagersEnumerationState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
        RootManagersEnumerationState.UNDECIDABLE -> DetectorStatus.info(InfoKind.SUPPORT)
    }

    private fun entryDetail(entry: RootManagerEntry): UiText {
        val anchors = entry.anchors.sortedBy { it.ordinal }.map { anchor -> message(anchorKey(anchor)) }
        val signed = entry.matchedCertificate?.let {
            TextArg.Nested(message(RootManagersCopyKey.ENTRY_SIGNED_WITH_KEY, TextArg.Literal(entry.family.displayName)))
        } ?: TextArg.Literal("")
        val payload = if (entry.matchedPayloads.isEmpty()) TextArg.Literal("") else TextArg.Nested(
            message(
                RootManagersCopyKey.ENTRY_PAYLOAD,
                TextArg.Literal(entry.matchedPayloads.joinToString(", ")),
            ),
        )
        val hidden = if (entry.hidesLauncherIcon) {
            TextArg.Nested(message(RootManagersCopyKey.ENTRY_ICON_HIDDEN))
        } else {
            TextArg.Literal("")
        }
        val anchorList: UiText = if (anchors.isEmpty()) UiText.Literal("") else joinCopyList(anchors)
        return message(
            RootManagersCopyKey.ENTRY_DETAIL,
            countArg(entry.profileUserId),
            TextArg.Nested(anchorList),
            signed,
            payload,
            hidden,
        )
    }

    private fun confidenceKey(confidence: RootManagerConfidence): RootManagersCopyKey = when (confidence) {
        RootManagerConfidence.HIGH -> RootManagersCopyKey.CONFIDENCE_HIGH
        RootManagerConfidence.MEDIUM -> RootManagersCopyKey.CONFIDENCE_MEDIUM
        RootManagerConfidence.LOW -> RootManagersCopyKey.CONFIDENCE_LOW
    }

    private fun anchorKey(anchor: RootManagerAnchor): RootManagersCopyKey = when (anchor) {
        RootManagerAnchor.SIGNING_CERTIFICATE -> RootManagersCopyKey.ANCHOR_SIGNING_CERTIFICATE
        RootManagerAnchor.NATIVE_PAYLOAD -> RootManagersCopyKey.ANCHOR_NATIVE_PAYLOAD
        RootManagerAnchor.PACKAGE_NAME -> RootManagersCopyKey.ANCHOR_PACKAGE_NAME
        RootManagerAnchor.APPLICATION_CLASS -> RootManagersCopyKey.ANCHOR_APPLICATION_CLASS
        RootManagerAnchor.APPLICATION_CLASS_NAME -> RootManagersCopyKey.ANCHOR_APPLICATION_CLASS_NAME
        RootManagerAnchor.ZYGOTE_PRELOAD -> RootManagersCopyKey.ANCHOR_ZYGOTE_PRELOAD
        RootManagerAnchor.LABEL -> RootManagersCopyKey.ANCHOR_LABEL
        RootManagerAnchor.LAUNCHER_CLASS -> RootManagersCopyKey.ANCHOR_LAUNCHER_CLASS
    }

    private fun entryStatus(entry: RootManagerEntry): DetectorStatus = when {
        entry.concealed -> DetectorStatus.danger()
        entry.confidence == RootManagerConfidence.LOW -> DetectorStatus.info(InfoKind.SUPPORT)
        else -> DetectorStatus.warning()
    }

    fun readFailed(read: Int, failed: Int): UiText = message(
        RootManagersCopyKey.VALUE_COUNT_READ_FAILED,
        countArg(read),
        countArg(failed),
    )

    private fun visibilityValue(visibility: InstalledPackageVisibility): UiText = message(
        when (visibility) {
            InstalledPackageVisibility.FULL -> RootManagersCopyKey.VALUE_FULL
            InstalledPackageVisibility.RESTRICTED -> RootManagersCopyKey.VALUE_FILTERED
            InstalledPackageVisibility.UNKNOWN -> RootManagersCopyKey.VALUE_UNKNOWN
        },
    )

    private fun visibilityStatus(visibility: InstalledPackageVisibility): DetectorStatus = when (visibility) {
        InstalledPackageVisibility.FULL -> DetectorStatus.allClear()
        InstalledPackageVisibility.RESTRICTED -> DetectorStatus.info(InfoKind.SUPPORT)
        InstalledPackageVisibility.UNKNOWN -> DetectorStatus.info(InfoKind.ERROR)
    }

    private fun selfCheckValue(observed: Boolean?): UiText = message(
        when (observed) {
            true -> RootManagersCopyKey.VALUE_OBSERVED
            false -> RootManagersCopyKey.VALUE_MISSING
            null -> RootManagersCopyKey.VALUE_NOT_APPLICABLE
        },
    )

    private fun selfCheckStatus(observed: Boolean?): DetectorStatus = when (observed) {
        true -> DetectorStatus.allClear()
        false -> DetectorStatus.info(InfoKind.ERROR)
        null -> DetectorStatus.info(InfoKind.SUPPORT)
    }
}
