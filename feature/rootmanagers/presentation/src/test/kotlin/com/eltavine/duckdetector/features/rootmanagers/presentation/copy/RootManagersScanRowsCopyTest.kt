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
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersCoverage
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersEnumerationState
import com.eltavine.duckdetector.features.rootmanagers.domain.toDetectorStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.RootManagersRows
import com.eltavine.duckdetector.features.rootmanagers.presentation.installerCanaryDiagnostic
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertLiteral
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.completeCoverage
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.count
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.entry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.healthyReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.messageOf
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.scan
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RootManagersScanRowsCopyTest {
    private val mapper = RootManagersRowsCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)

    @Test
    fun loadingAndFailedReportsExposeNoScanRows() {
        assertEquals(0, mapper.scanRows(com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport.loading()).size)
        assertEquals(
            0,
            mapper.scanRows(com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport.failed("E")).size,
        )
    }

    @Test
    fun readyScanRowsCoverCountsStatusesRawIssuesAndHiddenDiagnostics() {
        val report = healthyReport(
            entries = listOf(entry()),
            scans = listOf(scan(0, appsChecked = 20), scan(10, ProfileScanState.EMPTY, appsChecked = 0)),
            coverage = RootManagersCoverage(
                callerSelfObserved = false,
                packageVisibility = InstalledPackageVisibility.RESTRICTED,
                certificatesRead = 0,
                certificateReadFailures = 1,
                payloadDirectoriesRead = 0,
                payloadDirectoryFailures = 2,
            ),
            issues = listOf("first issue", "second issue"),
        )
        val rows = mapper.scanRows(report)

        assertEquals(
            listOf(
                RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE,
                RootManagersCopyKey.LABEL_ENUMERATION,
                RootManagersCopyKey.LABEL_PROFILES_SEARCHED,
                RootManagersCopyKey.LABEL_APPS_CHECKED,
                RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES,
                RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES,
                RootManagersCopyKey.LABEL_PACKAGE_VISIBILITY,
                RootManagersCopyKey.LABEL_LAUNCHER_SELF_CHECK,
                RootManagersCopyKey.LABEL_MATCHED_APPS,
                RootManagersCopyKey.LABEL_ISSUES,
            ),
            rows.map { (it.label as UiText.Message).key },
        )
        val diagnostics = RootManagersRows().enumerationDiagnostics(report)
        val canary = rows[0]
        messageOf(canary.value, RootManagersCopyKey.VALUE_DISABLED)
        assertStatus(support, canary.status)
        assertNull(canary.detail)
        assertEquals(false, canary.detailMonospace)
        assertEquals(installerCanaryDiagnostic(report.installerCanary), canary.hiddenCopyText)

        val enumeration = rows[1]
        messageOf(enumeration.value, RootManagersCopyKey.VALUE_SEARCHED)
        assertStatus(DetectorStatus.allClear(), enumeration.status)
        assertNull(enumeration.detail)
        assertEquals(false, enumeration.detailMonospace)

        val profiles = rows[2]
        val profileValue = messageOf(profiles.value, RootManagersCopyKey.VALUE_COUNT_OF_COUNT)
        assertEquals(listOf(1L, 2L), profileValue.args.map(::count))
        assertStatus(support, profiles.status)

        val apps = rows[3]
        assertEquals(20L, count(messageOf(apps.value, RootManagersCopyKey.COUNT_VALUE).args.single()))
        assertStatus(DetectorStatus.allClear(), apps.status)

        val signing = rows[4]
        val signingValue = messageOf(signing.value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
        assertEquals(listOf(0L, 1L), signingValue.args.map(::count))
        assertStatus(error, signing.status)

        val payloads = rows[5]
        val payloadValue = messageOf(payloads.value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
        assertEquals(listOf(0L, 2L), payloadValue.args.map(::count))
        assertStatus(support, payloads.status)

        messageOf(rows[6].value, RootManagersCopyKey.VALUE_FILTERED)
        assertStatus(support, rows[6].status)
        messageOf(rows[7].value, RootManagersCopyKey.VALUE_MISSING)
        assertStatus(error, rows[7].status)

        val matched = rows[8]
        assertEquals(1L, count(messageOf(matched.value, RootManagersCopyKey.COUNT_VALUE).args.single()))
        assertStatus(report.toDetectorStatus(), matched.status)

        val issues = rows[9]
        assertEquals(2L, count(messageOf(issues.value, RootManagersCopyKey.COUNT_VALUE).args.single()))
        assertStatus(support, issues.status)
        assertLiteral(requireNotNull(issues.detail), "first issue\nsecond issue")
        assertEquals(true, issues.detailMonospace)
        for (row in rows.drop(1)) {
            assertEquals(diagnostics, row.hiddenCopyText)
        }
    }

    @Test
    fun issuesRowAppearsOnlyWhenIssuesExist() {
        val report = healthyReport()
        assertEquals(9, mapper.scanRows(report).size)
        val withIssue = mapper.scanRows(report.copy(issues = listOf("one issue")))
        assertEquals(10, withIssue.size)
        val row = withIssue.last()
        messageOf(row.label, RootManagersCopyKey.LABEL_ISSUES)
        val value = messageOf(row.value, RootManagersCopyKey.COUNT_VALUE)
        assertEquals(1L, count(value.args.single()))
        assertStatus(support, row.status)
        assertLiteral(requireNotNull(row.detail), "one issue")
        assertEquals(true, row.detailMonospace)
    }

    @Test
    fun enumerationValueAndStatusCoverAllStates() {
        val expectations = listOf(
            Triple(RootManagersEnumerationState.EVALUATED, RootManagersCopyKey.VALUE_SEARCHED, DetectorStatus.allClear()),
            Triple(RootManagersEnumerationState.UNAVAILABLE, RootManagersCopyKey.VALUE_UNAVAILABLE, error),
            Triple(RootManagersEnumerationState.UNDECIDABLE, RootManagersCopyKey.VALUE_NO_PROFILES, support),
        )
        for ((state, key, status) in expectations) {
            val value = messageOf(mapper.enumerationValue(state), key)
            assertEquals(0, value.args.size)
            assertStatus(status, mapper.enumerationStatus(state))
        }
    }

    @Test
    fun visibilityAndSelfCheckCoverEveryTypedBranch() {
        val visibility = listOf(
            Triple(InstalledPackageVisibility.FULL, RootManagersCopyKey.VALUE_FULL, DetectorStatus.allClear()),
            Triple(InstalledPackageVisibility.RESTRICTED, RootManagersCopyKey.VALUE_FILTERED, support),
            Triple(InstalledPackageVisibility.UNKNOWN, RootManagersCopyKey.VALUE_UNKNOWN, error),
        )
        for ((value, key, status) in visibility) {
            val report = healthyReport(coverage = completeCoverage().copy(packageVisibility = value))
            val row = row(report, RootManagersCopyKey.LABEL_PACKAGE_VISIBILITY)
            messageOf(row.value, key)
            assertStatus(status, row.status)
        }
        val selfCheck = listOf(
            Triple(true, RootManagersCopyKey.VALUE_OBSERVED, DetectorStatus.allClear()),
            Triple(false, RootManagersCopyKey.VALUE_MISSING, error),
            Triple(null, RootManagersCopyKey.VALUE_NOT_APPLICABLE, support),
        )
        for ((observed, key, status) in selfCheck) {
            val report = healthyReport(coverage = completeCoverage().copy(callerSelfObserved = observed))
            val row = row(report, RootManagersCopyKey.LABEL_LAUNCHER_SELF_CHECK)
            messageOf(row.value, key)
            assertStatus(status, row.status)
        }
    }

    @Test
    fun signingAndPayloadCountsCoverEveryStatusBranch() {
        val signing = listOf(
            Pair(Pair(1, 0), DetectorStatus.allClear()),
            Pair(Pair(2, 1), support),
            Pair(Pair(0, 0), DetectorStatus.allClear()),
            Pair(Pair(0, 1), error),
        )
        for ((counts, status) in signing) {
            val coverage = completeCoverage().copy(
                certificatesRead = counts.first,
                certificateReadFailures = counts.second,
            )
            val row = row(healthyReport(coverage = coverage), RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES)
            val value = messageOf(row.value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
            assertEquals(listOf(counts.first.toLong(), counts.second.toLong()), value.args.map(::count))
            assertStatus(status, row.status)
        }
        val payload = listOf(
            Pair(Pair(2, 0), DetectorStatus.allClear()),
            Pair(Pair(2, 1), support),
            Pair(Pair(0, 0), DetectorStatus.allClear()),
            Pair(Pair(0, 3), support),
        )
        for ((counts, status) in payload) {
            val coverage = completeCoverage().copy(
                payloadDirectoriesRead = counts.first,
                payloadDirectoryFailures = counts.second,
            )
            val row = row(healthyReport(coverage = coverage), RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES)
            val value = messageOf(row.value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
            assertEquals(listOf(counts.first.toLong(), counts.second.toLong()), value.args.map(::count))
            assertStatus(status, row.status)
        }
    }

    @Test
    fun profilesSearchedStatusDependsOnAllReturnedProfilesBeingSearched() {
        val complete = row(
            healthyReport(scans = listOf(scan(0, appsChecked = 20), scan(10, appsChecked = 30))),
            RootManagersCopyKey.LABEL_PROFILES_SEARCHED,
        )
        val completeValue = messageOf(complete.value, RootManagersCopyKey.VALUE_COUNT_OF_COUNT)
        assertEquals(listOf(2L, 2L), completeValue.args.map(::count))
        assertStatus(DetectorStatus.allClear(), complete.status)

        val restricted = row(
            healthyReport(scans = listOf(scan(0), scan(10, ProfileScanState.DENIED))),
            RootManagersCopyKey.LABEL_PROFILES_SEARCHED,
        )
        val restrictedValue = messageOf(restricted.value, RootManagersCopyKey.VALUE_COUNT_OF_COUNT)
        assertEquals(listOf(1L, 2L), restrictedValue.args.map(::count))
        assertStatus(support, restricted.status)
    }

    private fun row(
        report: com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport,
        label: RootManagersCopyKey,
    ): RootManagersDetailRowCopy = mapper.scanRows(report).single { it.label == UiText.Message(label) }
}
