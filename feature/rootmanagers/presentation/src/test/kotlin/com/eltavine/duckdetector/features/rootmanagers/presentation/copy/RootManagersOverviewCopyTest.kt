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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.CertificateFingerprint
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryObservation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersEnumerationState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.domain.toDetectorStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.installerCanaryDiagnostic
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertLiteral
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.completeCoverage
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.count
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.entry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.healthyReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.messageOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RootManagersOverviewCopyTest {
    private val overview = RootManagersOverviewCopyMapper(RootManagersRowsCopyMapper())
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)
    private val headerLabels = listOf(
        RootManagersCopyKey.LABEL_MATCHES,
        RootManagersCopyKey.LABEL_CONCEALED,
        RootManagersCopyKey.LABEL_APPS_CHECKED,
        RootManagersCopyKey.LABEL_PROFILES,
    )
    private val methodLabels = listOf(
        RootManagersCopyKey.LABEL_LAUNCHER_ENUMERATION,
        RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES,
        RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES,
        RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE,
    )

    @Test
    fun headerFactsCoverPendingUnavailableAndReadyBranches() {
        val loading = RootManagersReport.loading()
        val pending = overview.headerFacts(loading)
        assertEquals(headerLabels, pending.map { (it.label as UiText.Message).key })
        pending.forEach {
            messageOf(it.value, RootManagersCopyKey.VALUE_PENDING)
            assertStatus(loading.toDetectorStatus(), it.status)
            assertNull(it.detail)
            assertNull(it.hiddenCopyText)
        }
        val failed = RootManagersReport.failed("E")
        val unavailable = overview.headerFacts(failed)
        assertEquals(headerLabels, unavailable.map { (it.label as UiText.Message).key })
        unavailable.forEach {
            messageOf(it.value, RootManagersCopyKey.VALUE_UNAVAILABLE)
            assertStatus(failed.toDetectorStatus(), it.status)
        }

        val concealedReport = healthyReport(
            entries = listOf(entry(hides = true), entry(confidence = RootManagerConfidence.MEDIUM)),
        )
        val concealed = overview.headerFacts(concealedReport)
        assertEquals(4, concealed.size)
        valueAndStatus(concealed[0], RootManagersCopyKey.COUNT_VALUE, 2, concealedReport.toDetectorStatus())
        valueAndStatus(concealed[1], RootManagersCopyKey.COUNT_VALUE, 1, DetectorStatus.danger())
        valueAndStatus(concealed[2], RootManagersCopyKey.COUNT_VALUE, concealedReport.appsChecked, support)
        val profiles = messageOf(concealed[3].value, RootManagersCopyKey.VALUE_COUNT_OF_COUNT)
        assertEquals(listOf(1L, 1L), profiles.args.map(::count))
        assertStatus(support, concealed[3].status)

        val present = healthyReport(entries = listOf(entry()))
        val presentFacts = overview.headerFacts(present)
        valueAndStatus(presentFacts[0], RootManagersCopyKey.COUNT_VALUE, 1, present.toDetectorStatus())
        valueAndStatus(presentFacts[1], RootManagersCopyKey.COUNT_VALUE, 0, DetectorStatus.allClear())

        val clean = overview.headerFacts(healthyReport())
        valueAndStatus(clean[0], RootManagersCopyKey.COUNT_VALUE, 0, DetectorStatus.allClear())
        valueAndStatus(clean[1], RootManagersCopyKey.COUNT_VALUE, 0, DetectorStatus.allClear())
        val incompleteReport = healthyReport().copy(
            installerCanary = InstallerCanaryObservation(state = InstallerCanaryState.UNSUPPORTED),
        )
        val incomplete = overview.headerFacts(incompleteReport)
        valueAndStatus(incomplete[0], RootManagersCopyKey.COUNT_VALUE, 0, support)
        valueAndStatus(incomplete[1], RootManagersCopyKey.COUNT_VALUE, 0, support)
    }

    @Test
    fun evidenceScopeCoversEveryTypedBranchWithWholeDetail() {
        val scenarios = listOf(
            healthyReport(entries = listOf(entry(hides = true), entry(confidence = RootManagerConfidence.LOW))) to
                RootManagersCopyKey.VALUE_EVIDENCE_PRESENCE_CONCEALED,
            healthyReport(entries = listOf(entry(confidence = RootManagerConfidence.MEDIUM))) to
                RootManagersCopyKey.VALUE_EVIDENCE_MANAGER_PRESENCE,
            healthyReport(entries = listOf(entry(confidence = RootManagerConfidence.LOW))) to
                RootManagersCopyKey.VALUE_EVIDENCE_WEAK_ANCHORS_ONLY,
            healthyReport() to RootManagersCopyKey.VALUE_EVIDENCE_NO_CATALOG_MATCH,
            healthyReport().copy(
                installerCanary = InstallerCanaryObservation(state = InstallerCanaryState.UNSUPPORTED),
            ) to RootManagersCopyKey.VALUE_EVIDENCE_COVERAGE_INCOMPLETE,
        )
        for ((report, expectedKey) in scenarios) {
            val rows = overview.impactRows(report)
            assertEquals(1, rows.size)
            val row = rows.single()
            messageOf(row.label, RootManagersCopyKey.LABEL_EVIDENCE_SCOPE)
            messageOf(row.value, expectedKey)
            val detail = messageOf(requireNotNull(row.detail), RootManagersCopyKey.DETAIL_EVIDENCE_SCOPE)
            assertEquals(0, detail.args.size)
            assertEquals(false, row.detailMonospace)
            assertNull(row.hiddenCopyText)
            assertStatus(report.toDetectorStatus(), row.status)
        }
    }

    @Test
    fun methodRowsForNonReadyReportsShowPendingOrUnavailable() {
        val loading = RootManagersReport.loading()
        val pending = overview.methodRows(loading)
        assertEquals(methodLabels, pending.map { (it.label as UiText.Message).key })
        pending.forEach {
            messageOf(it.value, RootManagersCopyKey.VALUE_PENDING)
            assertStatus(loading.toDetectorStatus(), it.status)
            assertNull(it.detail)
            assertNull(it.hiddenCopyText)
        }
        val failed = RootManagersReport.failed("E")
        val unavailable = overview.methodRows(failed)
        assertEquals(methodLabels, unavailable.map { (it.label as UiText.Message).key })
        unavailable.forEach {
            messageOf(it.value, RootManagersCopyKey.VALUE_UNAVAILABLE)
            assertStatus(failed.toDetectorStatus(), it.status)
        }
    }

    @Test
    fun readyMethodRowsExposeWholeDetailsAndOnlyFirstCanaryRow() {
        val report = healthyReport()
        val rows = overview.methodRows(report)
        assertEquals(methodLabels, rows.map { (it.label as UiText.Message).key })
        messageOf(rows[0].value, RootManagersCopyKey.VALUE_SEARCHED)
        assertStatus(DetectorStatus.allClear(), rows[0].status)
        messageOf(requireNotNull(rows[0].detail), RootManagersCopyKey.DETAIL_ACCESSIBLE_PROFILES)
        val signing = messageOf(rows[1].value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
        assertEquals(listOf(4L, 0L), signing.args.map(::count))
        assertStatus(DetectorStatus.allClear(), rows[1].status)
        messageOf(requireNotNull(rows[1].detail), RootManagersCopyKey.DETAIL_SIGNING_FINGERPRINTS)
        val payload = messageOf(rows[2].value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
        assertEquals(listOf(2L, 0L), payload.args.map(::count))
        assertStatus(DetectorStatus.allClear(), rows[2].status)
        messageOf(requireNotNull(rows[2].detail), RootManagersCopyKey.DETAIL_VISIBLE_PAYLOADS)
        messageOf(rows[3].value, RootManagersCopyKey.VALUE_DISABLED)
        assertStatus(support, rows[3].status)
        assertNull(rows[3].detail)
        rows.take(3).forEach {
            assertEquals(false, it.detailMonospace)
            assertNull(it.hiddenCopyText)
        }
        assertEquals(false, rows[3].detailMonospace)
        assertEquals(installerCanaryDiagnostic(report.installerCanary), rows[3].hiddenCopyText)

        val ownerReport = report.copy(
            installerCanary = InstallerCanaryObservation(
                state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
                ownerPackageName = "com.example.owner",
                detail = "raw canary detail",
            ),
        )
        val ownerRows = overview.methodRows(ownerReport)
        assertEquals(4, ownerRows.size)
        messageOf(ownerRows[3].label, RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE)
        messageOf(ownerRows[3].value, RootManagersCopyKey.VALUE_PERMISSION_OWNER_OBSERVED)
        assertLiteral(requireNotNull(ownerRows[3].detail), "raw canary detail")
        assertEquals(false, ownerRows[3].detailMonospace)
        assertEquals(installerCanaryDiagnostic(ownerReport.installerCanary), ownerRows[3].hiddenCopyText)
    }

    @Test
    fun readyLauncherEnumerationRowFollowsTypedEnumerationState() {
        val expectations = listOf(
            Triple(RootManagersEnumerationState.EVALUATED, RootManagersCopyKey.VALUE_SEARCHED, DetectorStatus.allClear()),
            Triple(RootManagersEnumerationState.UNAVAILABLE, RootManagersCopyKey.VALUE_UNAVAILABLE, error),
            Triple(RootManagersEnumerationState.UNDECIDABLE, RootManagersCopyKey.VALUE_NO_PROFILES, support),
        )
        for ((state, key, status) in expectations) {
            val rows = overview.methodRows(healthyReport().copy(enumerationState = state))
            messageOf(rows[0].value, key)
            assertStatus(status, rows[0].status)
            messageOf(requireNotNull(rows[0].detail), RootManagersCopyKey.DETAIL_ACCESSIBLE_PROFILES)
        }
    }

    @Test
    fun signingCertificateMethodStatusCoversEntryAndCoverageBranches() {
        val certificate = CertificateFingerprint(32, "sha256:key")
        val matched = RootManagersReport.evaluated(
            entries = listOf(entry(certificate = certificate)),
            profileScans = listOf(RootManagersCopyFixtures.scan()),
            coverage = completeCoverage().copy(certificatesRead = 0, certificateReadFailures = 1),
        )
        assertSigningStatus(matched, DetectorStatus.warning(), 0 to 1)
        assertSigningStatus(healthyReport(coverage = completeCoverage().copy(certificatesRead = 0, certificateReadFailures = 1)), error, 0 to 1)
        assertSigningStatus(healthyReport(coverage = completeCoverage().copy(certificatesRead = 2, certificateReadFailures = 1)), support, 2 to 1)
        assertSigningStatus(healthyReport(coverage = completeCoverage().copy(certificatesRead = 0, certificateReadFailures = 0)), support, 0 to 0)
        assertSigningStatus(healthyReport(coverage = completeCoverage().copy(certificatesRead = 3, certificateReadFailures = 0)), DetectorStatus.allClear(), 3 to 0)
    }

    @Test
    fun nativePayloadMethodStatusCoversEntryAndCoverageBranches() {
        val matched = healthyReport(entries = listOf(entry(payloads = setOf("payload.bin"))))
        assertPayloadStatus(matched, DetectorStatus.warning(), 2 to 0)
        assertPayloadStatus(healthyReport(coverage = completeCoverage().copy(payloadDirectoriesRead = 2, payloadDirectoryFailures = 1)), support, 2 to 1)
        assertPayloadStatus(healthyReport(coverage = completeCoverage().copy(payloadDirectoriesRead = 0, payloadDirectoryFailures = 1)), support, 0 to 1)
        assertPayloadStatus(healthyReport(coverage = completeCoverage().copy(payloadDirectoriesRead = 0, payloadDirectoryFailures = 0)), support, 0 to 0)
        assertPayloadStatus(healthyReport(coverage = completeCoverage().copy(payloadDirectoriesRead = 2, payloadDirectoryFailures = 0)), DetectorStatus.allClear(), 2 to 0)
    }

    private fun valueAndStatus(
        row: com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy,
        key: RootManagersCopyKey,
        expectedCount: Int,
        status: DetectorStatus,
    ) {
        val value = messageOf(row.value, key)
        assertEquals(expectedCount.toLong(), count(value.args.single()))
        assertStatus(status, row.status)
    }

    private fun assertSigningStatus(report: RootManagersReport, expected: DetectorStatus, counts: Pair<Int, Int>) {
        val row = overview.methodRows(report)[1]
        val value = messageOf(row.value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
        assertEquals(listOf(counts.first.toLong(), counts.second.toLong()), value.args.map(::count))
        assertStatus(expected, row.status)
        messageOf(requireNotNull(row.detail), RootManagersCopyKey.DETAIL_SIGNING_FINGERPRINTS)
    }

    private fun assertPayloadStatus(report: RootManagersReport, expected: DetectorStatus, counts: Pair<Int, Int>) {
        val row = overview.methodRows(report)[2]
        val value = messageOf(row.value, RootManagersCopyKey.VALUE_COUNT_READ_FAILED)
        assertEquals(listOf(counts.first.toLong(), counts.second.toLong()), value.args.map(::count))
        assertStatus(expected, row.status)
        messageOf(requireNotNull(row.detail), RootManagersCopyKey.DETAIL_VISIBLE_PAYLOADS)
    }
}
