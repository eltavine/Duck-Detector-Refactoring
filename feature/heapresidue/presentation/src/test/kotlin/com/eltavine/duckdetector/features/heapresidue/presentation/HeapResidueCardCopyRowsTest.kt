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

package com.eltavine.duckdetector.features.heapresidue.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueArgument
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueOutcome
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueProbeFailure
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueRelease
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueReport
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueRetention
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueSignal
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueStage
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueCardCopy
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueDetailRowCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HeapResidueCardCopyRowsTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)

    private fun copyOf(report: HeapResidueReport): HeapResidueCardCopy =
        HeapResidueCardModelMapper().map(report).cardCopy

    private fun HeapResidueDetailRowCopy.labelKey(): HeapResidueCopyKey =
        (label as? UiText.Message ?: throw AssertionError("Not a message label: $label")).key as HeapResidueCopyKey

    @Test
    fun signalRowsKeepRawEvidenceLiteralAndFixedDetailParameterized() {
        val signals = listOf(
            HeapResidueSignal(
                "DETAIL_COVERAGE",
                linkedSetOf(
                    HeapResidueArgument.NICE_NAME,
                    HeapResidueArgument.PACKAGE_NAME,
                    HeapResidueArgument.APP_DATA_DIR,
                ),
            ),
            HeapResidueSignal("com.other.pkg", setOf(HeapResidueArgument.APP_DATA_DIR)),
            HeapResidueSignal("", emptySet()),
        )
        val rows = copyOf(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.OBSERVED, signals),
        ).signalRows
        val expectedArguments = listOf(
            "nice-name, package-name, app-data-dir",
            "app-data-dir",
            "",
        )
        assertEquals(3, rows.size)
        rows.forEachIndexed { index, row ->
            row.label.assertLiteral(signals[index].packageName)
            row.value.assertMessage(HeapResidueCopyKey.VALUE_ARGUMENT_TRACE)
            assertEquals(DetectorStatus.warning(), row.status)
            assertFalse(row.canExportHeap)
            val detail = row.detail as? UiText.Message ?: throw AssertionError("Expected message detail")
            assertEquals(HeapResidueCopyKey.DETAIL_SIGNAL_ARGUMENT_TRACE, detail.key)
            val arg = detail.args.single()
            assertTrue("Argument names must stay a literal argument", arg is TextArg.Literal)
            assertEquals(expectedArguments[index], (arg as TextArg.Literal).value)
        }
    }

    @Test
    fun richScanReportUsesDedicatedKeysForEveryRowAndFlag() {
        val rawError = "read /proc/self/status: IOException at 0xDEAD"
        val report = HeapResidueReport(
            stage = HeapResidueStage.READY,
            outcome = HeapResidueOutcome.NOT_OBSERVED,
            bytesRead = 4096,
            candidateCount = 7,
            captureAgeMillis = 15,
            dumpDurationMillis = 250,
            gcCountBefore = 4,
            retention = HeapResidueRetention.SAVED,
            probeFailure = HeapResidueProbeFailure.BINDING,
            errorMessage = rawError,
            release = HeapResidueRelease.AUDITED,
        )
        val rows = copyOf(report).scanRows
        assertEquals(
            listOf(
                HeapResidueCopyKey.LABEL_COVERAGE,
                HeapResidueCopyKey.ROW_ANDROID_RELEASE,
                HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED,
                HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_STRINGS,
                HeapResidueCopyKey.ROW_AGE_AT_DUMP_ENTRY,
                HeapResidueCopyKey.ROW_DUMP_CALL_DURATION,
                HeapResidueCopyKey.ROW_GC_COUNT_BEFORE_DUMP,
                HeapResidueCopyKey.ROW_LOCAL_DEBUG_RETENTION,
                HeapResidueCopyKey.ROW_UNAVAILABLE_STAGE,
                HeapResidueCopyKey.ROW_PROBE_DETAIL,
            ),
            rows.map { it.labelKey() },
        )
        val coverage = rows.rowFor(HeapResidueCopyKey.LABEL_COVERAGE)
        coverage.value.assertMessage(HeapResidueCopyKey.VALUE_UNKNOWN)
        coverage.detail?.assertMessage(HeapResidueCopyKey.DETAIL_COVERAGE)
        val release = rows.rowFor(HeapResidueCopyKey.ROW_ANDROID_RELEASE)
        release.value.assertMessage(HeapResidueCopyKey.VALUE_AUDITED_BASELINE)
        release.detail?.assertMessage(HeapResidueCopyKey.DETAIL_RELEASE_AUDITED)
        val bytes = rows.rowFor(HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED)
        bytes.value.assertPlural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, 4096)
        assertNull(bytes.detail)
        val arguments = rows.rowFor(HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_STRINGS)
        arguments.value.assertPlural(HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT, 7)
        arguments.detail?.assertMessage(HeapResidueCopyKey.DETAIL_STARTUP_ARGUMENT_STRINGS)
        val age = rows.rowFor(HeapResidueCopyKey.ROW_AGE_AT_DUMP_ENTRY)
        age.value.assertPlural(HeapResidueCopyKey.PLURAL_MILLIS_COUNT, 15)
        age.detail?.assertMessage(HeapResidueCopyKey.DETAIL_AGE_AT_DUMP_ENTRY)
        val duration = rows.rowFor(HeapResidueCopyKey.ROW_DUMP_CALL_DURATION)
        duration.value.assertPlural(HeapResidueCopyKey.PLURAL_MILLIS_COUNT, 250)
        assertNull(duration.detail)
        val gc = rows.rowFor(HeapResidueCopyKey.ROW_GC_COUNT_BEFORE_DUMP)
        gc.value.assertPlural(HeapResidueCopyKey.PLURAL_GC_RUNS_COUNT, 4)
        gc.detail?.assertMessage(HeapResidueCopyKey.DETAIL_GC_COUNT_BEFORE_DUMP)
        val retention = rows.rowFor(HeapResidueCopyKey.ROW_LOCAL_DEBUG_RETENTION)
        retention.value.assertMessage(HeapResidueCopyKey.VALUE_SAVED_LOCALLY)
        retention.detail?.assertMessage(HeapResidueCopyKey.DETAIL_LOCAL_DEBUG_RETENTION)
        val unavailable = rows.rowFor(HeapResidueCopyKey.ROW_UNAVAILABLE_STAGE)
        unavailable.value.assertMessage(HeapResidueCopyKey.VALUE_STAGE_BINDING)
        assertNull(unavailable.detail)
        val probeDetail = rows.rowFor(HeapResidueCopyKey.ROW_PROBE_DETAIL)
        probeDetail.value.assertLiteral(rawError)
        assertNull(probeDetail.detail)
        rows.forEach { row ->
            val expectedStatus = if (row.labelKey() in setOf(
                    HeapResidueCopyKey.ROW_UNAVAILABLE_STAGE,
                    HeapResidueCopyKey.ROW_PROBE_DETAIL,
                )
            ) error else support
            assertEquals(expectedStatus, row.status)
            assertEquals(row.labelKey() == HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED, row.canExportHeap)
        }
    }

    @Test
    fun loadingOmitsScanRowsAndUnknownReportKeepsOnlyAlwaysPresentRows() {
        assertTrue(copyOf(HeapResidueReport.loading()).scanRows.isEmpty())
        val rows = copyOf(HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED)).scanRows
        assertEquals(
            listOf(
                HeapResidueCopyKey.LABEL_COVERAGE,
                HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED,
                HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_STRINGS,
            ),
            rows.map { it.labelKey() },
        )
        assertTrue(rows.rowFor(HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED).canExportHeap)
    }

    @Test
    fun zeroValuedOptionalMeasurementsAreStillShown() {
        val rows = copyOf(
            HeapResidueReport(
                HeapResidueStage.READY,
                HeapResidueOutcome.NOT_OBSERVED,
                captureAgeMillis = 0,
                dumpDurationMillis = 0,
                gcCountBefore = 0,
            ),
        ).scanRows
        rows.rowFor(HeapResidueCopyKey.ROW_AGE_AT_DUMP_ENTRY).value
            .assertPlural(HeapResidueCopyKey.PLURAL_MILLIS_COUNT, 0)
        rows.rowFor(HeapResidueCopyKey.ROW_DUMP_CALL_DURATION).value
            .assertPlural(HeapResidueCopyKey.PLURAL_MILLIS_COUNT, 0)
        rows.rowFor(HeapResidueCopyKey.ROW_GC_COUNT_BEFORE_DUMP).value
            .assertPlural(HeapResidueCopyKey.PLURAL_GC_RUNS_COUNT, 0)
    }

    @Test
    fun releaseRowMapsEveryAuditedStateAndOmitsUnknown() {
        val expectations = listOf(
            Triple(
                HeapResidueRelease.AUDITED,
                HeapResidueCopyKey.VALUE_AUDITED_BASELINE,
                HeapResidueCopyKey.DETAIL_RELEASE_AUDITED,
            ),
            Triple(
                HeapResidueRelease.NEWER,
                HeapResidueCopyKey.VALUE_NEWER_THAN_AUDITED,
                HeapResidueCopyKey.DETAIL_RELEASE_NEWER,
            ),
            Triple(
                HeapResidueRelease.PRERELEASE,
                HeapResidueCopyKey.VALUE_PRERELEASE_BUILD,
                HeapResidueCopyKey.DETAIL_RELEASE_PRERELEASE,
            ),
        )
        expectations.forEach { (release, valueKey, detailKey) ->
            val row = copyOf(
                HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED, release = release),
            ).scanRows.rowFor(HeapResidueCopyKey.ROW_ANDROID_RELEASE)
            row.value.assertMessage(valueKey)
            row.detail?.assertMessage(detailKey)
            assertEquals(support, row.status)
        }
        val unknown = copyOf(
            HeapResidueReport(
                HeapResidueStage.READY,
                HeapResidueOutcome.NOT_OBSERVED,
                release = HeapResidueRelease.UNKNOWN,
            ),
        ).scanRows
        assertTrue(unknown.none { it.labelKey() == HeapResidueCopyKey.ROW_ANDROID_RELEASE })
    }

    @Test
    fun retentionRowMapsEveryStateAndOmitsUnknownAndDisabled() {
        val expectations = mapOf(
            HeapResidueRetention.SAVED to HeapResidueCopyKey.VALUE_SAVED_LOCALLY,
            HeapResidueRetention.TOO_LARGE to HeapResidueCopyKey.VALUE_SIZE_LIMIT_EXCEEDED,
            HeapResidueRetention.FAILED to HeapResidueCopyKey.VALUE_RETENTION_FAILED,
        )
        expectations.forEach { (retention, valueKey) ->
            val row = copyOf(
                HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED, retention = retention),
            ).scanRows.rowFor(HeapResidueCopyKey.ROW_LOCAL_DEBUG_RETENTION)
            row.value.assertMessage(valueKey)
            row.detail?.assertMessage(HeapResidueCopyKey.DETAIL_LOCAL_DEBUG_RETENTION)
            assertEquals(support, row.status)
            assertFalse(row.canExportHeap)
        }
        listOf(HeapResidueRetention.UNKNOWN, HeapResidueRetention.DISABLED).forEach { retention ->
            val rows = copyOf(
                HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED, retention = retention),
            ).scanRows
            assertTrue(rows.none { it.labelKey() == HeapResidueCopyKey.ROW_LOCAL_DEBUG_RETENTION })
        }
    }

    @Test
    fun probeFailureRowMapsEveryTypedStageAsErrorWithoutDetail() {
        val expectations = mapOf(
            HeapResidueProbeFailure.BINDING to HeapResidueCopyKey.VALUE_STAGE_BINDING,
            HeapResidueProbeFailure.HIDDEN_API to HeapResidueCopyKey.VALUE_STAGE_HIDDEN_API,
            HeapResidueProbeFailure.DUMP to HeapResidueCopyKey.VALUE_STAGE_DUMP,
            HeapResidueProbeFailure.TIMEOUT to HeapResidueCopyKey.VALUE_STAGE_TIMEOUT,
            HeapResidueProbeFailure.MALFORMED_HPROF to HeapResidueCopyKey.VALUE_STAGE_MALFORMED_HPROF,
            HeapResidueProbeFailure.STREAM to HeapResidueCopyKey.VALUE_STAGE_STREAM,
        )
        expectations.forEach { (failure, valueKey) ->
            val row = copyOf(
                HeapResidueReport(HeapResidueStage.FAILED, probeFailure = failure),
            ).scanRows.rowFor(HeapResidueCopyKey.ROW_UNAVAILABLE_STAGE)
            row.value.assertMessage(valueKey)
            assertEquals(error, row.status)
            assertNull(row.detail)
            assertFalse(row.canExportHeap)
        }
    }

    @Test
    fun scanBytesExportFlagAndRawProbeDetailDoNotDependOnLabels() {
        val raw = "ROW_PROBE_DETAIL ERROR: bytes=[1, 2]"
        val unsupported = copyOf(
            HeapResidueReport(
                HeapResidueStage.READY,
                HeapResidueOutcome.UNSUPPORTED,
                bytesRead = 1024,
                errorMessage = raw,
            ),
        ).scanRows
        val bytes = unsupported.rowFor(HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED)
        assertEquals(false, bytes.canExportHeap)
        bytes.value.assertPlural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, 1024)
        val detail = unsupported.rowFor(HeapResidueCopyKey.ROW_PROBE_DETAIL)
        detail.value.assertLiteral(raw)
        assertEquals(error, detail.status)
        val supported = copyOf(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED, bytesRead = 1024),
        ).scanRows.rowFor(HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED)
        assertTrue(supported.canExportHeap)
    }
}
