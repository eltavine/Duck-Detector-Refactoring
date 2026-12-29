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
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueFailureKind
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueOutcome
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueProbeFailure
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueRelease
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueReport
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueRetention
import com.eltavine.duckdetector.features.heapresidue.domain.HeapResidueStage
import com.eltavine.duckdetector.features.heapresidue.domain.toDetectorStatus
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueCardCopy
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueDetailRowCopy
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueSectionsCopy

/**
 * Builds every visible string of the heap residue card from typed report values only. No Android
 * type, resource lookup or parsing of canonical English copy is involved.
 */
internal class HeapResidueCardCopyMapper {

    fun map(report: HeapResidueReport): HeapResidueCardCopy = HeapResidueCardCopy(
        title = message(HeapResidueCopyKey.TITLE),
        subtitle = message(HeapResidueCopyKey.SUBTITLE),
        verdict = verdict(report),
        summary = summary(report),
        headerFacts = headerFacts(report),
        signalRows = signalRows(report),
        scanRows = scanRows(report),
        impactRows = impactRows(report),
        methodRows = methodRows(report),
        sections = HeapResidueSectionsCopy(
            signals = message(HeapResidueCopyKey.SECTION_SIGNALS),
            impact = message(HeapResidueCopyKey.SECTION_IMPACT),
            methods = message(HeapResidueCopyKey.SECTION_METHODS),
            scan = message(HeapResidueCopyKey.SECTION_SCAN),
        ),
    )

    private fun verdict(report: HeapResidueReport): UiText = when (report.stage) {
        HeapResidueStage.LOADING -> message(HeapResidueCopyKey.VERDICT_SCANNING)
        HeapResidueStage.FAILED -> message(HeapResidueCopyKey.VERDICT_PROBE_UNAVAILABLE)
        HeapResidueStage.READY -> when (report.outcome) {
            HeapResidueOutcome.NOT_EVALUATED -> message(HeapResidueCopyKey.VERDICT_NOT_EVALUATED)
            HeapResidueOutcome.UNSUPPORTED -> message(HeapResidueCopyKey.VERDICT_UNSUPPORTED)
            HeapResidueOutcome.UNAVAILABLE -> message(HeapResidueCopyKey.VERDICT_PROBE_UNAVAILABLE)
            HeapResidueOutcome.INCONCLUSIVE -> message(HeapResidueCopyKey.VERDICT_INCONCLUSIVE)
            HeapResidueOutcome.NOT_OBSERVED -> message(HeapResidueCopyKey.VERDICT_NO_TARGET_TRACE)
            HeapResidueOutcome.OBSERVED -> message(HeapResidueCopyKey.VERDICT_TARGET_TRACES_OBSERVED)
        }
    }

    private fun summary(report: HeapResidueReport): UiText = when {
        report.stage == HeapResidueStage.LOADING -> message(HeapResidueCopyKey.SUMMARY_LOADING)
        report.stage == HeapResidueStage.FAILED ->
            errorCopy(report) ?: message(HeapResidueCopyKey.SUMMARY_FAILED)
        report.outcome == HeapResidueOutcome.NOT_EVALUATED -> message(HeapResidueCopyKey.SUMMARY_NOT_EVALUATED)
        report.outcome == HeapResidueOutcome.UNSUPPORTED -> message(HeapResidueCopyKey.SUMMARY_UNSUPPORTED)
        report.outcome == HeapResidueOutcome.UNAVAILABLE -> message(HeapResidueCopyKey.SUMMARY_UNAVAILABLE)
        report.outcome == HeapResidueOutcome.INCONCLUSIVE -> message(HeapResidueCopyKey.SUMMARY_INCONCLUSIVE)
        report.outcome == HeapResidueOutcome.OBSERVED -> message(HeapResidueCopyKey.SUMMARY_OBSERVED)
        else -> message(HeapResidueCopyKey.SUMMARY_NOT_OBSERVED)
    }

    private fun signalRows(report: HeapResidueReport): List<HeapResidueDetailRowCopy> =
        report.signals.map { signal ->
            HeapResidueDetailRowCopy(
                label = UiText.Literal(signal.packageName),
                value = message(HeapResidueCopyKey.VALUE_ARGUMENT_TRACE),
                status = DetectorStatus.warning(),
                detail = UiText.Message(
                    key = HeapResidueCopyKey.DETAIL_SIGNAL_ARGUMENT_TRACE,
                    args = listOf(
                        TextArg.Literal(
                            signal.arguments.joinToString { argument -> argument.rawArgumentName() },
                        ),
                    ),
                ),
            )
        }

    private fun scanRows(report: HeapResidueReport): List<HeapResidueDetailRowCopy> {
        if (report.stage == HeapResidueStage.LOADING) return emptyList()
        val status = DetectorStatus.info(InfoKind.SUPPORT)
        return buildList {
            add(
                row(
                    label = HeapResidueCopyKey.LABEL_COVERAGE,
                    value = message(HeapResidueCopyKey.VALUE_UNKNOWN),
                    status = status,
                    detail = message(HeapResidueCopyKey.DETAIL_COVERAGE),
                ),
            )
            when (report.release) {
                HeapResidueRelease.AUDITED -> add(
                    row(
                        label = HeapResidueCopyKey.ROW_ANDROID_RELEASE,
                        value = message(HeapResidueCopyKey.VALUE_AUDITED_BASELINE),
                        status = status,
                        detail = message(HeapResidueCopyKey.DETAIL_RELEASE_AUDITED),
                    ),
                )
                HeapResidueRelease.NEWER -> add(
                    row(
                        label = HeapResidueCopyKey.ROW_ANDROID_RELEASE,
                        value = message(HeapResidueCopyKey.VALUE_NEWER_THAN_AUDITED),
                        status = status,
                        detail = message(HeapResidueCopyKey.DETAIL_RELEASE_NEWER),
                    ),
                )
                HeapResidueRelease.PRERELEASE -> add(
                    row(
                        label = HeapResidueCopyKey.ROW_ANDROID_RELEASE,
                        value = message(HeapResidueCopyKey.VALUE_PRERELEASE_BUILD),
                        status = status,
                        detail = message(HeapResidueCopyKey.DETAIL_RELEASE_PRERELEASE),
                    ),
                )
                HeapResidueRelease.UNKNOWN -> Unit
            }
            add(
                row(
                    label = HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED,
                    value = plural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, report.bytesRead),
                    status = status,
                    canExportHeap = report.outcome != HeapResidueOutcome.UNSUPPORTED,
                ),
            )
            add(
                row(
                    label = HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_STRINGS,
                    value = arguments(report.candidateCount),
                    status = status,
                    detail = message(HeapResidueCopyKey.DETAIL_STARTUP_ARGUMENT_STRINGS),
                ),
            )
            report.captureAgeMillis?.let { age ->
                add(
                    row(
                        label = HeapResidueCopyKey.ROW_AGE_AT_DUMP_ENTRY,
                        value = plural(HeapResidueCopyKey.PLURAL_MILLIS_COUNT, age),
                        status = status,
                        detail = message(HeapResidueCopyKey.DETAIL_AGE_AT_DUMP_ENTRY),
                    ),
                )
            }
            report.dumpDurationMillis?.let { duration ->
                add(
                    row(
                        label = HeapResidueCopyKey.ROW_DUMP_CALL_DURATION,
                        value = plural(HeapResidueCopyKey.PLURAL_MILLIS_COUNT, duration),
                        status = status,
                    ),
                )
            }
            report.gcCountBefore?.let { gcCount ->
                add(
                    row(
                        label = HeapResidueCopyKey.ROW_GC_COUNT_BEFORE_DUMP,
                        value = plural(HeapResidueCopyKey.PLURAL_GC_RUNS_COUNT, gcCount),
                        status = status,
                        detail = message(HeapResidueCopyKey.DETAIL_GC_COUNT_BEFORE_DUMP),
                    ),
                )
            }
            retentionValueKey(report.retention)?.let { valueKey ->
                add(
                    row(
                        label = HeapResidueCopyKey.ROW_LOCAL_DEBUG_RETENTION,
                        value = message(valueKey),
                        status = status,
                        detail = message(HeapResidueCopyKey.DETAIL_LOCAL_DEBUG_RETENTION),
                    ),
                )
            }
            report.probeFailure?.let { failure ->
                add(
                    row(
                        label = HeapResidueCopyKey.ROW_UNAVAILABLE_STAGE,
                        value = message(probeFailureValueKey(failure)),
                        status = DetectorStatus.info(InfoKind.ERROR),
                    ),
                )
            }
            errorCopy(report)?.let { error ->
                add(
                    row(
                        label = HeapResidueCopyKey.ROW_PROBE_DETAIL,
                        value = error,
                        status = DetectorStatus.info(InfoKind.ERROR),
                    ),
                )
            }
        }
    }

    private fun errorCopy(report: HeapResidueReport): UiText? = when (report.failureKind) {
        HeapResidueFailureKind.CAPTURE_TIMEOUT -> message(HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT)
        HeapResidueFailureKind.MESSAGE -> report.errorMessage?.let(UiText::Literal)
    }

    private fun headerFacts(report: HeapResidueReport): List<HeapResidueDetailRowCopy> {
        val support = DetectorStatus.info(InfoKind.SUPPORT)
        val collected = report.collectedSnapshot()
        val pending = message(
            if (report.stage == HeapResidueStage.LOADING) {
                HeapResidueCopyKey.VALUE_PENDING
            } else {
                HeapResidueCopyKey.VALUE_UNAVAILABLE
            },
        )
        val measurementStatus = if (report.stage == HeapResidueStage.FAILED) report.toDetectorStatus() else support
        return listOf(
            row(
                label = HeapResidueCopyKey.LABEL_TRACES,
                value = when {
                    report.stage != HeapResidueStage.READY -> pending
                    report.outcome == HeapResidueOutcome.INCONCLUSIVE ->
                        message(HeapResidueCopyKey.VALUE_INCONCLUSIVE)
                    collected -> traceCount(report.signals.size)
                    else -> pending
                },
                status = report.toDetectorStatus(),
            ),
            row(
                label = HeapResidueCopyKey.LABEL_ARGUMENTS,
                value = if (collected) arguments(report.candidateCount) else pending,
                status = measurementStatus,
            ),
            row(
                label = HeapResidueCopyKey.LABEL_SNAPSHOT,
                value = if (collected) plural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, report.bytesRead) else pending,
                status = measurementStatus,
            ),
            row(
                label = HeapResidueCopyKey.LABEL_COVERAGE,
                value = message(HeapResidueCopyKey.VALUE_UNKNOWN),
                status = support,
            ),
        )
    }

    private fun impactRows(report: HeapResidueReport): List<HeapResidueDetailRowCopy> = listOf(
        row(
            label = HeapResidueCopyKey.ROW_INTERPRETATION,
            value = message(
                if (report.signals.isNotEmpty()) {
                    HeapResidueCopyKey.VALUE_LOW_CONFIDENCE
                } else {
                    HeapResidueCopyKey.VALUE_HISTORICAL_COVERAGE_UNKNOWN
                },
            ),
            status = report.toDetectorStatus(),
            detail = message(HeapResidueCopyKey.DETAIL_INTERPRETATION),
        ),
    )

    private fun methodRows(report: HeapResidueReport): List<HeapResidueDetailRowCopy> {
        val status = report.toDetectorStatus()
        val capture = captureValue(report)
        val parsed = report.collectedSnapshot()
        return listOf(
            row(
                label = HeapResidueCopyKey.ROW_ISOLATED_ART_HEAP_CAPTURE,
                value = capture,
                status = if (parsed) DetectorStatus.info(InfoKind.SUPPORT) else status,
                detail = message(HeapResidueCopyKey.DETAIL_ISOLATED_ART_HEAP_CAPTURE),
                canExportHeap = report.outcome != HeapResidueOutcome.UNSUPPORTED,
            ),
            row(
                label = HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_MATCHING,
                value = when {
                    report.stage != HeapResidueStage.READY -> capture
                    report.outcome == HeapResidueOutcome.INCONCLUSIVE ->
                        message(HeapResidueCopyKey.VALUE_INCONCLUSIVE)
                    parsed -> plural(HeapResidueCopyKey.PLURAL_TARGET_TRACES_COUNT, report.signals.size.toLong())
                    else -> capture
                },
                status = status,
                detail = message(HeapResidueCopyKey.DETAIL_STARTUP_ARGUMENT_MATCHING),
            ),
        )
    }

    private fun captureValue(report: HeapResidueReport): UiText = when {
        report.stage == HeapResidueStage.LOADING -> message(HeapResidueCopyKey.VALUE_PENDING)
        report.stage == HeapResidueStage.FAILED -> message(HeapResidueCopyKey.VALUE_UNAVAILABLE)
        report.outcome == HeapResidueOutcome.UNSUPPORTED -> message(HeapResidueCopyKey.VALUE_UNSUPPORTED)
        report.outcome == HeapResidueOutcome.UNAVAILABLE -> message(HeapResidueCopyKey.VALUE_UNAVAILABLE)
        report.outcome == HeapResidueOutcome.NOT_EVALUATED -> message(HeapResidueCopyKey.VALUE_NOT_EVALUATED)
        else -> message(HeapResidueCopyKey.VALUE_SNAPSHOT_COLLECTED)
    }

    private fun retentionValueKey(retention: HeapResidueRetention): HeapResidueCopyKey? = when (retention) {
        HeapResidueRetention.UNKNOWN, HeapResidueRetention.DISABLED -> null
        HeapResidueRetention.SAVED -> HeapResidueCopyKey.VALUE_SAVED_LOCALLY
        HeapResidueRetention.TOO_LARGE -> HeapResidueCopyKey.VALUE_SIZE_LIMIT_EXCEEDED
        HeapResidueRetention.FAILED -> HeapResidueCopyKey.VALUE_RETENTION_FAILED
    }

    private fun probeFailureValueKey(failure: HeapResidueProbeFailure): HeapResidueCopyKey = when (failure) {
        HeapResidueProbeFailure.BINDING -> HeapResidueCopyKey.VALUE_STAGE_BINDING
        HeapResidueProbeFailure.HIDDEN_API -> HeapResidueCopyKey.VALUE_STAGE_HIDDEN_API
        HeapResidueProbeFailure.DUMP -> HeapResidueCopyKey.VALUE_STAGE_DUMP
        HeapResidueProbeFailure.TIMEOUT -> HeapResidueCopyKey.VALUE_STAGE_TIMEOUT
        HeapResidueProbeFailure.MALFORMED_HPROF -> HeapResidueCopyKey.VALUE_STAGE_MALFORMED_HPROF
        HeapResidueProbeFailure.STREAM -> HeapResidueCopyKey.VALUE_STAGE_STREAM
    }

    private fun HeapResidueReport.collectedSnapshot(): Boolean =
        stage == HeapResidueStage.READY && outcome in setOf(
            HeapResidueOutcome.OBSERVED,
            HeapResidueOutcome.NOT_OBSERVED,
            HeapResidueOutcome.INCONCLUSIVE,
        )

    private fun HeapResidueArgument.rawArgumentName(): String = when (this) {
        HeapResidueArgument.PACKAGE_NAME -> "package-name"
        HeapResidueArgument.NICE_NAME -> "nice-name"
        HeapResidueArgument.APP_DATA_DIR -> "app-data-dir"
    }

    private fun traceCount(count: Int): UiText =
        plural(HeapResidueCopyKey.PLURAL_TRACES_COUNT, count.toLong())

    private fun arguments(count: Int): UiText =
        plural(HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT, count.toLong())

    private fun plural(key: HeapResidueCopyKey, count: Long): UiText =
        UiText.Plural(key, count, listOf(TextArg.Count(count)))

    private fun message(key: HeapResidueCopyKey): UiText = UiText.Message(key)

    private fun row(
        label: HeapResidueCopyKey,
        value: UiText,
        status: DetectorStatus,
        detail: UiText? = null,
        canExportHeap: Boolean = false,
    ): HeapResidueDetailRowCopy = HeapResidueDetailRowCopy(
        label = UiText.Message(label),
        value = value,
        status = status,
        detail = detail,
        canExportHeap = canExportHeap,
    )
}
