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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodOutcome
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodResult
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignal
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalDetailKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSource
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSourceReading
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixTraceLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixCardCopy
import org.junit.Assert.assertEquals

internal fun assertStatus(actual: DetectorStatus, expected: DetectorStatus) {
    assertEquals("status severity", expected.severity, actual.severity)
    assertEquals("status infoKind", expected.infoKind, actual.infoKind)
}

internal fun assertMessage(text: UiText, key: PlayIntegrityFixCopyKey) {
    val message = text as? UiText.Message ?: error("Expected Message($key) but was $text")
    assertEquals(key, message.key)
}

internal fun assertLiteral(text: UiText, value: String) {
    assertEquals(UiText.Literal(value), text)
}

internal fun UiText.messageKey(): PlayIntegrityFixCopyKey {
    val message = this as? UiText.Message ?: error("Expected a Message but was $this")
    return message.key as PlayIntegrityFixCopyKey
}

internal fun UiText.pluralKey(): PlayIntegrityFixCopyKey {
    val plural = this as? UiText.Plural ?: error("Expected a Plural but was $this")
    return plural.key as PlayIntegrityFixCopyKey
}

internal fun signal(
    id: String = "signal-id",
    label: String = "canonical signal label",
    value: String = "raw signal value",
    group: PlayIntegrityFixGroup = PlayIntegrityFixGroup.PROPERTIES,
    category: PlayIntegrityFixPropertyCategory = PlayIntegrityFixPropertyCategory.CONTROL,
    severity: PlayIntegrityFixSignalSeverity = PlayIntegrityFixSignalSeverity.DANGER,
    source: PlayIntegrityFixSource = PlayIntegrityFixSource.REFLECTION,
    detail: String = "raw signal detail",
    detailMonospace: Boolean = false,
    labelKind: PlayIntegrityFixSignalLabel? = null,
    traceLabelKind: PlayIntegrityFixTraceLabel? = null,
    mismatchLabelKind: PlayIntegrityFixSignalLabel? = null,
    valueKind: PlayIntegrityFixValueKind = PlayIntegrityFixValueKind.RAW,
    detailKind: PlayIntegrityFixSignalDetailKind = PlayIntegrityFixSignalDetailKind.RAW,
    propertyName: String? = null,
    rawValue: String? = null,
    nonEmptySourceCount: Int = 0,
    sourceReadings: List<PlayIntegrityFixSourceReading> = emptyList(),
): PlayIntegrityFixSignal = PlayIntegrityFixSignal(
    id = id,
    label = label,
    value = value,
    group = group,
    category = category,
    severity = severity,
    source = source,
    detail = detail,
    detailMonospace = detailMonospace,
    labelKind = labelKind,
    traceLabelKind = traceLabelKind,
    mismatchLabelKind = mismatchLabelKind,
    valueKind = valueKind,
    detailKind = detailKind,
    propertyName = propertyName,
    rawValue = rawValue,
    nonEmptySourceCount = nonEmptySourceCount,
    sourceReadings = sourceReadings,
)

internal fun method(
    kind: PlayIntegrityFixMethodKind? = null,
    outcome: PlayIntegrityFixMethodOutcome = PlayIntegrityFixMethodOutcome.CLEAN,
    label: String = "canonical method label",
    summary: String = "canonical method summary",
    detail: String = "canonical method detail",
): PlayIntegrityFixMethodResult = PlayIntegrityFixMethodResult(
    label = label,
    summary = summary,
    outcome = outcome,
    detail = detail,
    kind = kind,
)

internal fun loadingReport(): PlayIntegrityFixReport = PlayIntegrityFixReport.loading()

internal fun failedReport(errorMessage: String? = "raw scan failure\nsecond line"): PlayIntegrityFixReport {
    val report = PlayIntegrityFixReport.failed(errorMessage ?: "unused")
    return if (errorMessage == null) report.copy(errorMessage = null) else report
}

internal fun readyReport(
    propertySignals: List<PlayIntegrityFixSignal> = emptyList(),
    consistencySignals: List<PlayIntegrityFixSignal> = emptyList(),
    nativeSignals: List<PlayIntegrityFixSignal> = emptyList(),
    checkedPropertyCount: Int = 0,
    reflectionHitCount: Int = 0,
    getpropHitCount: Int = 0,
    jvmHitCount: Int = 0,
    nativePropertyHitCount: Int = 0,
    nativeTraceCount: Int = 0,
    nativeAvailable: Boolean = true,
    methods: List<PlayIntegrityFixMethodResult> = emptyList(),
): PlayIntegrityFixReport = PlayIntegrityFixReport(
    stage = PlayIntegrityFixStage.READY,
    propertySignals = propertySignals,
    consistencySignals = consistencySignals,
    nativeSignals = nativeSignals,
    checkedPropertyCount = checkedPropertyCount,
    reflectionHitCount = reflectionHitCount,
    getpropHitCount = getpropHitCount,
    jvmHitCount = jvmHitCount,
    nativePropertyHitCount = nativePropertyHitCount,
    nativeTraceCount = nativeTraceCount,
    nativeAvailable = nativeAvailable,
    methods = methods,
)

internal fun PlayIntegrityFixReport.cardCopy(): PlayIntegrityFixCardCopy =
    PlayIntegrityFixCardCopyMapper().map(this)
