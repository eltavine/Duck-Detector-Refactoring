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
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodOutcome
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignal
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy

internal fun propertyCopyStatus(report: PlayIntegrityFixReport): DetectorStatus {
    return when {
        report.propertySignals.any { it.severity == PlayIntegrityFixSignalSeverity.DANGER } ->
            DetectorStatus.danger()

        report.propertySignals.any { it.severity == PlayIntegrityFixSignalSeverity.WARNING } ->
            DetectorStatus.warning()

        else -> DetectorStatus.allClear()
    }
}

internal fun signalCopyStatus(signal: PlayIntegrityFixSignal): DetectorStatus {
    return when (signal.severity) {
        PlayIntegrityFixSignalSeverity.DANGER -> DetectorStatus.danger()
        PlayIntegrityFixSignalSeverity.WARNING -> DetectorStatus.warning()
    }
}

internal fun methodCopyStatus(outcome: PlayIntegrityFixMethodOutcome): DetectorStatus {
    return when (outcome) {
        PlayIntegrityFixMethodOutcome.CLEAN -> DetectorStatus.allClear()
        PlayIntegrityFixMethodOutcome.DETECTED -> DetectorStatus.danger()
        PlayIntegrityFixMethodOutcome.WARNING -> DetectorStatus.warning()
        PlayIntegrityFixMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    }
}

internal fun placeholderCopyRow(
    label: UiText,
    value: UiText,
    status: DetectorStatus,
    monospace: Boolean = false,
): PlayIntegrityFixDetailRowCopy {
    return PlayIntegrityFixDetailRowCopy(
        label = label,
        value = value,
        status = status,
        detailMonospace = monospace,
    )
}

internal fun placeholderCopyRows(
    labels: List<UiText>,
    value: UiText,
    status: DetectorStatus,
    monospace: Boolean = false,
): List<PlayIntegrityFixDetailRowCopy> {
    return labels.map { label -> placeholderCopyRow(label, value, status, monospace) }
}
