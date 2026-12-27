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

package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey

internal fun daemonNamesText(report: SuReport): UiText {
    val names = report.daemons.map { it.name }.distinct()
    return when {
        names.isEmpty() -> UiText.Message(SuCopyKey.VALUE_NONE)
        names.size <= MAX_NAMED_DAEMONS -> UiText.Literal(names.joinToString("/"))
        else -> UiText.Message(
            key = SuCopyKey.DAEMON_NAMES_OVERFLOW,
            args = listOf(
                TextArg.Literal(names.take(MAX_NAMED_DAEMONS).joinToString("/")),
                TextArg.Count((names.size - MAX_NAMED_DAEMONS).toLong()),
            ),
        )
    }
}

internal fun daemonStatus(report: SuReport): DetectorStatus =
    if (report.daemons.isEmpty()) DetectorStatus.allClear() else DetectorStatus.danger()

internal fun artifactCountText(report: SuReport): UiText =
    if (report.suBinaries.isEmpty()) UiText.Message(SuCopyKey.VALUE_NONE) else UiText.Literal(report.suBinaries.size.toString())

internal fun artifactStatus(report: SuReport): DetectorStatus =
    if (report.suBinaries.isEmpty()) DetectorStatus.allClear() else DetectorStatus.danger()

internal fun contextValueText(report: SuReport): UiText = when {
    report.selfContextAbnormal -> UiText.Message(SuCopyKey.VALUE_ABNORMAL)
    report.selfContext.isNotBlank() -> UiText.Message(SuCopyKey.VALUE_NORMAL)
    else -> UiText.Message(SuCopyKey.VALUE_UNKNOWN)
}

internal fun contextStatus(report: SuReport): DetectorStatus = when {
    report.selfContextAbnormal -> DetectorStatus.danger()
    report.selfContext.isNotBlank() -> DetectorStatus.allClear()
    else -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun processCountText(report: SuReport): UiText = when {
    !report.nativeAvailable -> UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE)
    report.suspiciousProcesses.isNotEmpty() -> UiText.Literal(report.suspiciousProcesses.size.toString())
    else -> UiText.Literal("0")
}

internal fun processStatus(report: SuReport): DetectorStatus = when {
    !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
    report.suspiciousProcesses.isNotEmpty() -> DetectorStatus.danger()
    else -> DetectorStatus.allClear()
}

internal fun suspiciousProcessesText(report: SuReport): UiText = when {
    !report.nativeAvailable -> UiText.Message(SuCopyKey.VALUE_UNAVAILABLE)
    report.suspiciousProcesses.isEmpty() -> UiText.Message(SuCopyKey.VALUE_NONE)
    else -> UiText.Literal(report.suspiciousProcesses.size.toString())
}

internal fun suspiciousProcessesStatus(report: SuReport): DetectorStatus = when {
    !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
    report.suspiciousProcesses.isNotEmpty() -> DetectorStatus.danger()
    else -> DetectorStatus.allClear()
}

internal fun probePathText(report: SuReport): UiText = when {
    report.nativeAvailable -> UiText.Message(SuCopyKey.VALUE_JNI_SYSCALL_SCAN)
    report.selfContext.isNotBlank() -> UiText.Message(SuCopyKey.VALUE_FALLBACK_SELF_READ)
    else -> UiText.Message(SuCopyKey.VALUE_UNAVAILABLE)
}

internal fun probePathStatus(report: SuReport): DetectorStatus = when {
    report.nativeAvailable -> DetectorStatus.allClear()
    report.selfContext.isNotBlank() -> DetectorStatus.info(InfoKind.SUPPORT)
    else -> DetectorStatus.info(InfoKind.ERROR)
}

private const val MAX_NAMED_DAEMONS = 2
