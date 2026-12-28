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

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapClassification
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowCopy
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedDetailRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowIcon


internal fun LSPosedReport.heapStatus(): DetectorStatus = when {
    nativeHeapHitCount > 0 -> DetectorStatus.info(InfoKind.SUPPORT)
    runtimeHeap.coverageKnown && runtimeHeap.coverageComplete &&
        nativeHeapAvailable -> DetectorStatus.allClear()
    else -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun LSPosedReport.heapAssessmentStatus(): DetectorStatus = when {
    heapAssessment.heapSeverity == LSPosedSignalSeverity.DANGER -> DetectorStatus.danger()
    heapAssessment.heapSeverity == LSPosedSignalSeverity.WARNING -> DetectorStatus.warning()
    heapAssessment.classification == LSPosedHeapClassification.NO_EARLY_RESIDUE ->
        DetectorStatus.allClear()
    else -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun LSPosedHeapSample.describeHeapSample(label: String): String = buildString {
    append(label)
    if (phase.isNotEmpty()) {
        append(" (")
        append(phase)
        append(")")
    }
    append(": ")
    append(
        when {
            !captured -> "Not captured"
            !available -> "Incomplete / unavailable"
            else -> "Captured"
        }
    )
    append("; regions=")
    append(scannedRegions)
    append("; hits=")
    append(hitCount)
    append(" region(s); recorded evidence=")
    append(matches.size)
    if (coverageKnown) {
        append("; resident_read=")
        append(readBytes)
        append("/")
        append(residentBytes)
        append(" bytes")
        append("; mapped=")
        append(mappedBytes)
        append(" bytes")
        append("; resident_coverage=")
        append(if (coverageComplete) "complete" else "limited")
        append("; budget_exhausted=")
        append(budgetExhausted)
        append("; legacy-window fallback may read nonresident pages")
    }
    for ((index, match) in matches.withIndex()) {
        appendLine()
        append("Evidence #")
        append(index + 1)
        append(": ")
        if (match.identifier != null) {
            append("Complete candidate identifier: ")
            append(match.identifier)
        } else {
            append("Keyword only: ")
            append(match.keyword)
            append(" (full package/class name not recovered)")
        }
        appendLine()
        if (match.surroundingToken != null) {
            append("Contiguous token (diagnostic only): ").append(match.surroundingToken).appendLine()
        }
        append("Matched keyword: ").append(match.keyword).appendLine()
        append("Region: ").append(match.region).appendLine()
        append("Phase: ").append(match.phase)
        append(" | sample=").append(match.sample)
        append(" | offset=").append(match.regionOffset)
        append(" | startup-argument-like=").append(match.startupArgumentLike)
    }
}

/** The scan section's rows, in order, with the icon and typed copy key each row shows. */
internal enum class ScanRow(
    val label: String,
    val icon: LSPosedRowIcon? = null,
    val copyKey: LSPosedCopyKey,
) {
    DANGER_SIGNALS("Danger signals", copyKey = LSPosedCopyKey.SCAN_DANGER_SIGNALS),
    REVIEW_SIGNALS("Review signals", copyKey = LSPosedCopyKey.SCAN_REVIEW_SIGNALS),
    CLASS_HITS("Class hits", copyKey = LSPosedCopyKey.SCAN_CLASS_HITS),
    CLASS_LOADER_HITS("ClassLoader hits", copyKey = LSPosedCopyKey.SCAN_CLASSLOADER_HITS),
    BRIDGE_FIELD_HITS("Bridge field hits", LSPosedRowIcon.BRIDGE, LSPosedCopyKey.SCAN_BRIDGE_FIELD_HITS),
    STACK_HITS("Stack hits", LSPosedRowIcon.HOOK, LSPosedCopyKey.SCAN_STACK_HITS),
    CALLBACK_HITS("Callback hits", copyKey = LSPosedCopyKey.SCAN_CALLBACK_HITS),
    BINDER_HITS("Binder hits", copyKey = LSPosedCopyKey.SCAN_BINDER_HITS),
    RUNTIME_ARTIFACT_HITS("Runtime artifact hits", copyKey = LSPosedCopyKey.SCAN_RUNTIME_ARTIFACT_HITS),
    RUNTIME_ARTIFACTS_AVAILABILITY(
        "Runtime artifacts availability",
        copyKey = LSPosedCopyKey.SCAN_RUNTIME_ARTIFACTS_AVAILABILITY,
    ),
    LOGCAT_HITS("Logcat hits", copyKey = LSPosedCopyKey.SCAN_LOGCAT_HITS),
    LOGCAT_AVAILABILITY("Logcat availability", copyKey = LSPosedCopyKey.SCAN_LOGCAT_AVAILABILITY),
    DIRTY_POLICY_HITS("Dirty policy hits", LSPosedRowIcon.POLICY, LSPosedCopyKey.SCAN_DIRTY_POLICY_HITS),
    DIRTY_POLICY_AVAILABILITY(
        "Dirty policy availability",
        LSPosedRowIcon.POLICY,
        LSPosedCopyKey.SCAN_DIRTY_POLICY_AVAILABILITY,
    ),
    MANAGER_PACKAGES("Manager packages", LSPosedRowIcon.PACKAGE, LSPosedCopyKey.SCAN_MANAGER_PACKAGES),
    MODULE_APPS("Module apps", copyKey = LSPosedCopyKey.SCAN_MODULE_APPS),
    NATIVE_MAPS("Native maps", copyKey = LSPosedCopyKey.SCAN_NATIVE_MAPS),
    NATIVE_HEAP("Native heap", LSPosedRowIcon.MEMORY, LSPosedCopyKey.SCAN_NATIVE_HEAP),
    NATIVE_ART_CLASSLOADERS("ART ClassLoaders", LSPosedRowIcon.MEMORY, LSPosedCopyKey.SCAN_ART_LOADERS),
    HEAP_ASSESSMENT("Heap assessment", LSPosedRowIcon.MEMORY, LSPosedCopyKey.SCAN_HEAP_ASSESSMENT),
    EARLY_HEAP("Early heap", LSPosedRowIcon.MEMORY, LSPosedCopyKey.SCAN_EARLY_HEAP),
    PACKAGE_VISIBILITY("Package visibility", LSPosedRowIcon.PACKAGE, LSPosedCopyKey.SCAN_PACKAGE_VISIBILITY),
    ;

    fun labelCopy(): UiText = lsposedText(copyKey)

    fun copyRow(value: UiText, detail: UiText? = null): LSPosedRowCopy =
        LSPosedRowCopy(label = labelCopy(), value = value, detail = detail)

    fun placeholder(status: DetectorStatus, value: String, valueCopy: UiText) =
        LSPosedDetailRowModel(
            label = label,
            value = value,
            status = status,
            icon = icon,
            copy = copyRow(valueCopy),
        )
}
