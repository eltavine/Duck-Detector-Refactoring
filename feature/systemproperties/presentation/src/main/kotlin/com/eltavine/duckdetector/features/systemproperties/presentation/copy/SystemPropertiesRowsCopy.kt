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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesTypedEvidence
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text
import com.eltavine.duckdetector.features.systemproperties.presentation.infoRow
import com.eltavine.duckdetector.features.systemproperties.presentation.signalRow

internal data class SystemPropertiesRowsCopy(
    val coreRows: List<SystemPropertiesRowCopy>,
    val bootRows: List<SystemPropertiesRowCopy>,
    val buildRows: List<SystemPropertiesRowCopy>,
    val sourceRows: List<SystemPropertiesRowCopy>,
    val consistencyRows: List<SystemPropertiesRowCopy>,
    val infoRows: List<SystemPropertiesRowCopy>,
)

internal fun buildRowsCopy(
    report: SystemPropertiesReport,
): SystemPropertiesRowsCopy {
    val evidence = report.typedEvidence
    val propertyEvidence = evidence.propertySignals + evidence.propAreaSignals
    return SystemPropertiesRowsCopy(
        coreRows = propertyRows(
            report,
            propertyEvidence,
            setOf(
                SystemPropertyCategory.SECURITY_CORE,
                SystemPropertyCategory.ROOT_RUNTIME,
                SystemPropertyCategory.CUSTOM_ROM,
            ),
        ),
        bootRows = propertyRows(
            report,
            propertyEvidence,
            setOf(SystemPropertyCategory.VERIFIED_BOOT, SystemPropertyCategory.PARTITION_VERITY),
        ),
        buildRows = propertyRows(
            report,
            propertyEvidence,
            setOf(SystemPropertyCategory.BUILD_PROFILE),
        ),
        sourceRows = propertyRows(
            report,
            propertyEvidence,
            setOf(SystemPropertyCategory.SOURCE_CONSISTENCY),
        ),
        consistencyRows = propertyRows(
            report,
            propertyEvidence,
            setOf(SystemPropertyCategory.PROPERTY_CONSISTENCY),
        ),
        infoRows = infoRows(report, evidence),
    )
}

/** Explicit lookup by typed evidence, never by matching canonical English text. */
internal fun SystemPropertiesTypedEvidence.semanticsFor(
    signal: SystemPropertySignal,
    info: Boolean,
): SystemPropertiesSignalSemantics? {
    val entries: List<SystemPropertiesSignalEvidence> =
        if (info) infoSignals else propertySignals
    return (entries.firstOrNull { it.signal === signal } ?: entries.firstOrNull { it.signal == signal })?.semantics
}

private fun propertyRows(
    report: SystemPropertiesReport,
    evidence: List<SystemPropertiesSignalEvidence>,
    categories: Set<SystemPropertyCategory>,
): List<SystemPropertiesRowCopy> {
    if (report.stage == SystemPropertiesStage.LOADING || report.stage == SystemPropertiesStage.FAILED) {
        val monospace = SystemPropertyCategory.SOURCE_CONSISTENCY in categories ||
            SystemPropertyCategory.PROPERTY_CONSISTENCY in categories
        return placeholderRowsCopy(report.stage, labelsFor(categories), monospace)
    }
    val signals = report.signals.filter { it.category in categories }.sortedBy { it.property }
    return signals.map { signal ->
        val semantics = (evidence.firstOrNull { it.signal === signal } ?: evidence.firstOrNull { it.signal == signal })?.semantics
        buildPropertyRowCopy(signal, semantics, signalRow(signal))
    }
}

private fun infoRows(
    report: SystemPropertiesReport,
    evidence: SystemPropertiesTypedEvidence,
): List<SystemPropertiesRowCopy> {
    if (report.stage == SystemPropertiesStage.LOADING || report.stage == SystemPropertiesStage.FAILED) {
        return placeholderRowsCopy(report.stage, INFO_PLACEHOLDER_LABELS, monospace = true)
    }
    val signals = report.infoSignals.sortedBy { it.property }
    return signals.map { signal ->
        buildInfoRowCopy(signal, evidence.semanticsFor(signal, info = true), infoRow(signal))
    }
}

private fun placeholderRowsCopy(
    stage: SystemPropertiesStage,
    labels: List<UiText>,
    monospace: Boolean,
): List<SystemPropertiesRowCopy> {
    val value = if (stage == SystemPropertiesStage.FAILED) Key.VALUE_ERROR else Key.VALUE_PENDING
    val status = if (stage == SystemPropertiesStage.FAILED) {
        DetectorStatus.info(InfoKind.ERROR)
    } else {
        DetectorStatus.info(InfoKind.SUPPORT)
    }
    return labels.map { label ->
        SystemPropertiesRowCopy(
            label = label,
            value = Text.message(value),
            status = status,
            detailMonospace = monospace,
        )
    }
}

private fun labelsFor(categories: Set<SystemPropertyCategory>): List<UiText> = when {
    SystemPropertyCategory.SECURITY_CORE in categories ->
        listOf("ro.secure", "ro.debuggable", "service.adb.root", "init.svc.magisk_daemon").map(Text::raw)
    SystemPropertyCategory.VERIFIED_BOOT in categories ->
        listOf("ro.boot.verifiedbootstate", "ro.boot.flash.locked", "partition.system.verified").map(Text::raw)
    SystemPropertyCategory.BUILD_PROFILE in categories ->
        listOf("ro.build.type", "ro.build.tags", "Build.TAGS", "Build.FINGERPRINT").map(Text::raw)
    SystemPropertyCategory.SOURCE_CONSISTENCY in categories ->
        listOf("ro.boot.verifiedbootstate", "ro.build.type").map(Text::raw)
    else -> listOf(
        Text.message(Key.PLACEHOLDER_VERIFIED_BOOT_COHERENCE),
        Text.message(Key.PLACEHOLDER_BUILD_TYPE_FINGERPRINT_TAIL),
        Text.message(Key.PLACEHOLDER_PROP_AREA_HOLE, Text.rawArg("u:object_r:shell_prop:s0")),
    )
}

private val INFO_PLACEHOLDER_LABELS = listOf("ro.product.model", "ro.build.version.security_patch", "ro.build.fingerprint")
    .map(Text::raw)
