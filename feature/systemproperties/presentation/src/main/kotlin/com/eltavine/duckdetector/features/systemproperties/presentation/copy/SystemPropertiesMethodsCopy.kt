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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

internal fun buildMethodRowsCopy(report: SystemPropertiesReport): List<SystemPropertiesRowCopy> =
    when (report.stage) {
        SystemPropertiesStage.LOADING -> placeholderMethodRowsCopy(DetectorStatus.info(InfoKind.SUPPORT), Key.VALUE_PENDING)
        SystemPropertiesStage.FAILED -> placeholderMethodRowsCopy(DetectorStatus.info(InfoKind.ERROR), Key.VALUE_FAILED)
        SystemPropertiesStage.READY -> report.methods.map(::methodRowCopy) +
            listOfNotNull(report.propertyAreaMtimes.takeIf { it.isNotEmpty() }?.let(::propertyAreaMtimeRowCopy))
    }

private fun placeholderMethodRowsCopy(status: DetectorStatus, value: Key): List<SystemPropertiesRowCopy> =
    SystemPropertiesMethodId.entries.map { methodId ->
        SystemPropertiesRowCopy(
            label = Text.message(Text.methodLabel(methodId)),
            value = Text.message(value),
            status = status,
        )
    }

private fun methodRowCopy(result: SystemPropertiesMethodResult): SystemPropertiesRowCopy {
    val semantics = result.semantics
    if (semantics == null) {
        return SystemPropertiesRowCopy(
            label = Text.raw(result.label),
            value = Text.raw(result.summary),
            status = methodStatus(result.outcome),
            detail = result.detail?.let(Text::raw),
            detailMonospace = true,
        )
    }
    val row = typedMethodRow(semantics) ?: return SystemPropertiesRowCopy(
        label = Text.raw(result.label),
        value = Text.raw(result.summary),
        status = methodStatus(result.outcome),
        detail = result.detail?.let(Text::raw),
        detailMonospace = true,
    )
    return row.copy(status = methodStatus(result.outcome))
}

private fun typedMethodRow(semantics: SystemPropertiesMethodSemantics): SystemPropertiesRowCopy? {
    val label = Text.message(Text.methodLabel(semantics.methodId))
    return when (semantics) {
        is SystemPropertiesMethodSemantics.HitCount -> hitCountRow(label, semantics)
        is SystemPropertiesMethodSemantics.BuildConstants -> row(
            label,
            when {
                semantics.dangerCount > 0 -> danger(semantics.dangerCount)
                semantics.warningCount > 0 -> warning(semantics.warningCount)
                semantics.signalCount > 0 -> Text.message(Key.VALUE_CLEAN)
                else -> Text.message(Key.VALUE_UNAVAILABLE)
            },
            Text.message(Key.METHOD_DETAIL_BUILD),
        )
        is SystemPropertiesMethodSemantics.SourceConsistency -> row(
            label,
            when {
                semantics.dangerCount > 0 -> danger(semantics.dangerCount)
                semantics.signalCount > 0 -> mismatch(semantics.signalCount)
                else -> Text.message(Key.VALUE_ALIGNED)
            },
            Text.message(Key.METHOD_DETAIL_SOURCE),
        )
        is SystemPropertiesMethodSemantics.CrossCheckRules -> row(
            label,
            when {
                semantics.dangerCount > 0 -> danger(semantics.dangerCount)
                semantics.signalCount > 0 -> warning(semantics.signalCount)
                else -> Text.message(Key.VALUE_ALIGNED)
            },
            Text.message(Key.METHOD_DETAIL_CROSS_CHECK),
        )
        is SystemPropertiesMethodSemantics.PropAreaLayout -> row(
            label,
            when {
                semantics.holeCount > 0 -> holes(semantics.holeCount)
                semantics.reviewCount > 0 -> Text.message(Key.VALUE_REVIEW_OBSERVATIONS)
                semantics.overlapContexts.isNotEmpty() -> Text.message(Key.VALUE_ALLOCATION_OVERLAP)
                !semantics.available -> Text.message(Key.VALUE_UNAVAILABLE)
                semantics.parseFailures > 0 -> Text.message(Key.VALUE_PARTIAL_COVERAGE)
                else -> Text.message(Key.VALUE_CLEAN)
            },
            propAreaDetail(semantics),
        )
        is SystemPropertiesMethodSemantics.PropertyCatalog -> row(
            label,
            Text.message(Key.METHOD_OBSERVED_RATIO, Text.count(semantics.observedCount), Text.count(semantics.totalCount)),
            Text.plural(Key.METHOD_CATALOG_DETAIL, semantics.infoCount, Text.count(semantics.infoCount)),
        )
        is SystemPropertiesMethodSemantics.MappedPropertyValues -> row(
            label,
            when {
                semantics.mismatchCount > 0 -> mismatch(semantics.mismatchCount)
                semantics.checkedCount > 0 -> Text.message(Key.METHOD_CHECKED, Text.count(semantics.checkedCount))
                else -> Text.message(Key.VALUE_UNAVAILABLE)
            },
            Text.plural(Key.METHOD_MAPPED_DETAIL, semantics.areaCount, Text.count(semantics.areaCount)),
        )
        is SystemPropertiesMethodSemantics.BuildPropertyConsistency -> row(
            label,
            when {
                semantics.mismatchCount > 0 -> mismatch(semantics.mismatchCount)
                semantics.complete -> Text.message(Key.METHOD_CHECKED, Text.count(semantics.totalCount))
                else -> Text.message(
                    Key.METHOD_FULLY_CHECKED,
                    Text.count(semantics.completeCount),
                    Text.count(semantics.totalCount),
                )
            },
            buildConsistencyDetail(semantics),
        )
    }
}

private fun hitCountRow(
    label: UiText,
    semantics: SystemPropertiesMethodSemantics.HitCount,
): SystemPropertiesRowCopy? {
    val summary = when (semantics.methodId) {
        SystemPropertiesMethodId.REFLECTION_API,
        SystemPropertiesMethodId.GETPROP_SNAPSHOT,
        SystemPropertiesMethodId.NATIVE_LIBC,
        SystemPropertiesMethodId.RAW_BOOT_PARAMS ->
            if (semantics.hits > 0) hits(semantics.hits)
            else Text.message(Key.VALUE_UNAVAILABLE)
        SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK ->
            if (semantics.hits > 0) Text.plural(Key.METHOD_FALLBACK, semantics.hits, Text.count(semantics.hits))
            else Text.message(Key.VALUE_NOT_NEEDED)
        else -> return null
    }
    val detail = when (semantics.methodId) {
        SystemPropertiesMethodId.REFLECTION_API -> Text.message(Key.METHOD_DETAIL_REFLECTION)
        SystemPropertiesMethodId.GETPROP_SNAPSHOT -> Text.message(Key.METHOD_DETAIL_GETPROP)
        SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK -> Text.message(Key.METHOD_DETAIL_JVM)
        SystemPropertiesMethodId.NATIVE_LIBC -> Text.message(Key.METHOD_DETAIL_NATIVE_LIBC)
        SystemPropertiesMethodId.RAW_BOOT_PARAMS -> Text.message(Key.METHOD_DETAIL_RAW_BOOT)
        else -> return null
    }
    return row(label, summary, detail)
}

private fun propAreaDetail(semantics: SystemPropertiesMethodSemantics.PropAreaLayout): UiText {
    if (!semantics.available) return Text.message(Key.METHOD_PROP_AREA_SCAN_UNAVAILABLE)
    val base = Text.plural(
        Key.METHOD_PROP_AREA_SCANNED,
        semantics.contextCount,
        Text.count(semantics.contextCount),
        Text.count(semantics.parseFailures),
    )
    if (semantics.overlapContexts.isEmpty()) return base
    return Text.lines(
        base,
        Text.message(Key.METHOD_OVERLAP_LINE, Text.rawArg(semantics.overlapContexts.joinToString())),
    )
}

private fun hits(count: Int): UiText =
    Text.plural(Key.METHOD_HITS, count, Text.count(count))

private fun danger(count: Int): UiText =
    Text.plural(Key.METHOD_DANGER, count, Text.count(count))

private fun warning(count: Int): UiText =
    Text.plural(Key.METHOD_WARNING, count, Text.count(count))

private fun mismatch(count: Int): UiText =
    Text.plural(Key.METHOD_MISMATCH, count, Text.count(count))

private fun holes(count: Int): UiText =
    Text.plural(Key.METHOD_HOLE, count, Text.count(count))

private fun buildConsistencyDetail(semantics: SystemPropertiesMethodSemantics.BuildPropertyConsistency): UiText {
    val blocks = buildList {
        add(Text.message(Key.METHOD_CONSISTENCY_INTRO))
        when (semantics.overridesActive) {
            true -> add(Text.message(Key.METHOD_CONSISTENCY_OVERRIDE_ACTIVE))
            null -> add(Text.message(Key.METHOD_CONSISTENCY_OVERRIDE_UNKNOWN))
            false -> Unit
        }
        semantics.comparisons.forEach { add(buildComparisonDetail(it)) }
        if (semantics.unsupportedFields.isNotEmpty()) {
            add(Text.message(Key.METHOD_CONSISTENCY_UNSUPPORTED_FIELDS, Text.rawArg(semantics.unsupportedFields.joinToString())))
        }
    }
    return blocks.reduce(Text::blocks)
}

private fun row(label: UiText, value: UiText, detail: UiText): SystemPropertiesRowCopy =
    SystemPropertiesRowCopy(
        label = label,
        value = value,
        status = DetectorStatus.info(InfoKind.SUPPORT),
        detail = detail,
        detailMonospace = true,
    )

private fun methodStatus(outcome: SystemPropertiesMethodOutcome): DetectorStatus = when (outcome) {
    SystemPropertiesMethodOutcome.CLEAN -> DetectorStatus.allClear()
    SystemPropertiesMethodOutcome.WARNING -> DetectorStatus.warning()
    SystemPropertiesMethodOutcome.DANGER -> DetectorStatus.danger()
    SystemPropertiesMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    SystemPropertiesMethodOutcome.ERROR -> DetectorStatus.info(InfoKind.ERROR)
}
