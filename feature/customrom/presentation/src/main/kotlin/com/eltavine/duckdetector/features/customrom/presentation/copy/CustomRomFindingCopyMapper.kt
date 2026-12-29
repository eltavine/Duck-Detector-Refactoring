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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFindingDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomLabel
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationCopy
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.PropAreaHoleRange
import com.eltavine.duckdetector.features.customrom.domain.ResourceMapDevice

/** Copy for synthetic ROM labels; real ROM brands and raw evidence return null. */
internal fun romLabelCopy(label: CustomRomLabel?): UiText? = when (label) {
    null -> null
    CustomRomLabel.CUSTOM_ROM -> message(CustomRomCopyKey.VALUE_CUSTOM_ROM)
    CustomRomLabel.OTHER_CUSTOM_ROM -> message(CustomRomCopyKey.VALUE_OTHER_CUSTOM_ROM)
    CustomRomLabel.MODIFIED_SYSTEM -> message(CustomRomCopyKey.VALUE_MODIFIED_SYSTEM)
    CustomRomLabel.NATIVE_SYMBOL_TRACE -> message(CustomRomCopyKey.VALUE_NATIVE_SYMBOL_TRACE)
}

/** ROM name for card display: typed generic labels translate, brands remain literal. */
internal fun romDisplayName(report: CustomRomReport, romName: String): UiText =
    romLabelCopy(report.detectedRomLabels[romName]) ?: literal(romName)

/** Message argument for a ROM name: real brands stay raw literals, synthetic labels translate. */
internal fun romDisplayArg(report: CustomRomReport, romName: String): TextArg =
    romLabelCopy(report.detectedRomLabels[romName])?.let(::nested) ?: raw(romName)

/** Joins up to two ROM names; unclassified brand pairs keep their original literal argument. */
internal fun romPairDisplayName(report: CustomRomReport, roms: List<String>): UiText {
    val names = roms.take(2)
    if (names.none { report.detectedRomLabels[it] != null }) return literal(names.joinToString("/"))
    return message(
        CustomRomCopyKey.VALUE_ROM_JOINED,
        romDisplayArg(report, names[0]),
        names.getOrNull(1)?.let { romDisplayArg(report, it) } ?: raw(""),
    )
}

/** One finding row shared by Build/Runtime and Framework sections. */
internal fun customRomFindingRow(report: CustomRomReport, finding: CustomRomFinding): CustomRomRowCopy {
    val label = finding.romLabel ?: report.detectedRomLabels[finding.romName]
    val value = romLabelCopy(label) ?: literal(finding.romName)
    return CustomRomRowCopy(
        label = literal(finding.signal),
        value = value,
        status = DetectorStatus.warning(),
        detail = findingDetailLines(finding),
        detailMonospace = true,
    )
}

/** Detail lines for one finding; unclassified producers keep their canonical detail literal. */
internal fun findingDetailLines(finding: CustomRomFinding): List<UiText> = when (val detail = finding.detailCopy) {
    is CustomRomFindingDetail.PolicyHits -> listOf(policyHitsCopy(detail))
    is CustomRomFindingDetail.ResourceMapInjection -> resourceMapDetailLines(detail)
    null -> listOf(literal(finding.detail))
}

/** Detail for a typed policy hit count: file path remains raw, hit count is counted copy. */
internal fun policyHitsCopy(detail: CustomRomFindingDetail.PolicyHits): UiText = message(
    CustomRomCopyKey.DETAIL_FINDING_POLICY_HITS,
    raw(detail.policyFile),
    nested(plural(CustomRomCopyKey.PLURAL_FINDING_POLICY_HITS, detail.hits)),
)

/** Detail lines for a typed resource-map injection explanation, one line per device. */
internal fun resourceMapDetailLines(detail: CustomRomFindingDetail.ResourceMapInjection): List<UiText> = buildList {
    add(
        message(
            CustomRomCopyKey.DETAIL_FINDING_RESOURCE_MAP_DEVICES,
            nested(plural(CustomRomCopyKey.PLURAL_FINDING_RESOURCE_MAP_DEVICES, detail.deviceCount)),
        ),
    )
    detail.devices.forEach { device -> add(resourceMapDeviceCopy(device)) }
}

internal fun resourceMapDeviceCopy(device: ResourceMapDevice): UiText = message(
    CustomRomCopyKey.DETAIL_FINDING_RESOURCE_MAP_DEVICE,
    raw(device.deviceId),
    nested(plural(CustomRomCopyKey.PLURAL_FINDING_RESOURCE_MAP_MAPPINGS, device.mappingCount)),
)

/** Localized category of a classified modification finding; null means keep canonical text. */
internal fun modificationCategoryCopy(finding: CustomRomModificationFinding): UiText? =
    modificationCategoryCopy(finding.copy)

/** Localized summary of a classified modification finding; null means keep canonical text. */
internal fun modificationSummaryCopy(finding: CustomRomModificationFinding): UiText? =
    modificationSummaryCopy(finding.copy)

internal fun modificationCategoryCopy(copy: CustomRomModificationCopy?): UiText? = when (copy?.kind) {
    null -> null
    CustomRomModificationKind.PROP_AREA -> message(CustomRomCopyKey.MODIFICATION_CATEGORY_PROP_AREA)
    CustomRomModificationKind.PROP_SERIAL -> message(CustomRomCopyKey.MODIFICATION_CATEGORY_PROP_SERIAL)
    CustomRomModificationKind.PROP_TAIL -> message(CustomRomCopyKey.MODIFICATION_CATEGORY_PROP_TAIL)
    CustomRomModificationKind.BOOTLOADER -> message(CustomRomCopyKey.MODIFICATION_CATEGORY_BOOTLOADER)
}

internal fun modificationSummaryCopy(copy: CustomRomModificationCopy?): UiText? = when (copy?.kind) {
    null -> null
    CustomRomModificationKind.PROP_AREA -> message(CustomRomCopyKey.MODIFICATION_SUMMARY_PROP_AREA)
    CustomRomModificationKind.PROP_SERIAL -> message(CustomRomCopyKey.MODIFICATION_SUMMARY_PROP_SERIAL)
    CustomRomModificationKind.PROP_TAIL -> message(CustomRomCopyKey.MODIFICATION_SUMMARY_PROP_TAIL)
    CustomRomModificationKind.BOOTLOADER -> message(CustomRomCopyKey.MODIFICATION_SUMMARY_BOOTLOADER)
}

/** Detail explanation for a modification finding; raw token details stay literal. */
internal fun modificationDetailCopy(finding: CustomRomModificationFinding): UiText =
    when (val detail = finding.copy?.detail) {
        null -> literal(finding.detail)
        is CustomRomModificationDetail.ResidualPropTail ->
            message(CustomRomCopyKey.DETAIL_MODIFICATION_PROP_TAIL, raw(detail.context))
        is CustomRomModificationDetail.PropAreaHoles -> propAreaHolesCopy(detail)
    }

private fun propAreaHolesCopy(detail: CustomRomModificationDetail.PropAreaHoles): UiText {
    val ranges = detail.ranges.map(::holeRangeText)
    val joined = ranges.reduceOrNull { accumulated, next ->
        message(CustomRomCopyKey.DETAIL_FINDING_RANGE_JOIN, nested(accumulated), nested(next))
    } ?: literal("")
    val shown = if (detail.holeCount > detail.ranges.size) {
        message(CustomRomCopyKey.DETAIL_MODIFICATION_PROP_AREA_HOLES_MORE, nested(joined))
    } else {
        joined
    }
    return message(
        CustomRomCopyKey.DETAIL_MODIFICATION_PROP_AREA_HOLES,
        raw(detail.context),
        nested(plural(CustomRomCopyKey.PLURAL_FINDING_HOLES, detail.holeCount)),
        nested(shown),
    )
}

private fun holeRangeText(range: PropAreaHoleRange): UiText =
    literal("@0x${range.offsetHex}+${range.length}")
