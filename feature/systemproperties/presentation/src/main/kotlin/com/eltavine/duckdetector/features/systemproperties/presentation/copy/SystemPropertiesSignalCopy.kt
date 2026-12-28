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

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesAdbRootState
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildComparisonEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildConstantId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.presentation.model.SystemPropertiesDetailRowModel
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

private const val MAX_BADGE_LENGTH = 18

internal fun buildPropertyRowCopy(
    signal: SystemPropertySignal,
    semantics: SystemPropertiesSignalSemantics?,
    fallback: SystemPropertiesDetailRowModel,
): SystemPropertiesRowCopy {
    val typed = when (semantics) {
        null, SystemPropertiesSignalSemantics.Literal -> null
        is SystemPropertiesSignalSemantics.Shared -> sharedRow(signal, semantics.semantics)
        is SystemPropertiesSignalSemantics.Rule -> ruleRow(signal, semantics)
        is SystemPropertiesSignalSemantics.AdbRoot -> adbRootRow(signal, semantics)
        is SystemPropertiesSignalSemantics.Info -> null
        is SystemPropertiesSignalSemantics.BuildConstant -> buildConstantRow(signal, semantics)
        is SystemPropertiesSignalSemantics.PropArea -> propAreaRow(signal, semantics)
        is SystemPropertiesSignalSemantics.MappedProperty -> mappedRow(signal, semantics)
        is SystemPropertiesSignalSemantics.BuildMismatch -> buildMismatchRow(signal, semantics)
    } ?: return literalRow(fallback)
    return typed
}

internal fun buildInfoRowCopy(
    signal: SystemPropertySignal,
    semantics: SystemPropertiesSignalSemantics?,
    fallback: SystemPropertiesDetailRowModel,
): SystemPropertiesRowCopy {
    val info = semantics as? SystemPropertiesSignalSemantics.Info ?: return literalRow(fallback)
    val label = info.label ?: return literalRow(fallback)
    return SystemPropertiesRowCopy(
        label = Text.message(Text.infoLabel(label)),
        value = Text.raw(badgeValue(signal.value)),
        status = DetectorStatus.info(InfoKind.SUPPORT),
        detail = Text.message(
            Key.INFO_DETAIL,
            Text.rawArg(signal.property),
            Text.nested(sourceLabelText(signal.source)),
            Text.rawArg(signal.value),
        ),
        detailMonospace = true,
    )
}

internal fun literalRow(model: SystemPropertiesDetailRowModel): SystemPropertiesRowCopy =
    SystemPropertiesRowCopy(
        label = Text.raw(model.label),
        value = Text.raw(model.value),
        status = model.status,
        detail = model.detail?.let(Text::raw),
        detailMonospace = model.detailMonospace,
    )

private fun ruleRow(signal: SystemPropertySignal, semantics: SystemPropertiesSignalSemantics.Rule): SystemPropertiesRowCopy {
    val description = Text.message(Text.ruleDescription(semantics.ruleId))
    val source = sourceLabelText(semantics.source)
    val base = Text.message(Key.RULE_DETAIL_BASE, Text.nested(description), Text.nested(source))
    val safe = semantics.expectedSafeValue
    val expected = safe?.let(Text::rawArg)
    val detail = when {
        safe != null && semantics.crossCheckSourceCount > 1 -> Text.message(
            Key.RULE_DETAIL_EXPECTED_CROSS,
            Text.nested(base),
            expected!!,
            Text.count(semantics.crossCheckSourceCount),
        )
        safe != null -> Text.message(Key.RULE_DETAIL_EXPECTED, Text.nested(base), expected!!)
        semantics.crossCheckSourceCount > 1 -> Text.message(
            Key.RULE_DETAIL_CROSS,
            Text.nested(base),
            Text.count(semantics.crossCheckSourceCount),
        )
        else -> base
    }
    return signalRow(signal, description, detail)
}

private fun adbRootRow(signal: SystemPropertySignal, semantics: SystemPropertiesSignalSemantics.AdbRoot): SystemPropertiesRowCopy {
    val description = Text.message(Key.RULE_ADB_ROOT_REQUEST)
    val detail = when (semantics.state) {
        SystemPropertiesAdbRootState.BOTH_ENABLED -> Text.message(Key.ADB_DETAIL_BOTH_ENABLED)
        SystemPropertiesAdbRootState.ROOT_ONLY ->
            Text.message(Key.ADB_DETAIL_ROOT_ONLY, Text.rawArg(semantics.debuggable))
        SystemPropertiesAdbRootState.DISABLED -> Text.message(Key.ADB_DETAIL_DISABLED)
        SystemPropertiesAdbRootState.UNUSUAL -> Text.message(Key.ADB_DETAIL_UNUSUAL)
    }
    return signalRow(signal, description, detail)
}

private fun buildConstantRow(
    signal: SystemPropertySignal,
    semantics: SystemPropertiesSignalSemantics.BuildConstant,
): SystemPropertiesRowCopy {
    val description = Text.message(Text.buildConstantLabel(semantics.constant))
    val propertyName = when (semantics.constant) {
        SystemPropertiesBuildConstantId.BUILD_TYPE -> "TYPE"
        SystemPropertiesBuildConstantId.BUILD_TAGS -> "TAGS"
        SystemPropertiesBuildConstantId.BUILD_FINGERPRINT -> "FINGERPRINT"
    }
    val detail = semantics.matchedPattern?.let {
        Text.message(Key.BUILD_DETAIL_MATCHED, Text.rawArg(it))
    } ?: Text.message(Key.BUILD_DETAIL_COLLECTED, Text.rawArg(propertyName))
    return signalRow(signal, description, detail)
}

private fun propAreaRow(signal: SystemPropertySignal, semantics: SystemPropertiesSignalSemantics.PropArea): SystemPropertiesRowCopy {
    val hasHole = semantics.holeCount > 0
    val description = Text.message(
        if (hasHole) Key.PROP_AREA_RESIDUE_DESCRIPTION else Key.PROP_AREA_METADATA_DESCRIPTION,
    )
    val value = if (hasHole) {
        Text.plural(
            Key.PROP_AREA_VALUE_HOLES,
            semantics.holeCount,
            Text.count(semantics.holeCount),
        )
    } else {
        Text.message(Key.VALUE_METADATA_DIFFERS)
    }
    val finding = semantics.rawFindingDetail?.takeIf { it.isNotBlank() }?.let(Text::raw)
        ?: Text.message(Key.PROP_AREA_FOUND_HOLE, Text.rawArg(semantics.context))
    val detail = Text.message(
        Key.PROP_AREA_DETAIL,
        Text.rawArg(semantics.context),
        Text.nested(finding),
    )
    return detailRow(signal, description, value, detail)
}

private fun mappedRow(signal: SystemPropertySignal, semantics: SystemPropertiesSignalSemantics.MappedProperty): SystemPropertiesRowCopy {
    val lines = buildList {
        add(Text.message(Key.MAPPED_AREA_LINE, Text.rawArg(semantics.context), Text.rawArg(semantics.areaValue)))
        semantics.areaProperty?.let { add(Text.message(Key.MAPPED_AREA_PROPERTY, Text.rawArg(it))) }
        add(
            semantics.libcValue?.let { Text.message(Key.MAPPED_LIBC_LINE, Text.rawArg(quoted(it))) }
                ?: Text.message(Key.MAPPED_LIBC_MISSING),
        )
    }
    return detailRow(
        signal = signal,
        description = Text.message(Key.MAPPED_DESCRIPTION),
        value = Text.message(Key.VALUE_MISMATCH),
        extraDetail = Text.joinLines(lines),
    )
}

private fun buildMismatchRow(
    signal: SystemPropertySignal,
    semantics: SystemPropertiesSignalSemantics.BuildMismatch,
): SystemPropertiesRowCopy = detailRow(
    signal = signal,
    description = Text.message(Key.BUILD_MISMATCH_DESCRIPTION),
    value = Text.message(Key.VALUE_MISMATCH),
    extraDetail = buildComparisonDetail(semantics.evidence),
)

internal fun buildComparisonDetail(evidence: SystemPropertiesBuildComparisonEvidence): UiText {
    val lines = buildList {
        add(Text.message(Key.BUILD_MISMATCH_FIELD, Text.rawArg(evidence.field), quotedArg(evidence.buildValue)))
        if (evidence.legacyUnknown) add(Text.message(Key.BUILD_MISMATCH_UNKNOWN))
        add(Text.message(Key.BUILD_MISMATCH_LIBC, quotedArg(evidence.libcExpected)))
        add(Text.message(Key.BUILD_MISMATCH_MAPPED, quotedArg(evidence.mappedExpected)))
        for (property in evidence.properties) {
            val libc = if (property.libcPairedMissing) {
                Text.nested(Text.message(Key.VALUE_MARKER_MISSING))
            } else {
                quotedArg(property.libcValue)
            }
            add(
                Text.message(
                    Key.BUILD_MISMATCH_USED_PROPERTY,
                    Text.rawArg(property.key),
                    libc,
                    quotedArg(property.mappedAreaValue),
                ),
            )
            if (property.includesAreaProperty) {
                add(Text.message(Key.MAPPED_AREA_PROPERTY, Text.rawArg(property.areaProperty.orEmpty())))
            }
        }
    }
    return Text.joinLines(lines)
}

private fun sharedRow(
    signal: SystemPropertySignal,
    semantics: SystemPropertySignalSemantics,
): SystemPropertiesRowCopy? {
    val row = when (semantics) {
        SystemPropertySignalSemantics.Literal -> null
        is SystemPropertySignalSemantics.RawBootParameterMismatch -> shared(
            signal, Key.SHARED_RAW_BOOT_DESCRIPTION, Key.VALUE_CONTRADICTION,
            Text.message(
                Key.SHARED_RAW_BOOT_DETAIL,
                Text.rawArg(semantics.propertyName),
                Text.nested(sourceLabelText(semantics.propertySource)),
                Text.rawArg(semantics.propertyValue),
                Text.nested(bootSourceLabel(semantics.bootSource)),
                Text.rawArg(semantics.bootValue),
            ),
        )
        is SystemPropertySignalSemantics.VerifiedBootCoherence -> shared(
            signal, Key.SHARED_VERIFIED_BOOT_DESCRIPTION, Key.VALUE_CONTRADICTION,
            Text.message(
                Key.SHARED_VERIFIED_BOOT_DETAIL,
                Text.rawArg(semantics.verifiedBootState),
                Text.rawArg(semantics.flashLocked),
                Text.rawArg(semantics.vbmetaDeviceState),
            ),
        )
        is SystemPropertySignalSemantics.BuildProfileCoherence -> shared(
            signal, Key.SHARED_BUILD_PROFILE_DESCRIPTION, Key.VALUE_CONTRADICTION,
            Text.message(Key.SHARED_BUILD_PROFILE_DETAIL, Text.rawArg(semantics.buildType), Text.rawArg(semantics.debuggable)),
        )
        is SystemPropertySignalSemantics.PartitionVerificationCoherence -> {
            val lines = buildList {
                add(Text.message(Key.SHARED_PARTITION_VERIFICATION_DETAIL, Text.rawArg(semantics.verifiedBootState)))
                if (semantics.disabledPartitions.isNotEmpty()) {
                    add(Text.message(Key.SHARED_PARTITION_DISABLED_LINE, Text.rawArg(semantics.disabledPartitions.joinToString())))
                }
                if (semantics.loggingPartitions.isNotEmpty()) {
                    add(Text.message(Key.SHARED_PARTITION_LOGGING_LINE, Text.rawArg(semantics.loggingPartitions.joinToString())))
                }
            }
            val valueKey = if (semantics.disabledPartitions.isNotEmpty()) Key.VALUE_DISABLED else Key.VALUE_LOGGING
            shared(signal, Key.SHARED_PARTITION_VERIFICATION_DESCRIPTION, valueKey, Text.joinLines(lines))
        }
        is SystemPropertySignalSemantics.SourceMismatch -> {
            val lines = semantics.observations.map { observation ->
                Text.message(
                    Key.SHARED_SOURCE_MISMATCH_OBSERVATION,
                    Text.nested(sourceLabelText(observation.source)),
                    Text.rawArg(observation.value),
                )
            }
            shared(signal, Key.SHARED_SOURCE_MISMATCH_DESCRIPTION, Key.VALUE_DIVERGED, Text.joinLines(lines))
        }
        is SystemPropertySignalSemantics.FrameworkConstantDrift -> shared(
            signal, Key.SHARED_FRAMEWORK_DRIFT_DESCRIPTION, Key.VALUE_DRIFT,
            Text.message(
                Key.SHARED_FRAMEWORK_DRIFT_DETAIL,
                Text.rawArg(semantics.propertyName),
                Text.rawArg(semantics.propertyValue),
                Text.rawArg(semantics.frameworkName),
                Text.rawArg(semantics.frameworkValue),
            ),
        )
        is SystemPropertySignalSemantics.BuildTypeFingerprintTail -> shared(
            signal, Key.SHARED_BUILD_TYPE_TAIL_DESCRIPTION, Key.VALUE_TYPE_DRIFT,
            Text.message(Key.SHARED_BUILD_TYPE_TAIL_DETAIL, Text.rawArg(semantics.buildType), Text.rawArg(semantics.fingerprintType)),
        )
        is SystemPropertySignalSemantics.BuildTagsFingerprintTail -> shared(
            signal, Key.SHARED_BUILD_TAGS_TAIL_DESCRIPTION, Key.VALUE_TAGS_DRIFT,
            Text.message(Key.SHARED_BUILD_TAGS_TAIL_DETAIL, Text.rawArg(semantics.buildTags), Text.rawArg(semantics.fingerprintTags)),
        )
        is SystemPropertySignalSemantics.PropertyBuildTypeFingerprintTail -> shared(
            signal, Key.SHARED_PROPERTY_BUILD_TYPE_TAIL_DESCRIPTION, Key.VALUE_TYPE_DRIFT,
            Text.message(
                Key.SHARED_PROPERTY_BUILD_TYPE_TAIL_DETAIL,
                Text.rawArg(semantics.propertyValue),
                Text.rawArg(semantics.fingerprintType),
            ),
        )
        is SystemPropertySignalSemantics.PropertyBuildTagsFingerprintTail -> shared(
            signal, Key.SHARED_PROPERTY_BUILD_TAGS_TAIL_DESCRIPTION, Key.VALUE_TAGS_DRIFT,
            Text.message(
                Key.SHARED_PROPERTY_BUILD_TAGS_TAIL_DETAIL,
                Text.rawArg(semantics.propertyValue),
                Text.rawArg(semantics.fingerprintTags),
            ),
        )
    }
    return row
}

private fun shared(
    signal: SystemPropertySignal,
    description: Key,
    value: Key,
    detail: UiText,
): SystemPropertiesRowCopy = detailRow(signal, Text.message(description), Text.message(value), detail)

private fun signalRow(
    signal: SystemPropertySignal,
    description: UiText,
    detail: UiText,
): SystemPropertiesRowCopy = detailRow(signal, description, Text.raw(badgeValue(signal.value)), detail)

/**
 * Reproduces the canonical signal detail as localizable lines: the typed description, the source,
 * the observed raw value and (when present) the typed producer detail. Raw values stay literal
 * arguments, never resource identities.
 */
private fun detailRow(
    signal: SystemPropertySignal,
    description: UiText,
    value: UiText,
    extraDetail: UiText,
): SystemPropertiesRowCopy = SystemPropertiesRowCopy(
    label = Text.raw(signal.property),
    value = value,
    status = signalStatus(signal),
    detail = Text.joinLines(
        listOf(
            description,
            Text.message(Key.SOURCE_LINE, Text.nested(sourceLabelText(signal.source))),
            Text.message(Key.OBSERVED_LINE, Text.rawArg(signal.value)),
            extraDetail,
        ),
    ),
    detailMonospace = true,
)

private fun sourceLabelText(source: SystemPropertySource): UiText =
    Text.message(Text.sourceLabel(source))

private fun bootSourceLabel(source: SystemPropertySource): UiText = when (source) {
    SystemPropertySource.BOOTCONFIG -> Text.message(Key.SHARED_BOOTCONFIG_LABEL)
    else -> Text.message(Key.SHARED_CMDLINE_LABEL)
}

private fun signalStatus(signal: SystemPropertySignal): DetectorStatus = when (signal.severity) {
    SystemPropertySeverity.SAFE -> DetectorStatus.allClear()
    SystemPropertySeverity.WARNING -> DetectorStatus.warning()
    SystemPropertySeverity.DANGER -> DetectorStatus.danger()
    SystemPropertySeverity.NEUTRAL -> DetectorStatus.info(InfoKind.SUPPORT)
}

private fun quoted(value: String): String = "\"$value\""

private fun quotedArg(value: String?): TextArg =
    value?.let { Text.rawArg(quoted(it)) }
        ?: Text.nested(Text.message(Key.VALUE_MARKER_UNAVAILABLE))

private fun badgeValue(value: String): String =
    if (value.length > MAX_BADGE_LENGTH) value.take(MAX_BADGE_LENGTH - 1) + "…" else value
