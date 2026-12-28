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

package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyText
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.domain.joinBootloaderCopyLines
import com.eltavine.duckdetector.features.bootloader.domain.rawCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.textCopyArg

internal data class BootloaderSignalCopy(
    val label: BootloaderCopyText?,
    val value: BootloaderCopyText?,
    val detail: BootloaderCopyText?,
)

private fun bootSourceLabelCopy(source: SystemPropertySource): BootloaderCopyText = when (source) {
    SystemPropertySource.BOOTCONFIG -> bootloaderCopy(BootloaderCopyId.BOOT_SOURCE_BOOTCONFIG)
    SystemPropertySource.CMDLINE -> bootloaderCopy(BootloaderCopyId.BOOT_SOURCE_CMDLINE)
    else -> sourceLabelCopy(source)
}

private fun raw(value: String) = rawCopyArg(value)

/**
 * Builds typed copy for a typed [SystemPropertySignal]. Signals without typed semantics stay
 * opaque: returning null specs makes presentation show the canonical producer text verbatim.
 */
internal fun signalCopy(signal: SystemPropertySignal): BootloaderSignalCopy? {
    return when (val semantics = signal.semantics) {
        SystemPropertySignalSemantics.Literal -> null

        is SystemPropertySignalSemantics.RawBootParameterMismatch -> {
            val bootLabel = bootSourceLabelCopy(semantics.bootSource)
            BootloaderSignalCopy(
                label = bootloaderCopy(
                    BootloaderCopyId.SIGNAL_LABEL_RAW_BOOT_MISMATCH,
                    raw(semantics.propertyName),
                    textCopyArg(bootLabel),
                ),
                value = bootloaderCopy(BootloaderCopyId.SIGNAL_VALUE_RAW_BOOT_MISMATCH),
                detail = signalDetail(
                    signal = signal,
                    description = BootloaderCopyId.SIGNAL_DESCRIPTION_RAW_BOOT_MISMATCH,
                    sentence = bootloaderCopy(
                        BootloaderCopyId.DETAIL_SIGNAL_RAW_BOOT_MISMATCH,
                        raw(semantics.propertyName),
                        textCopyArg(sourceLabelCopy(semantics.propertySource)),
                        raw(semantics.propertyValue),
                        textCopyArg(bootLabel),
                        raw(semantics.bootValue),
                    ),
                ),
            )
        }

        is SystemPropertySignalSemantics.VerifiedBootCoherence -> BootloaderSignalCopy(
            label = bootloaderCopy(BootloaderCopyId.SIGNAL_LABEL_VERIFIED_BOOT_COHERENCE),
            value = bootloaderCopy(BootloaderCopyId.SIGNAL_VALUE_CONTRADICTION),
            detail = signalDetail(
                signal = signal,
                description = BootloaderCopyId.SIGNAL_DESCRIPTION_VERIFIED_BOOT_COHERENCE,
                sentence = bootloaderCopy(
                    BootloaderCopyId.DETAIL_SIGNAL_VERIFIED_BOOT_COHERENCE,
                    raw(semantics.verifiedBootState),
                    raw(semantics.flashLocked),
                    raw(semantics.vbmetaDeviceState),
                ),
            ),
        )

        is SystemPropertySignalSemantics.BuildProfileCoherence -> BootloaderSignalCopy(
            label = bootloaderCopy(BootloaderCopyId.SIGNAL_LABEL_BUILD_PROFILE_COHERENCE),
            value = bootloaderCopy(BootloaderCopyId.SIGNAL_VALUE_CONTRADICTION),
            detail = signalDetail(
                signal = signal,
                description = BootloaderCopyId.SIGNAL_DESCRIPTION_BUILD_PROFILE_COHERENCE,
                sentence = bootloaderCopy(
                    BootloaderCopyId.DETAIL_SIGNAL_BUILD_PROFILE_COHERENCE,
                    raw(semantics.buildType),
                    raw(semantics.debuggable),
                ),
            ),
        )

        is SystemPropertySignalSemantics.PartitionVerificationCoherence -> {
            val lines = mutableListOf<BootloaderCopyText?>()
            lines += bootloaderCopy(
                BootloaderCopyId.DETAIL_SIGNAL_PARTITION_STATE,
                raw(semantics.verifiedBootState),
            )
            if (semantics.disabledPartitions.isNotEmpty()) {
                lines += bootloaderCopy(
                    BootloaderCopyId.DETAIL_SIGNAL_PARTITION_DISABLED,
                    raw(semantics.disabledPartitions.joinToString()),
                )
            }
            if (semantics.loggingPartitions.isNotEmpty()) {
                lines += bootloaderCopy(
                    BootloaderCopyId.DETAIL_SIGNAL_PARTITION_LOGGING,
                    raw(semantics.loggingPartitions.joinToString()),
                )
            }
            BootloaderSignalCopy(
                label = bootloaderCopy(BootloaderCopyId.SIGNAL_LABEL_PARTITION_COHERENCE),
                value = if (semantics.disabledPartitions.isNotEmpty()) {
                    bootloaderCopy(BootloaderCopyId.VALUE_PARTITION_DISABLED)
                } else {
                    bootloaderCopy(BootloaderCopyId.VALUE_PARTITION_LOGGING)
                },
                detail = signalDetail(
                    signal = signal,
                    description = BootloaderCopyId.SIGNAL_DESCRIPTION_PARTITION_COHERENCE,
                    sentence = joinBootloaderCopyLines(lines),
                ),
            )
        }

        is SystemPropertySignalSemantics.SourceMismatch -> BootloaderSignalCopy(
            label = null,
            value = bootloaderCopy(BootloaderCopyId.SIGNAL_VALUE_DIVERGED),
            detail = signalDetail(
                signal = signal,
                description = BootloaderCopyId.SIGNAL_DESCRIPTION_SOURCE_MISMATCH,
                sentence = joinBootloaderCopyLines(
                    semantics.observations.map { observation ->
                        bootloaderCopy(
                            BootloaderCopyId.DETAIL_SIGNAL_SOURCE_LINE,
                            textCopyArg(sourceLabelCopy(observation.source)),
                            raw(observation.value),
                        )
                    },
                ),
            ),
        )

        is SystemPropertySignalSemantics.FrameworkConstantDrift -> BootloaderSignalCopy(
            label = bootloaderCopy(
                BootloaderCopyId.SIGNAL_LABEL_FRAMEWORK_DRIFT,
                raw(semantics.propertyName),
                raw(semantics.frameworkName),
            ),
            value = bootloaderCopy(BootloaderCopyId.SIGNAL_VALUE_DRIFT),
            detail = signalDetail(
                signal = signal,
                description = BootloaderCopyId.SIGNAL_DESCRIPTION_FRAMEWORK_DRIFT,
                sentence = bootloaderCopy(
                    BootloaderCopyId.DETAIL_SIGNAL_FRAMEWORK_DRIFT,
                    raw(semantics.propertyName),
                    raw(semantics.propertyValue),
                    raw(semantics.frameworkName),
                    raw(semantics.frameworkValue),
                ),
            ),
        )

        is SystemPropertySignalSemantics.BuildTypeFingerprintTail -> tailSignalCopy(
            signal = signal,
            label = BootloaderCopyId.SIGNAL_LABEL_BUILD_TYPE_TAIL,
            description = BootloaderCopyId.SIGNAL_DESCRIPTION_BUILD_TYPE_TAIL,
            value = BootloaderCopyId.SIGNAL_VALUE_TYPE_DRIFT,
            detail = bootloaderCopy(
                BootloaderCopyId.DETAIL_SIGNAL_BUILD_TYPE_TAIL,
                raw(semantics.buildType),
                raw(semantics.fingerprintType),
            ),
        )

        is SystemPropertySignalSemantics.BuildTagsFingerprintTail -> tailSignalCopy(
            signal = signal,
            label = BootloaderCopyId.SIGNAL_LABEL_BUILD_TAGS_TAIL,
            description = BootloaderCopyId.SIGNAL_DESCRIPTION_BUILD_TAGS_TAIL,
            value = BootloaderCopyId.SIGNAL_VALUE_TAGS_DRIFT,
            detail = bootloaderCopy(
                BootloaderCopyId.DETAIL_SIGNAL_BUILD_TAGS_TAIL,
                raw(semantics.buildTags),
                raw(semantics.fingerprintTags),
            ),
        )

        is SystemPropertySignalSemantics.PropertyBuildTypeFingerprintTail -> tailSignalCopy(
            signal = signal,
            label = BootloaderCopyId.SIGNAL_LABEL_PROPERTY_BUILD_TYPE_TAIL,
            description = BootloaderCopyId.SIGNAL_DESCRIPTION_PROPERTY_BUILD_TYPE_TAIL,
            value = BootloaderCopyId.SIGNAL_VALUE_TYPE_DRIFT,
            detail = bootloaderCopy(
                BootloaderCopyId.DETAIL_SIGNAL_PROPERTY_BUILD_TYPE_TAIL,
                raw(semantics.propertyValue),
                raw(semantics.fingerprintType),
            ),
        )

        is SystemPropertySignalSemantics.PropertyBuildTagsFingerprintTail -> tailSignalCopy(
            signal = signal,
            label = BootloaderCopyId.SIGNAL_LABEL_PROPERTY_BUILD_TAGS_TAIL,
            description = BootloaderCopyId.SIGNAL_DESCRIPTION_PROPERTY_BUILD_TAGS_TAIL,
            value = BootloaderCopyId.SIGNAL_VALUE_TAGS_DRIFT,
            detail = bootloaderCopy(
                BootloaderCopyId.DETAIL_SIGNAL_PROPERTY_BUILD_TAGS_TAIL,
                raw(semantics.propertyValue),
                raw(semantics.fingerprintTags),
            ),
        )
    }
}

private fun tailSignalCopy(
    signal: SystemPropertySignal,
    label: BootloaderCopyId,
    description: BootloaderCopyId,
    value: BootloaderCopyId,
    detail: BootloaderCopyText,
): BootloaderSignalCopy = BootloaderSignalCopy(
    label = bootloaderCopy(label),
    value = bootloaderCopy(value),
    detail = signalDetail(signal, description, detail),
)

private fun signalDetail(
    signal: SystemPropertySignal,
    description: BootloaderCopyId,
    sentence: BootloaderCopyText?,
): BootloaderCopyText {
    val parts = mutableListOf<BootloaderCopyText?>(
        bootloaderCopy(description),
        bootloaderCopy(
            BootloaderCopyId.DETAIL_PROPERTY_SOURCE,
            textCopyArg(sourceLabelCopy(signal.source)),
        ),
        sentence,
    )
    return joinBootloaderCopyLines(parts)!!
}
