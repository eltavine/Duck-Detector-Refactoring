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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignal
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalDetailKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSource
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixTraceLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy

internal object PlayIntegrityFixSignalCopyMapper {

    fun copy(signal: PlayIntegrityFixSignal): PlayIntegrityFixDetailRowCopy {
        return PlayIntegrityFixDetailRowCopy(
            label = label(signal),
            value = value(signal),
            status = signalCopyStatus(signal),
            detail = detailLines(signal),
            detailMonospace = signal.detailMonospace,
        )
    }

    private fun label(signal: PlayIntegrityFixSignal): UiText {
        val mismatchKind = signal.mismatchLabelKind
        if (mismatchKind != null) {
            return UiText.Message(
                key = PlayIntegrityFixCopyKey.LABEL_SOURCE_MISMATCH,
                args = listOf(TextArg.Nested(labelMessage(mismatchKind))),
            )
        }
        val propertyKind = signal.labelKind
        if (propertyKind != null) {
            return labelMessage(propertyKind)
        }
        val traceKind = signal.traceLabelKind
        if (traceKind != null) {
            return traceLabelMessage(traceKind)
        }
        return UiText.Literal(signal.label)
    }

    private fun labelMessage(kind: PlayIntegrityFixSignalLabel): UiText.Message {
        return UiText.Message(labelKey(kind))
    }

    private fun traceLabelMessage(kind: PlayIntegrityFixTraceLabel): UiText.Message {
        return UiText.Message(traceLabelKey(kind))
    }

    private fun value(signal: PlayIntegrityFixSignal): UiText {
        return when (signal.valueKind) {
            PlayIntegrityFixValueKind.RAW -> UiText.Literal(badgeValue(signal.value))
            PlayIntegrityFixValueKind.SET -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_SET)
            PlayIntegrityFixValueKind.MISMATCH -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_MISMATCH)
            PlayIntegrityFixValueKind.DANGER -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_DANGER)
            PlayIntegrityFixValueKind.REVIEW -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_REVIEW)
        }
    }

    private fun detailLines(signal: PlayIntegrityFixSignal): List<UiText> = buildList {
        add(
            UiText.Message(
                PlayIntegrityFixCopyKey.DETAIL_SOURCE,
                listOf(TextArg.Nested(sourceLabel(signal.source))),
            ),
        )
        if (signal.group != PlayIntegrityFixGroup.NATIVE) {
            add(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_CATEGORY,
                    listOf(TextArg.Nested(categoryLabel(signal.category))),
                ),
            )
        }
        val propertyName = signal.propertyName
        when {
            signal.detailKind == PlayIntegrityFixSignalDetailKind.PROPERTY &&
                propertyName != null && signal.rawValue != null -> addPropertyLines(signal, propertyName)

            signal.detailKind == PlayIntegrityFixSignalDetailKind.SOURCE_VALUES &&
                propertyName != null -> addSourceValueLines(signal, propertyName)

            else -> add(UiText.Literal(signal.detail))
        }
    }

    private fun MutableList<UiText>.addPropertyLines(
        signal: PlayIntegrityFixSignal,
        propertyName: String,
    ) {
        add(UiText.Literal(propertyName))
        add(
            UiText.Message(
                PlayIntegrityFixCopyKey.DETAIL_PREFERRED_SOURCE,
                listOf(TextArg.Nested(sourceLabel(signal.source))),
            ),
        )
        add(
            UiText.Message(
                PlayIntegrityFixCopyKey.DETAIL_VALUE,
                listOf(TextArg.Literal(signal.rawValue.orEmpty())),
            ),
        )
        if (signal.nonEmptySourceCount > 1) {
            add(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_NON_EMPTY_SOURCES,
                    listOf(TextArg.Count(signal.nonEmptySourceCount.toLong())),
                ),
            )
        }
    }

    private fun MutableList<UiText>.addSourceValueLines(
        signal: PlayIntegrityFixSignal,
        propertyName: String,
    ) {
        add(UiText.Literal(propertyName))
        signal.sourceReadings.forEach { reading ->
            add(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_SOURCE_VALUE,
                    listOf(
                        TextArg.Nested(sourceLabel(reading.source)),
                        TextArg.Literal(reading.value),
                    ),
                ),
            )
        }
    }

    private fun badgeValue(value: String): String {
        return if (value.length > MAX_BADGE_LENGTH) {
            value.take(MAX_BADGE_LENGTH - 1) + "…"
        } else {
            value
        }
    }

    private fun sourceLabel(source: PlayIntegrityFixSource): UiText {
        return UiText.Message(
            when (source) {
                PlayIntegrityFixSource.REFLECTION -> PlayIntegrityFixCopyKey.SOURCE_REFLECTION
                PlayIntegrityFixSource.GETPROP -> PlayIntegrityFixCopyKey.SOURCE_GETPROP
                PlayIntegrityFixSource.JVM -> PlayIntegrityFixCopyKey.SOURCE_JVM
                PlayIntegrityFixSource.NATIVE_LIBC -> PlayIntegrityFixCopyKey.SOURCE_NATIVE_LIBC
                PlayIntegrityFixSource.NATIVE_MAPS -> PlayIntegrityFixCopyKey.SOURCE_NATIVE_MAPS
            },
        )
    }

    private fun categoryLabel(category: PlayIntegrityFixPropertyCategory): UiText {
        return UiText.Message(
            when (category) {
                PlayIntegrityFixPropertyCategory.CONTROL -> PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_CONTROL
                PlayIntegrityFixPropertyCategory.PIXEL -> PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL
                PlayIntegrityFixPropertyCategory.DEVICE -> PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_DEVICE
                PlayIntegrityFixPropertyCategory.SECURITY -> PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_SECURITY
                PlayIntegrityFixPropertyCategory.RUNTIME -> PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_RUNTIME
            },
        )
    }

    private fun labelKey(kind: PlayIntegrityFixSignalLabel): PlayIntegrityFixCopyKey {
        return when (kind) {
            PlayIntegrityFixSignalLabel.GMS_SPOOF -> PlayIntegrityFixCopyKey.LABEL_GMS_SPOOF
            PlayIntegrityFixSignalLabel.GMS_HOOK_TOGGLE -> PlayIntegrityFixCopyKey.LABEL_GMS_HOOK_TOGGLE
            PlayIntegrityFixSignalLabel.HOOK_PROFILE_ID -> PlayIntegrityFixCopyKey.LABEL_HOOK_PROFILE_ID
            PlayIntegrityFixSignalLabel.DEVICE_INIT_HOOK -> PlayIntegrityFixCopyKey.LABEL_DEVICE_INIT_HOOK
            PlayIntegrityFixSignalLabel.PI_PIXEL_PROPS -> PlayIntegrityFixCopyKey.LABEL_PI_PIXEL_PROPS
            PlayIntegrityFixSignalLabel.GMS_PIXEL_PROPS -> PlayIntegrityFixCopyKey.LABEL_GMS_PIXEL_PROPS
            PlayIntegrityFixSignalLabel.GAPPS_PIXEL_PROPS -> PlayIntegrityFixCopyKey.LABEL_GAPPS_PIXEL_PROPS
            PlayIntegrityFixSignalLabel.GOOGLE_PIXEL_PROPS -> PlayIntegrityFixCopyKey.LABEL_GOOGLE_PIXEL_PROPS
            PlayIntegrityFixSignalLabel.SPOOFED_BRAND -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_BRAND
            PlayIntegrityFixSignalLabel.SPOOFED_MODEL -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_MODEL
            PlayIntegrityFixSignalLabel.SPOOFED_DEVICE -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_DEVICE
            PlayIntegrityFixSignalLabel.SPOOFED_PRODUCT -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_PRODUCT
            PlayIntegrityFixSignalLabel.SPOOFED_MANUFACTURE -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_MANUFACTURE
            PlayIntegrityFixSignalLabel.SPOOFED_MANUFACTURER -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_MANUFACTURER
            PlayIntegrityFixSignalLabel.SPOOFED_ANDROID_RELEASE -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_ANDROID_RELEASE
            PlayIntegrityFixSignalLabel.SPOOFED_SDK_LEVEL -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_SDK_LEVEL
            PlayIntegrityFixSignalLabel.SPOOFED_FINGERPRINT -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_FINGERPRINT
            PlayIntegrityFixSignalLabel.SPOOFED_SECURITY_PATCH -> PlayIntegrityFixCopyKey.LABEL_SPOOFED_SECURITY_PATCH
        }
    }

    private fun traceLabelKey(kind: PlayIntegrityFixTraceLabel): PlayIntegrityFixCopyKey {
        return when (kind) {
            PlayIntegrityFixTraceLabel.KEYSTORE_ASSOCIATED_PIF ->
                PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF

            PlayIntegrityFixTraceLabel.PIXEL_PROPS_RUNTIME ->
                PlayIntegrityFixCopyKey.LABEL_TRACE_PIXEL_PROPS_RUNTIME

            PlayIntegrityFixTraceLabel.PIF_RUNTIME -> PlayIntegrityFixCopyKey.LABEL_TRACE_PIF_RUNTIME
        }
    }

    private const val MAX_BADGE_LENGTH = 18
}
