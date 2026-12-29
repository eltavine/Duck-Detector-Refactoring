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

package com.eltavine.duckdetector.features.deviceinfo.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoEntry
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoFailureKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoField
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoKey
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoReport
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSection
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSectionKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoStage
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoValueAvailability
import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoCardCopy
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoHeaderFact
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoHeaderFactCopy
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoRowCopy
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoSectionCopy

/** Builds locale-independent Device Info copy from typed report semantics only. */
class DeviceInfoCardCopyMapper {

    fun map(report: DeviceInfoReport): DeviceInfoCardCopy {
        return DeviceInfoCardCopy(
            title = message(DeviceInfoCopyKey.TITLE),
            subtitle = buildSubtitle(report),
            verdict = buildVerdict(report),
            summary = buildSummary(report),
            headerFacts = buildHeaderFacts(report),
            sections = buildSections(report),
        )
    }

    private fun buildSubtitle(report: DeviceInfoReport): UiText {
        return when (report.stage) {
            DeviceInfoStage.LOADING -> message(DeviceInfoCopyKey.SUBTITLE_LOADING)
            DeviceInfoStage.FAILED -> message(DeviceInfoCopyKey.SUBTITLE_FAILED)
            DeviceInfoStage.READY -> {
                val count = report.totalCount.toLong()
                UiText.Plural(
                    key = DeviceInfoCopyKey.SUBTITLE_READY,
                    count = count,
                    args = listOf(TextArg.Count(count)),
                )
            }
        }
    }

    private fun buildVerdict(report: DeviceInfoReport): UiText {
        return when (report.stage) {
            DeviceInfoStage.LOADING -> message(DeviceInfoCopyKey.VERDICT_LOADING)
            DeviceInfoStage.FAILED -> message(DeviceInfoCopyKey.VERDICT_FAILED)
            DeviceInfoStage.READY -> message(DeviceInfoCopyKey.VERDICT_READY)
        }
    }

    private fun buildSummary(report: DeviceInfoReport): UiText {
        return when (report.stage) {
            DeviceInfoStage.LOADING -> message(DeviceInfoCopyKey.SUMMARY_LOADING)
            DeviceInfoStage.FAILED -> collectionFailure(
                report = report,
                fallbackKey = DeviceInfoCopyKey.ERROR_COLLECTION_FAILED,
            )
            DeviceInfoStage.READY -> message(DeviceInfoCopyKey.SUMMARY_READY)
        }
    }

    private fun collectionFailure(
        report: DeviceInfoReport,
        fallbackKey: DeviceInfoCopyKey,
    ): UiText {
        if (report.failureKind == DeviceInfoFailureKind.COLLECTION_FAILED) {
            return message(DeviceInfoCopyKey.ERROR_COLLECTION_FAILED)
        }
        return report.errorMessage?.let(UiText::Literal) ?: message(fallbackKey)
    }

    private fun buildHeaderFacts(report: DeviceInfoReport): List<DeviceInfoHeaderFactCopy> {
        return listOf(
            headerFact(report, DeviceInfoHeaderFact.BRAND, DeviceInfoCopyKey.LABEL_BRAND, DeviceInfoKey.BRAND),
            headerFact(report, DeviceInfoHeaderFact.MODEL, DeviceInfoCopyKey.LABEL_MODEL, DeviceInfoKey.MODEL),
            headerFact(
                report,
                DeviceInfoHeaderFact.ANDROID,
                DeviceInfoCopyKey.LABEL_ANDROID,
                DeviceInfoKey.ANDROID_RELEASE,
            ),
            headerFact(report, DeviceInfoHeaderFact.SDK, DeviceInfoCopyKey.LABEL_SDK, DeviceInfoKey.SDK),
        )
    }

    private fun headerFact(
        report: DeviceInfoReport,
        fact: DeviceInfoHeaderFact,
        labelKey: DeviceInfoCopyKey,
        key: DeviceInfoKey,
    ): DeviceInfoHeaderFactCopy {
        val entry = report.sections.asSequence()
            .flatMap { it.entries }
            .firstOrNull { it.key == key }
        val value = when {
            entry != null && entry.availability == DeviceInfoValueAvailability.UNAVAILABLE ->
                message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE)

            entry != null -> UiText.Literal(entry.value)
            report.stage == DeviceInfoStage.LOADING -> message(DeviceInfoCopyKey.PLACEHOLDER_PENDING)
            report.stage == DeviceInfoStage.FAILED -> message(DeviceInfoCopyKey.PLACEHOLDER_ERROR)
            else -> message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE)
        }
        return DeviceInfoHeaderFactCopy(
            fact = fact,
            label = message(labelKey),
            value = value,
        )
    }

    private fun buildSections(report: DeviceInfoReport): List<DeviceInfoSectionCopy> {
        return when (report.stage) {
            DeviceInfoStage.LOADING -> DeviceInfoSectionKind.entries.map(::placeholderSection)
            DeviceInfoStage.FAILED -> listOf(failedSection(report))
            DeviceInfoStage.READY -> report.sections.map(::readySection)
        }
    }

    private fun placeholderSection(kind: DeviceInfoSectionKind): DeviceInfoSectionCopy {
        return DeviceInfoSectionCopy(
            title = sectionTitle(kind),
            kind = kind,
            rows = listOf(
                DeviceInfoRowCopy(
                    label = message(DeviceInfoCopyKey.LOADING_LABEL),
                    value = message(DeviceInfoCopyKey.PLACEHOLDER_PENDING),
                ),
            ),
        )
    }

    private fun failedSection(report: DeviceInfoReport): DeviceInfoSectionCopy {
        return DeviceInfoSectionCopy(
            title = message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE),
            rows = listOf(
                DeviceInfoRowCopy(
                    label = message(DeviceInfoCopyKey.ERROR_REASON_LABEL),
                    value = collectionFailure(report, DeviceInfoCopyKey.ERROR_UNKNOWN),
                ),
            ),
        )
    }

    private fun readySection(section: DeviceInfoSection): DeviceInfoSectionCopy {
        return DeviceInfoSectionCopy(
            title = sectionTitle(section.kind),
            kind = section.kind,
            rows = section.entries.map(::readyRow),
        )
    }

    private fun readyRow(entry: DeviceInfoEntry): DeviceInfoRowCopy {
        return DeviceInfoRowCopy(
            label = entry.field?.let(::fieldLabel) ?: UiText.Literal(entry.label),
            value = if (entry.availability == DeviceInfoValueAvailability.UNAVAILABLE) {
                message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE)
            } else {
                UiText.Literal(entry.value)
            },
            detailMonospace = entry.detailMonospace,
        )
    }

    private fun sectionTitle(kind: DeviceInfoSectionKind): UiText {
        val key = when (kind) {
            DeviceInfoSectionKind.IDENTITY -> DeviceInfoCopyKey.SECTION_IDENTITY
            DeviceInfoSectionKind.BUILD -> DeviceInfoCopyKey.SECTION_BUILD
            DeviceInfoSectionKind.ANDROID -> DeviceInfoCopyKey.SECTION_ANDROID
            DeviceInfoSectionKind.RUNTIME -> DeviceInfoCopyKey.SECTION_RUNTIME
            DeviceInfoSectionKind.CONTEXT -> DeviceInfoCopyKey.SECTION_CONTEXT
        }
        return message(key)
    }

    private fun fieldLabel(field: DeviceInfoField): UiText {
        val key = when (field) {
            DeviceInfoField.BRAND -> DeviceInfoCopyKey.LABEL_BRAND
            DeviceInfoField.MANUFACTURER -> DeviceInfoCopyKey.LABEL_MANUFACTURER
            DeviceInfoField.MODEL -> DeviceInfoCopyKey.LABEL_MODEL
            DeviceInfoField.DEVICE -> DeviceInfoCopyKey.LABEL_DEVICE
            DeviceInfoField.PRODUCT -> DeviceInfoCopyKey.LABEL_PRODUCT
            DeviceInfoField.BOARD -> DeviceInfoCopyKey.LABEL_BOARD
            DeviceInfoField.HARDWARE -> DeviceInfoCopyKey.LABEL_HARDWARE
            DeviceInfoField.BOOTLOADER -> DeviceInfoCopyKey.LABEL_BOOTLOADER
            DeviceInfoField.FINGERPRINT -> DeviceInfoCopyKey.LABEL_FINGERPRINT
            DeviceInfoField.BUILD_ID -> DeviceInfoCopyKey.LABEL_BUILD_ID
            DeviceInfoField.INCREMENTAL -> DeviceInfoCopyKey.LABEL_INCREMENTAL
            DeviceInfoField.BUILD_TYPE -> DeviceInfoCopyKey.LABEL_BUILD_TYPE
            DeviceInfoField.TAGS -> DeviceInfoCopyKey.LABEL_TAGS
            DeviceInfoField.BUILD_USER -> DeviceInfoCopyKey.LABEL_BUILD_USER
            DeviceInfoField.BUILD_HOST -> DeviceInfoCopyKey.LABEL_BUILD_HOST
            DeviceInfoField.SDK -> DeviceInfoCopyKey.LABEL_SDK
            DeviceInfoField.RELEASE -> DeviceInfoCopyKey.LABEL_RELEASE
            DeviceInfoField.CODENAME -> DeviceInfoCopyKey.LABEL_CODENAME
            DeviceInfoField.SECURITY_PATCH -> DeviceInfoCopyKey.LABEL_SECURITY_PATCH
            DeviceInfoField.PREVIEW_SDK -> DeviceInfoCopyKey.LABEL_PREVIEW_SDK
            DeviceInfoField.PRIMARY_ABI -> DeviceInfoCopyKey.LABEL_PRIMARY_ABI
            DeviceInfoField.ABI_LIST -> DeviceInfoCopyKey.LABEL_ABI_LIST
            DeviceInfoField.ABI_32 -> DeviceInfoCopyKey.LABEL_32_BIT_ABIS
            DeviceInfoField.ABI_64 -> DeviceInfoCopyKey.LABEL_64_BIT_ABIS
            DeviceInfoField.KERNEL -> DeviceInfoCopyKey.LABEL_KERNEL
            DeviceInfoField.LOCALE -> DeviceInfoCopyKey.LABEL_LOCALE
            DeviceInfoField.TIME_ZONE -> DeviceInfoCopyKey.LABEL_TIME_ZONE
            DeviceInfoField.RESOLUTION -> DeviceInfoCopyKey.LABEL_RESOLUTION
            DeviceInfoField.DENSITY -> DeviceInfoCopyKey.LABEL_DENSITY
            DeviceInfoField.REFRESH_RATE -> DeviceInfoCopyKey.LABEL_REFRESH_RATE
        }
        return message(key)
    }

    private fun message(key: DeviceInfoCopyKey): UiText = UiText.Message(key)
}
