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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbDaemonState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage
import com.eltavine.duckdetector.features.adbruntime.domain.toDetectorStatus
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy

internal object AdbRuntimeScanCopyMapper {

    fun map(report: AdbRuntimeReport): List<AdbRuntimeDetailRowCopy> {
        if (report.stage != AdbRuntimeStage.READY) {
            val value = if (report.stage == AdbRuntimeStage.LOADING) {
                copyText(AdbRuntimeCopyKey.VALUE_PENDING)
            } else {
                copyText(AdbRuntimeCopyKey.VALUE_FAILED)
            }
            val detail = report.errorMessage?.let { listOf(UiText.Literal(it)) }.orEmpty()
            return listOf(
                AdbRuntimeDetailRowCopy(
                    label = copyText(AdbRuntimeCopyKey.ROW_SCAN),
                    value = value,
                    status = report.toDetectorStatus(),
                    detail = detail,
                ),
            )
        }
        val sample = report.samples.lastOrNull() ?: return listOf(
            infoCopyRow(
                labelKey = AdbRuntimeCopyKey.ROW_PROBE,
                value = copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE),
                detail = listOfNotNull(unavailableDetailText(report.unavailableNote, report.unavailableReason)),
            ),
            mdnsCopyRow(report.latestMdns),
        )
        val properties = sample.properties
        val initDaemonStatus = when (properties.daemonState) {
            AdbDaemonState.RUNNING -> DetectorStatus.warning()
            AdbDaemonState.STOPPED -> DetectorStatus.allClear()
            AdbDaemonState.OTHER, null -> DetectorStatus.info(InfoKind.SUPPORT)
        }
        return listOf(
            infoCopyRow(
                AdbRuntimeCopyKey.ROW_PLATFORM_API,
                report.platformApiLevel?.toString()?.let(UiText::Literal)
                    ?: copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE),
            ),
            infoCopyRow(
                AdbRuntimeCopyKey.ROW_DEBUGGING_RESTRICTED,
                enabledText(sample.debuggingFeaturesRestricted),
            ),
            infoCopyRow(
                AdbRuntimeCopyKey.ROW_TEST_HARNESS_MODE,
                properties.testHarnessMode?.let(UiText::Literal)
                    ?: copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE),
            ),
            settingRow(AdbRuntimeCopyKey.ROW_USB_DEBUGGING_SETTING, sample.usbDebuggingEnabled, report, usbSetting = true),
            settingRow(AdbRuntimeCopyKey.ROW_WIRELESS_DEBUGGING_SETTING, sample.wirelessDebuggingEnabled, report),
            infoCopyRow(
                AdbRuntimeCopyKey.ROW_INIT_SVC_ADBD,
                properties.initAdbdState?.let(UiText::Literal)
                    ?: copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE),
            ).copy(status = initDaemonStatus),
            initSocketCopyRow(sample),
            jdwpSocketCopyRow(sample.jdwpSocket),
            usbRuntimeCopyRow(sample),
            mdnsCopyRow(report.latestMdns),
            infoCopyRow(
                AdbRuntimeCopyKey.ROW_SYS_USB_STATE,
                properties.sysUsbState?.let(UiText::Literal)
                    ?: copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE),
            ).copy(status = observationStatus(properties.usbAdbFunctionEnabled)),
        )
    }

    private fun settingRow(
        labelKey: AdbRuntimeCopyKey,
        enabled: Boolean?,
        report: AdbRuntimeReport,
        usbSetting: Boolean = false,
    ): AdbRuntimeDetailRowCopy {
        val sample = report.samples.lastOrNull()
        val qualified = sample?.debuggingFeaturesRestricted == false &&
            !(usbSetting && (report.platformApiLevel ?: 0) >= 33 && sample.properties.testHarnessEnabled)
        val status = if (qualified) {
            observationStatus(enabled)
        } else {
            DetectorStatus.info(InfoKind.SUPPORT)
        }
        val detail = if (qualified) {
            emptyList()
        } else {
            listOf(copyText(AdbRuntimeCopyKey.DETAIL_SETTING_QUALIFIER))
        }
        return AdbRuntimeDetailRowCopy(
            label = copyText(labelKey),
            value = enabledText(enabled),
            status = status,
            detail = detail,
        )
    }
}
