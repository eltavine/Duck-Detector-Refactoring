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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeFinding
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage
import com.eltavine.duckdetector.features.adbruntime.domain.findings
import com.eltavine.duckdetector.features.adbruntime.domain.toDetectorStatus
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy

internal object AdbRuntimeMethodCopyMapper {

    fun map(report: AdbRuntimeReport): List<AdbRuntimeDetailRowCopy> {
        val findings = report.findings()
        if (report.stage != AdbRuntimeStage.READY) {
            val value = if (report.stage == AdbRuntimeStage.LOADING) {
                copyText(AdbRuntimeCopyKey.VALUE_PENDING)
            } else {
                copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
            }
            val status = report.toDetectorStatus()
            return METHOD_LABELS.map { label ->
                AdbRuntimeDetailRowCopy(label = copyText(label), value = value, status = status)
            }
        }
        val sample = report.samples.lastOrNull()
        return listOf(
            infoCopyRow(
                labelKey = AdbRuntimeCopyKey.ROW_SETTINGS_POLICY,
                value = if (sample == null) {
                    copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
                } else {
                    copyText(AdbRuntimeCopyKey.VALUE_CONTEXT_COLLECTED)
                },
                detail = listOf(copyText(AdbRuntimeCopyKey.DETAIL_METHOD_SETTINGS)),
            ),
            sample?.let(::initSocketCopyRow) ?: missingRow(AdbRuntimeCopyKey.ROW_INIT_SOCKET),
            sample?.let { jdwpSocketCopyRow(it.jdwpSocket) } ?: missingRow(AdbRuntimeCopyKey.ROW_JDWP_CONTROL_SOCKET),
            sample?.let(::usbRuntimeCopyRow) ?: missingRow(AdbRuntimeCopyKey.ROW_USB_RUNTIME),
            mdnsCopyRow(report.latestMdns),
            protocolRow(report, findings),
        )
    }

    private fun missingRow(labelKey: AdbRuntimeCopyKey): AdbRuntimeDetailRowCopy =
        infoCopyRow(labelKey, copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE))

    private fun protocolRow(
        report: AdbRuntimeReport,
        findings: List<AdbRuntimeFinding>,
    ): AdbRuntimeDetailRowCopy {
        val protocol = report.latestMdns.protocol
        val contradiction = findings.any { it.kind == AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL }
        val value = when {
            contradiction -> copyText(AdbRuntimeCopyKey.VALUE_PERSISTENT_CONTRADICTION)
            protocol.confirmed -> copyText(AdbRuntimeCopyKey.VALUE_NO_CONTRADICTION_ESTABLISHED)
            else -> copyText(AdbRuntimeCopyKey.VALUE_NOT_ESTABLISHED)
        }
        val status = when {
            contradiction -> DetectorStatus.danger()
            protocol.state == AdbProbeState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
        val sampleCount = report.samples.size.toLong()
        val detail: UiText = copyPlural(
            AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
            sampleCount,
            TextArg.Count(sampleCount),
            TextArg.Count(report.mdnsSamples.size.toLong()),
            TextArg.Nested(protocolLabelText(protocol)),
        )
        return AdbRuntimeDetailRowCopy(
            label = copyText(AdbRuntimeCopyKey.ROW_ADB_PROTOCOL_VS_INIT),
            value = value,
            status = status,
            detail = listOf(detail),
        )
    }

    private val METHOD_LABELS = listOf(
        AdbRuntimeCopyKey.ROW_SETTINGS_POLICY,
        AdbRuntimeCopyKey.ROW_INIT_SOCKET,
        AdbRuntimeCopyKey.ROW_JDWP_CONTROL_SOCKET,
        AdbRuntimeCopyKey.ROW_USB_RUNTIME,
        AdbRuntimeCopyKey.ROW_ADB_MDNS,
        AdbRuntimeCopyKey.ROW_ADB_PROTOCOL_VS_INIT,
    )
}
