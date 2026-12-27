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
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage
import com.eltavine.duckdetector.features.adbruntime.domain.findings
import com.eltavine.duckdetector.features.adbruntime.domain.isAdbActive
import com.eltavine.duckdetector.features.adbruntime.domain.toDetectorStatus
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeHeaderFact
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeHeaderFactCopy

internal object AdbRuntimeHeaderCopyMapper {

    fun map(report: AdbRuntimeReport): List<AdbRuntimeHeaderFactCopy> {
        if (report.stage != AdbRuntimeStage.READY) {
            val value = if (report.stage == AdbRuntimeStage.LOADING) {
                copyText(AdbRuntimeCopyKey.VALUE_PENDING)
            } else {
                copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
            }
            val status = report.toDetectorStatus()
            return AdbRuntimeHeaderFact.entries.map { fact ->
                AdbRuntimeHeaderFactCopy(fact, factLabel(fact), value, status)
            }
        }
        val findings = report.findings()
        val status = report.toDetectorStatus()
        val sample = report.samples.lastOrNull()
        val usbFact = if (sample == null) {
            AdbRuntimeHeaderFactCopy(
                fact = AdbRuntimeHeaderFact.USB,
                label = copyText(AdbRuntimeCopyKey.FACT_USB),
                value = copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE),
                status = DetectorStatus.info(InfoKind.SUPPORT),
            )
        } else {
            val row = usbRuntimeCopyRow(sample)
            AdbRuntimeHeaderFactCopy(
                fact = AdbRuntimeHeaderFact.USB,
                label = copyText(AdbRuntimeCopyKey.FACT_USB),
                value = row.value,
                status = row.status,
            )
        }
        val mdns = mdnsCopyRow(report.latestMdns)
        val adbValue = when {
            !report.probed -> copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
            report.isAdbActive() -> copyText(AdbRuntimeCopyKey.VALUE_ACTIVE)
            else -> copyText(AdbRuntimeCopyKey.VALUE_NOT_OBSERVED)
        }
        val contradictionValue: UiText = if (report.probed) {
            UiText.Literal(findings.size.toString())
        } else {
            copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        }
        val contradictionStatus = if (findings.isNotEmpty()) {
            DetectorStatus.danger()
        } else {
            DetectorStatus.info(InfoKind.SUPPORT)
        }
        return listOf(
            AdbRuntimeHeaderFactCopy(
                fact = AdbRuntimeHeaderFact.ADB,
                label = factLabel(AdbRuntimeHeaderFact.ADB),
                value = adbValue,
                status = status,
            ),
            AdbRuntimeHeaderFactCopy(
                fact = AdbRuntimeHeaderFact.CONTRADICTIONS,
                label = factLabel(AdbRuntimeHeaderFact.CONTRADICTIONS),
                value = contradictionValue,
                status = contradictionStatus,
            ),
            usbFact,
            AdbRuntimeHeaderFactCopy(
                fact = AdbRuntimeHeaderFact.NETWORK,
                label = copyText(AdbRuntimeCopyKey.FACT_NETWORK),
                value = mdns.value,
                status = mdns.status,
            ),
        )
    }

    private fun factLabel(fact: AdbRuntimeHeaderFact): UiText = when (fact) {
        AdbRuntimeHeaderFact.ADB -> copyText(AdbRuntimeCopyKey.FACT_ADB)
        AdbRuntimeHeaderFact.CONTRADICTIONS -> copyText(AdbRuntimeCopyKey.FACT_CONTRADICTIONS)
        AdbRuntimeHeaderFact.USB -> copyText(AdbRuntimeCopyKey.FACT_USB)
        AdbRuntimeHeaderFact.NETWORK -> copyText(AdbRuntimeCopyKey.FACT_NETWORK)
    }
}
