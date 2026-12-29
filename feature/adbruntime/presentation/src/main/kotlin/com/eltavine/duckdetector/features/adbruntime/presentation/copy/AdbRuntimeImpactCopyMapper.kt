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

import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeFinding
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage
import com.eltavine.duckdetector.features.adbruntime.domain.findings
import com.eltavine.duckdetector.features.adbruntime.domain.isAdbActive
import com.eltavine.duckdetector.features.adbruntime.domain.toDetectorStatus
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy

internal object AdbRuntimeImpactCopyMapper {

    fun map(
        report: AdbRuntimeReport,
        findings: List<AdbRuntimeFinding> = report.findings(),
    ): List<AdbRuntimeDetailRowCopy> {
        val detailKey = when {
            report.stage != AdbRuntimeStage.READY -> AdbRuntimeCopyKey.DETAIL_IMPACT_INCOMPLETE
            findings.isNotEmpty() -> AdbRuntimeCopyKey.DETAIL_IMPACT_FINDINGS
            report.isAdbActive() -> AdbRuntimeCopyKey.DETAIL_IMPACT_ACTIVE
            else -> AdbRuntimeCopyKey.DETAIL_IMPACT_CAUTION
        }
        return listOf(
            AdbRuntimeDetailRowCopy(
                label = copyText(AdbRuntimeCopyKey.ROW_INTERPRETATION),
                value = AdbRuntimeHeadlineCopyMapper.verdict(report, findings),
                status = report.toDetectorStatus(),
                detail = listOf(copyText(detailKey)),
            ),
        )
    }
}
