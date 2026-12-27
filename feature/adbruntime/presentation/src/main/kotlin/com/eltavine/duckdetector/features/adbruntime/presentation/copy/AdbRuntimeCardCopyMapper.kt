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

import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.findings
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeCardCopy

internal class AdbRuntimeCardCopyMapper {

    fun map(report: AdbRuntimeReport): AdbRuntimeCardCopy {
        val findings = report.findings()
        return AdbRuntimeCardCopy(
            title = copyText(AdbRuntimeCopyKey.TITLE),
            subtitle = copyText(AdbRuntimeCopyKey.SUBTITLE),
            verdict = AdbRuntimeHeadlineCopyMapper.verdict(report, findings),
            summary = AdbRuntimeHeadlineCopyMapper.summary(report, findings),
            inconsistenciesSectionTitle = copyText(AdbRuntimeCopyKey.SECTION_INCONSISTENCIES),
            impactSectionTitle = copyText(AdbRuntimeCopyKey.SECTION_IMPACT),
            detectionMethodsSectionTitle = copyText(AdbRuntimeCopyKey.SECTION_DETECTION_METHODS),
            scanSummarySectionTitle = copyText(AdbRuntimeCopyKey.SECTION_SCAN_SUMMARY),
            headerFacts = AdbRuntimeHeaderCopyMapper.map(report),
            signalRows = AdbRuntimeSignalCopyMapper.map(findings),
            impactRows = AdbRuntimeImpactCopyMapper.map(report, findings),
            methodRows = AdbRuntimeMethodCopyMapper.map(report),
            scanRows = AdbRuntimeScanCopyMapper.map(report),
        )
    }
}
