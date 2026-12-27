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

package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.presentation.model.SuHeaderFact
import com.eltavine.duckdetector.features.su.presentation.model.SuHeaderFactCopy
import com.eltavine.duckdetector.features.su.presentation.model.SuImpactCopy

internal fun buildHeaderFactsCopy(report: SuReport): List<SuHeaderFactCopy> = when (report.stage) {
    SuStage.LOADING -> placeholderHeaderFacts(
        value = UiText.Message(SuCopyKey.VALUE_PENDING),
        status = DetectorStatus.info(InfoKind.SUPPORT),
    )
    SuStage.FAILED -> listOf(
        headerFact(SuHeaderFact.ARTIFACTS, UiText.Message(SuCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR)),
        headerFact(SuHeaderFact.DAEMONS, UiText.Message(SuCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR)),
        headerFact(SuHeaderFact.CONTEXT, UiText.Message(SuCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR)),
        headerFact(
            SuHeaderFact.PROCESSES,
            UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE),
            DetectorStatus.info(InfoKind.SUPPORT),
        ),
    )
    SuStage.READY -> listOf(
        headerFact(SuHeaderFact.ARTIFACTS, artifactCountText(report), artifactStatus(report)),
        headerFact(SuHeaderFact.DAEMONS, daemonNamesText(report), daemonStatus(report)),
        headerFact(SuHeaderFact.CONTEXT, contextValueText(report), contextStatus(report)),
        headerFact(SuHeaderFact.PROCESSES, processCountText(report), processStatus(report)),
    )
}

internal fun buildImpactItemsCopy(report: SuReport): List<SuImpactCopy> = when (report.stage) {
    SuStage.LOADING -> listOf(
        SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_GATHERING), DetectorStatus.info(InfoKind.SUPPORT)),
    )
    SuStage.FAILED -> listOf(
        SuImpactCopy(
            text = report.errorMessage?.let(UiText::Literal) ?: UiText.Message(SuCopyKey.IMPACT_SCAN_FAILED),
            status = DetectorStatus.info(InfoKind.ERROR),
        ),
    )
    SuStage.READY -> if (report.hasRootIndicators) {
        listOf(
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_PRIVILEGE_TOOLS), DetectorStatus.danger()),
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_ROOT_MANAGER), DetectorStatus.danger()),
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_SENSITIVE_APPS), DetectorStatus.danger()),
        )
    } else if (report.nativeAvailable) {
        listOf(
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_NO_COMMON_ARTIFACTS), DetectorStatus.allClear()),
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_CONTEXT_NORMAL), DetectorStatus.allClear()),
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_HEURISTIC_NOT_PROOF), DetectorStatus.info(InfoKind.SUPPORT)),
        )
    } else {
        listOf(
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_FILE_ADB_CLEAN), DetectorStatus.allClear()),
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_PROC_UNAVAILABLE), DetectorStatus.info(InfoKind.SUPPORT)),
            SuImpactCopy(UiText.Message(SuCopyKey.IMPACT_ABSENCE_NOT_PROOF), DetectorStatus.info(InfoKind.SUPPORT)),
        )
    }
}

private fun placeholderHeaderFacts(value: UiText, status: DetectorStatus): List<SuHeaderFactCopy> =
    SuHeaderFact.entries.map { fact -> headerFact(fact, value, status) }

private fun headerFact(fact: SuHeaderFact, value: UiText, status: DetectorStatus): SuHeaderFactCopy =
    SuHeaderFactCopy(fact = fact, label = UiText.Message(fact.labelKey()), value = value, status = status)

private fun SuHeaderFact.labelKey(): SuCopyKey = when (this) {
    SuHeaderFact.ARTIFACTS -> SuCopyKey.FACT_ARTIFACTS
    SuHeaderFact.DAEMONS -> SuCopyKey.FACT_DAEMONS
    SuHeaderFact.CONTEXT -> SuCopyKey.FACT_CONTEXT
    SuHeaderFact.PROCESSES -> SuCopyKey.FACT_PROCESSES
}
