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

package com.eltavine.duckdetector.features.sui.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiStage
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact

internal fun ready(
    signals: List<SuiSignal>,
    probed: Boolean = true,
    unavailableReason: String? = null,
): SuiReport = SuiReport(SuiStage.READY, signals, probed, unavailableReason)

internal fun signal(
    label: String = "label",
    detail: String = "detail",
    state: SuiSignalState = SuiSignalState.NOT_OBSERVED,
    group: SuiSignalGroup = SuiSignalGroup.COVERAGE,
): SuiSignal = SuiSignal(label, detail, state, group)

internal fun message(key: SuiCopyKey, vararg args: TextArg): UiText.Message =
    UiText.Message(key, args.toList())

internal fun factLabel(fact: SuiHeaderFact): UiText = message(
    when (fact) {
        SuiHeaderFact.CRITICAL -> SuiCopyKey.FACT_CRITICAL
        SuiHeaderFact.REVIEW -> SuiCopyKey.FACT_REVIEW
        SuiHeaderFact.BINDER -> SuiCopyKey.FACT_BINDER
        SuiHeaderFact.COVERAGE -> SuiCopyKey.FACT_COVERAGE
    },
)

internal fun sectionLabel(group: SuiSignalGroup): UiText = message(
    when (group) {
        SuiSignalGroup.BINDER -> SuiCopyKey.SECTION_BINDER
        SuiSignalGroup.TIMING -> SuiCopyKey.SECTION_TIMING
        SuiSignalGroup.MOUNTS -> SuiCopyKey.SECTION_MOUNTS
        SuiSignalGroup.FILES -> SuiCopyKey.SECTION_FILES
        SuiSignalGroup.PROCESS -> SuiCopyKey.SECTION_PROCESS
        SuiSignalGroup.PACKAGES -> SuiCopyKey.SECTION_PACKAGES
        SuiSignalGroup.ENVIRONMENT -> SuiCopyKey.SECTION_ENVIRONMENT
        SuiSignalGroup.DIAGNOSTICS -> SuiCopyKey.SECTION_DIAGNOSTICS
        SuiSignalGroup.COVERAGE -> SuiCopyKey.SECTION_COVERAGE
    },
)
