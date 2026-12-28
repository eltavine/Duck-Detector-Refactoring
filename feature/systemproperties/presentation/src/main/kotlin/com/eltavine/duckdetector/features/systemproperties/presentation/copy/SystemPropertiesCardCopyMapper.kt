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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

/** Maps one report to typed, resource-bound copy while the canonical model remains untouched. */
class SystemPropertiesCardCopyMapper {
    fun map(report: SystemPropertiesReport): SystemPropertiesCardCopy {
        val header = buildHeaderCopy(report)
        val rows = buildRowsCopy(report)
        return SystemPropertiesCardCopy(
            title = Text.message(Key.TITLE),
            subtitle = header.subtitle,
            verdict = header.verdict,
            summary = header.summary,
            headerFacts = header.headerFacts,
            coreRows = rows.coreRows,
            bootRows = rows.bootRows,
            buildRows = rows.buildRows,
            sourceRows = rows.sourceRows,
            consistencyRows = rows.consistencyRows,
            infoRows = rows.infoRows,
            impactItems = buildImpactItemsCopy(report),
            methodRows = buildMethodRowsCopy(report),
            scanRows = buildScanRowsCopy(report),
            sections = SECTION_COPY,
        )
    }
}

private val SECTION_COPY = SystemPropertiesSectionCopy(
    securityRuntime = Text.message(Key.SECTION_SECURITY_RUNTIME),
    verifiedBoot = Text.message(Key.SECTION_VERIFIED_BOOT),
    buildProfile = Text.message(Key.SECTION_BUILD_PROFILE),
    sourceConsistency = Text.message(Key.SECTION_SOURCE_CONSISTENCY),
    crossCheckRules = Text.message(Key.SECTION_CROSS_CHECK_RULES),
    deviceInfo = Text.message(Key.SECTION_DEVICE_INFO),
    impact = Text.message(Key.SECTION_IMPACT),
    detectionMethods = Text.message(Key.SECTION_DETECTION_METHODS),
    scanSummary = Text.message(Key.SECTION_SCAN_SUMMARY),
)
