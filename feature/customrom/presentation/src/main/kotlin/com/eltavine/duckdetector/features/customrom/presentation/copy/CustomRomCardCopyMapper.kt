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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport

/** Builds the complete localized copy graph from typed report semantics. */
class CustomRomCardCopyMapper {

    private val headline = CustomRomHeadlineCopyMapper()
    private val buildRuntime = CustomRomBuildRuntimeCopyMapper()
    private val framework = CustomRomFrameworkCopyMapper()
    private val methods = CustomRomMethodsCopyMapper()
    private val scan = CustomRomScanCopyMapper()

    fun map(report: CustomRomReport): CustomRomCardCopy {
        val headlineCopy = headline.map(report)
        return CustomRomCardCopy(
            title = message(CustomRomCopyKey.TITLE),
            subtitle = headlineCopy.subtitle,
            verdict = headlineCopy.verdict,
            summary = headlineCopy.summary,
            headerFacts = headlineCopy.headerFacts,
            buildRows = buildRuntime.buildRows(report),
            runtimeRows = buildRuntime.runtimeRows(report),
            frameworkRows = framework.map(report),
            impactItems = headlineCopy.impactItems,
            methodRows = methods.map(report),
            scanRows = scan.map(report),
            sections = headlineCopy.sections,
        )
    }
}
