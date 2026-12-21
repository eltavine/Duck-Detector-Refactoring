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

package com.eltavine.duckdetector.features.sui.detector

import android.content.Context
import com.eltavine.duckdetector.core.detector.Detector
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.detector.DetectorSpecificApi
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.features.sui.data.repository.SuiRepository
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.toPackedDomainVerdict
import com.eltavine.duckdetector.features.sui.presentation.SuiCardModelMapper
import com.eltavine.duckdetector.features.sui.presentation.model.SuiCardModel
import com.eltavine.duckdetector.features.sui.presentation.toDetectorReport

/**
 * Sui: Observe directly attributable Sui runtime evidence from an ordinary Android application.
 *
 * Collected by [SuiRepository], judged by `SuiReport.toDetectorStatus()` in the domain
 * layer, and described by [SuiCardModelMapper].
 */
@DetectorSpecificApi
public object SuiDetector : Detector<SuiReport, SuiCardModel> {
    override val id: DetectorId = DetectorId("sui")

    override fun createScanner(context: Context): DetectorScanner<SuiReport> = SuiRepository(context.applicationContext)

    override fun loadingReport(): SuiReport = SuiReport.loading()

    override fun describe(report: SuiReport): SuiCardModel = SuiCardModelMapper().map(report)

    override fun export(model: SuiCardModel): DetectorReport = model.toDetectorReport()

    override fun packedDomainVerdict(report: SuiReport): Int = report.toPackedDomainVerdict()
}
