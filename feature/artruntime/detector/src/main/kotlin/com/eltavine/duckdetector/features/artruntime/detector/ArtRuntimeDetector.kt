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

package com.eltavine.duckdetector.features.artruntime.detector

import android.content.Context
import android.content.pm.ApplicationInfo
import com.eltavine.duckdetector.core.detector.Detector
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.detector.DetectorSpecificApi
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.features.artruntime.data.repository.ArtRuntimeRepository
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.toPackedDomainVerdict
import com.eltavine.duckdetector.features.artruntime.presentation.ArtRuntimeCardModelMapper
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeCardModel
import com.eltavine.duckdetector.features.artruntime.presentation.toDetectorReport

/**
 * ART Runtime: inspects the current Android Runtime VM for pure-Java framework method native-flag hooks, active JDWP or ptrace debugger attachment, and runtime instrumentation threads.
 *
 * Collected by [ArtRuntimeRepository], judged by `ArtRuntimeReport.toDetectorStatus()` in the domain
 * layer, and described by [ArtRuntimeCardModelMapper].
 */
@DetectorSpecificApi
public object ArtRuntimeDetector : Detector<ArtRuntimeReport, ArtRuntimeCardModel> {
    override val id: DetectorId = DetectorId("art_runtime")

    override fun createScanner(context: Context): DetectorScanner<ArtRuntimeReport> {
        val debuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        return ArtRuntimeRepository(isAppDebuggable = debuggable)
    }

    override fun loadingReport(): ArtRuntimeReport = ArtRuntimeReport.loading()

    override fun describe(report: ArtRuntimeReport): ArtRuntimeCardModel = ArtRuntimeCardModelMapper().map(report)

    override fun export(model: ArtRuntimeCardModel): DetectorReport = model.toDetectorReport()

    override fun packedDomainVerdict(report: ArtRuntimeReport): Int = report.toPackedDomainVerdict()
}
