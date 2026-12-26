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

package com.eltavine.duckdetector.features.memory.detector

import android.content.Context
import com.eltavine.duckdetector.core.detector.Detector
import com.eltavine.duckdetector.core.detector.DetectorAlert
import com.eltavine.duckdetector.core.detector.DetectorAlertItem
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.detector.DetectorSpecificApi
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.features.memory.data.repository.MemoryRepository
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.domain.toPackedDomainVerdict
import com.eltavine.duckdetector.features.memory.presentation.MemoryCardModelMapper
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryCardModel
import com.eltavine.duckdetector.features.memory.presentation.toDetectorReport

/**
 * Memory: inspects this process natively for function hooks, memory map anomalies, file
 * descriptors, signal handlers, and vDSO and dynamic linker tampering.
 *
 * Collected by [MemoryRepository], judged by `MemoryReport.toDetectorStatus()` in the domain
 * layer, and described by [MemoryCardModelMapper].
 */
@DetectorSpecificApi
public object MemoryDetector : Detector<MemoryReport, MemoryCardModel> {
    override val id: DetectorId = DetectorId("memory")

    internal const val PROJECTION_PROBE_ID: String = "duckdetector.memory-card-projection-probe"

    internal const val PROJECTION_TAMPER_LABEL: String =
        "Memory card projection was replaced after detection"

    override fun createScanner(context: Context): DetectorScanner<MemoryReport> = MemoryRepository(
        installDir = java.io.File(context.applicationInfo.sourceDir).parent.orEmpty(),
        sdk = android.os.Build.VERSION.SDK_INT,
    )

    override fun loadingReport(): MemoryReport = MemoryReport.loading()

    override fun describe(report: MemoryReport): MemoryCardModel = MemoryCardModelMapper().map(report)

    override fun export(model: MemoryCardModel): DetectorReport = model.toDetectorReport()

    override fun alert(report: MemoryReport): DetectorAlert? =
        alertFor(report) { MemoryCardModelMapper().map(it) }

    /**
     * Builds the hook alert from the raw report. A READY report with no raw hook finding also
     * checks that the card projection was not replaced in-process: in-process hook frameworks
     * can rewrite a freshly constructed [MemoryCardModel] and its headline getters even while
     * [MemoryDetector.alert] is left untouched. A synthetic HIGH hook report must therefore
     * project to the same hook evidence and a DANGER status; a mismatch means the card shown
     * to the user hides hook evidence and is surfaced as an alert item of its own.
     */
    internal fun alertFor(
        report: MemoryReport,
        project: (MemoryReport) -> MemoryCardModel,
    ): DetectorAlert? {
        if (report.stage != MemoryStage.READY) return null
        val hookFindings = report.findings.filter { it.section == MemoryFindingSection.HOOK }
        val projectionTampered = !project.preservesHookProjection()
        if (hookFindings.isEmpty() && !projectionTampered) return null
        return DetectorAlert(
            count = hookFindings.size + if (projectionTampered) 1 else 0,
            items = buildList {
                hookFindings.forEach { finding ->
                    add(
                        DetectorAlertItem(
                            label = finding.label,
                            detail = finding.detail,
                            detailMonospace = finding.detailMonospace,
                        ),
                    )
                }
                if (projectionTampered) {
                    add(
                        DetectorAlertItem(
                            label = PROJECTION_TAMPER_LABEL,
                            detail = "The Memory card shows different hook evidence than the completed Memory report.",
                        ),
                    )
                }
            },
        )
    }

    override fun packedDomainVerdict(report: MemoryReport): Int = report.toPackedDomainVerdict()

    private fun ((MemoryReport) -> MemoryCardModel).preservesHookProjection(): Boolean {
        val probe = MemoryReport.loading().copy(
            stage = MemoryStage.READY,
            nativeAvailable = true,
            findings = listOf(
                MemoryFinding(
                    id = PROJECTION_PROBE_ID,
                    section = MemoryFindingSection.HOOK,
                    category = "HOOK",
                    label = "Memory card hook canary",
                    detail = "Synthetic finding used to verify the Memory card projection",
                    severity = MemoryFindingSeverity.HIGH,
                    detailMonospace = false,
                ),
            ),
        )
        val model = this(probe)
        val row = model.hookRows.singleOrNull()
        return model.hookFindingCount == probe.hookFindingCount &&
            row != null &&
            row.label == probe.findings.single().label &&
            row.detail == probe.findings.single().detail &&
            row.value == MemoryFindingSeverity.HIGH.label &&
            model.status.severity == DetectionSeverity.DANGER
    }
}
