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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionTitleKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

internal fun buildIntegrityCopy(report: MemoryReport): MemoryIntegrityOverviewCopy {
    if (report.stage != MemoryStage.READY) {
        return MemoryIntegrityOverviewCopy(
            visible = false,
            checkedElfCount = countText(0),
            jumpHitCount = countText(0),
            smallAnonSlabCount = countText(0),
            jitCacheCount = countText(0),
            metrics = emptyList(),
        )
    }

    val audit = report.integrityAudit
    val jumpHit = report.crossSegmentJump || report.crossSegmentJumpCount > 0
    val slabRisk = audit.smallAnonExecSlabCount > 0
    val metrics = listOf(
        MemoryMetricCopy(
            kind = MemoryIntegrityMetricKind.ELF_TEXT_CRC,
            label = copyText(MemoryCopyKey.METHOD_ELF_TEXT_CRC),
            value = when {
                report.externalViewModified || report.elfTextModified ->
                    copyText(MemoryCopyKey.VALUE_MISMATCH)
                report.elfTextCheckedCount == 0 -> notAvailable()
                report.elfTextUnverifiedCount > 0 -> copyText(
                    MemoryCopyKey.VALUE_PARTIAL,
                    countArg(report.elfTextCheckedCount),
                )
                else -> copyText(
                    MemoryCopyKey.VALUE_CLEAN_COUNT,
                    countArg(report.elfTextCheckedCount),
                )
            },
            status = when {
                report.externalViewModified || report.elfTextModified -> DetectorStatus.danger()
                report.elfTextCheckedCount == 0 || report.elfTextUnverifiedCount > 0 ->
                    DetectorStatus.info(InfoKind.SUPPORT)
                else -> DetectorStatus.allClear()
            },
        ),
        MemoryMetricCopy(
            kind = MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW,
            label = copyText(MemoryCopyKey.METRIC_EXTERNAL_PROCESS_VIEW),
            value = when {
                report.externalViewModified -> copyText(MemoryCopyKey.VALUE_TAMPERED)
                report.externalViewAvailable && report.elfTextUnverifiedCount == 0 ->
                    copyText(MemoryCopyKey.VALUE_VERIFIED)
                report.elfTextCheckedCount > 0 -> copyText(MemoryCopyKey.VALUE_IN_PROCESS)
                else -> notAvailable()
            },
            status = when {
                report.externalViewModified -> DetectorStatus.danger()
                report.externalViewAvailable && report.elfTextUnverifiedCount == 0 ->
                    DetectorStatus.allClear()
                else -> DetectorStatus.info(InfoKind.SUPPORT)
            },
        ),
        MemoryMetricCopy(
            kind = MemoryIntegrityMetricKind.ARM64_JUMP_SCAN,
            label = copyText(MemoryCopyKey.METRIC_ARM64_JUMP_SCAN),
            value = when {
                jumpHit -> copyPlural(
                    MemoryCopyKey.PLURAL_HITS,
                    report.crossSegmentJumpCount,
                    countArg(report.crossSegmentJumpCount),
                )
                !report.jumpScanSupported -> copyText(MemoryCopyKey.VALUE_UNSUPPORTED)
                !report.jumpScanAvailable -> copyText(MemoryCopyKey.VALUE_UNAVAILABLE)
                else -> copyText(MemoryCopyKey.VALUE_CLEAN)
            },
            status = when {
                jumpHit -> DetectorStatus.danger()
                !report.jumpScanSupported || !report.jumpScanAvailable ->
                    DetectorStatus.info(InfoKind.SUPPORT)
                else -> DetectorStatus.allClear()
            },
        ),
        MemoryMetricCopy(
            kind = MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS,
            label = copyText(MemoryCopyKey.METRIC_ANON_TRAMPOLINE_SLABS),
            value = when {
                !audit.available -> notAvailable()
                audit.smallAnonExecSlabCount == 0 -> countText(0)
                else -> copyPlural(
                    MemoryCopyKey.PLURAL_SLABS,
                    audit.smallAnonExecSlabCount,
                    countArg(audit.smallAnonExecSlabCount),
                )
            },
            status = when {
                !audit.available -> DetectorStatus.info(InfoKind.SUPPORT)
                slabRisk -> DetectorStatus.warning()
                else -> DetectorStatus.allClear()
            },
        ),
    )

    val alert = when {
        report.externalViewModified -> MemoryAlertCopy(
            title = copyText(MemoryCopyKey.ALERT_EXTERNAL_TITLE),
            detail = copyText(MemoryCopyKey.ALERT_EXTERNAL_DETAIL),
            status = DetectorStatus.danger(),
        )
        jumpHit -> MemoryAlertCopy(
            title = copyText(MemoryCopyKey.ALERT_JUMP_TITLE),
            detail = copyPlural(
                MemoryCopyKey.ALERT_JUMP_DETAIL,
                report.crossSegmentJumpCount,
                countArg(report.crossSegmentJumpCount),
            ),
            status = DetectorStatus.danger(),
        )
        report.elfTextModified -> MemoryAlertCopy(
            title = copyText(MemoryCopyKey.ALERT_ELF_TITLE),
            detail = copyText(MemoryCopyKey.ALERT_ELF_DETAIL),
            status = DetectorStatus.danger(),
        )
        slabRisk -> MemoryAlertCopy(
            title = copyPlural(MemoryCopyKey.ALERT_SLAB_TITLE, audit.smallAnonExecSlabCount),
            detail = copyPlural(
                MemoryCopyKey.ALERT_SLAB_DETAIL,
                audit.smallAnonExecSlabCount,
                countArg(audit.smallAnonExecSlabCount),
            ),
            status = DetectorStatus.warning(),
        )
        else -> null
    }

    val regionRows = audit.entries.map { entry ->
        MemoryExecRegionCopy(
            groupLabel = copyText(entry.kind.copyKey()),
            title = when (entry.titleKind) {
                MemoryExecRegionTitleKind.OBSERVED -> literalText(entry.title)
                MemoryExecRegionTitleKind.ANONYMOUS_RX -> copyText(MemoryCopyKey.REGION_TITLE_ANONYMOUS_RX)
            },
            summary = literalText(entry.summary),
        )
    }
    val findingRows = report.findings
        .filter { it.section == MemoryFindingSection.INTEGRITY }
        .map { finding ->
            val typed = finding.copy
            MemoryRowCopy(
                label = typed?.label?.toCopyText() ?: literalText(finding.label),
                value = copyText(finding.severity.copyKey()),
                status = finding.severity.status(),
                detail = typed?.detail?.toCopyText() ?: literalText(finding.detail),
                detailMonospace = finding.detailMonospace,
                icon = when (finding.integrityKind) {
                    MemoryIntegrityKind.CROSS_SEGMENT_JUMP -> MemoryRowIcon.TRAMPOLINE_JUMP
                    MemoryIntegrityKind.ELF_TEXT_CRC, null -> MemoryRowIcon.CODE_INTEGRITY
                },
            )
        }

    return MemoryIntegrityOverviewCopy(
        visible = report.nativeAvailable || audit.available,
        checkedElfCount = countText(report.elfTextCheckedCount),
        jumpHitCount = countText(report.crossSegmentJumpCount),
        smallAnonSlabCount = countText(audit.smallAnonExecSlabCount),
        jitCacheCount = countText(audit.jitCodeCacheCount),
        metrics = metrics,
        alert = alert,
        regionRows = regionRows,
        findingRows = findingRows,
    )
}

internal fun buildInspectorCopy(report: MemoryReport): MemoryInspectorCopy {
    val overview = buildIntegrityCopy(report)
    return MemoryInspectorCopy(
        action = copyText(MemoryCopyKey.INSPECTOR_ACTION, countArg(overview.regionRows.size)),
        title = copyText(MemoryCopyKey.INSPECTOR_TITLE),
        summary = copyText(MemoryCopyKey.INSPECTOR_SUMMARY),
        closeLabel = copyText(MemoryCopyKey.INSPECTOR_CLOSE),
        overviewTitle = copyText(MemoryCopyKey.INSPECTOR_OVERVIEW),
        metrics = listOf(
            MemoryInspectorMetricCopy(
                label = copyText(MemoryCopyKey.INSPECTOR_CHECKED_ELFS),
                value = overview.checkedElfCount,
            ),
            MemoryInspectorMetricCopy(
                label = copyText(MemoryCopyKey.INSPECTOR_JUMP_HITS),
                value = overview.jumpHitCount,
            ),
            MemoryInspectorMetricCopy(
                label = copyText(MemoryCopyKey.INSPECTOR_ANON_SLABS),
                value = overview.smallAnonSlabCount,
            ),
            MemoryInspectorMetricCopy(
                label = copyText(MemoryCopyKey.INSPECTOR_JIT_CACHES),
                value = overview.jitCacheCount,
            ),
        ),
        emptyTitle = copyText(MemoryCopyKey.INSPECTOR_EMPTY_TITLE),
        emptySummary = copyText(MemoryCopyKey.INSPECTOR_EMPTY_SUMMARY),
    )
}

private fun notAvailable(): UiText = copyText(MemoryCopyKey.VALUE_NOT_AVAILABLE)
