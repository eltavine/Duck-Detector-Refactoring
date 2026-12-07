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

package com.eltavine.duckdetector.features.memory.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryDetailRowModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryExecRegionRowModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityAlertModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityOverviewModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

internal fun buildIntegrityOverview(report: MemoryReport): MemoryIntegrityOverviewModel {
    if (report.stage != MemoryStage.READY) {
        return MemoryIntegrityOverviewModel(
            visible = false,
            checkedElfCount = 0,
            jumpHitCount = 0,
            smallAnonSlabCount = 0,
            jitCacheCount = 0,
            metrics = emptyList(),
        )
    }

    val audit = report.integrityAudit
    val elfMetric = MemoryIntegrityMetricModel(
        kind = MemoryIntegrityMetricKind.ELF_TEXT_CRC,
        value = when {
            report.externalViewModified || report.elfTextModified -> "Mismatch"
            report.elfTextCheckedCount == 0 -> "N/A"
            report.elfTextUnverifiedCount > 0 -> "${report.elfTextCheckedCount} partial"
            else -> "${report.elfTextCheckedCount} clean"
        },
        status = when {
            report.externalViewModified || report.elfTextModified -> DetectorStatus.danger()
            report.elfTextCheckedCount == 0 || report.elfTextUnverifiedCount > 0 ->
                DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        },
    )

    val externalMetric = MemoryIntegrityMetricModel(
        kind = MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW,
        value = when {
            report.externalViewModified -> "Tampered"
            report.externalViewAvailable && report.elfTextUnverifiedCount == 0 -> "Verified"
            report.elfTextCheckedCount > 0 -> "In-process"
            else -> "N/A"
        },
        status = when {
            report.externalViewModified -> DetectorStatus.danger()
            report.externalViewAvailable && report.elfTextUnverifiedCount == 0 ->
                DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        },
    )

    val jumpMetric = MemoryIntegrityMetricModel(
        kind = MemoryIntegrityMetricKind.ARM64_JUMP_SCAN,
        value = when {
            report.crossSegmentJump || report.crossSegmentJumpCount > 0 ->
                "${report.crossSegmentJumpCount} hit(s)"
            !report.jumpScanSupported -> "Unsupported"
            !report.jumpScanAvailable -> "Unavailable"
            else -> "Clean"
        },
        status = when {
            report.crossSegmentJump || report.crossSegmentJumpCount > 0 ->
                DetectorStatus.danger()
            !report.jumpScanSupported || !report.jumpScanAvailable ->
                DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        },
    )

    val slabRisk = audit.smallAnonExecSlabCount > 0
    val slabMetric = MemoryIntegrityMetricModel(
        kind = MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS,
        value = when {
            !audit.available -> "N/A"
            audit.smallAnonExecSlabCount == 0 -> "0"
            else -> "${audit.smallAnonExecSlabCount} slab(s)"
        },
        status = when {
            !audit.available -> DetectorStatus.info(InfoKind.SUPPORT)
            slabRisk -> DetectorStatus.warning()
            else -> DetectorStatus.allClear()
        },
    )

    val alert = when {
        report.externalViewModified -> MemoryIntegrityAlertModel(
            title = "External process view diverged from backing ELF",
            detail = "Child process_vm_readv observed modified executable PT_LOAD bytes in libc/libart/linker compared with verified on-disk ELF segments.",
            status = DetectorStatus.danger(),
        )

        report.crossSegmentJump || report.crossSegmentJumpCount > 0 -> MemoryIntegrityAlertModel(
            title = "ARM64 cross-segment trampoline branch detected",
            detail = "${report.crossSegmentJumpCount} instruction sequence(s) in system code branch directly into anonymous, memfd, or ashmem executable slabs.",
            status = DetectorStatus.danger(),
        )

        report.elfTextModified -> MemoryIntegrityAlertModel(
            title = "Executable ELF .text CRC mismatch",
            detail = "In-process fault-safe pipe reads detected patched instruction bytes inside a read-only system ELF segment.",
            status = DetectorStatus.danger(),
        )

        slabRisk -> MemoryIntegrityAlertModel(
            title = "Sub-256 KiB anonymous executable slab(s) mapped",
            detail = "${audit.smallAnonExecSlabCount} small anonymous r-x region(s) mapped outside ART JIT; inspect executable mappings to confirm whether hook trampolines are allocated.",
            status = DetectorStatus.warning(),
        )

        else -> null
    }

    val regionRows = audit.entries.map { entry ->
        MemoryExecRegionRowModel(
            groupLabel = entry.kind.label,
            title = entry.title,
            summary = entry.summary,
        )
    }

    val findingRows = report.findings
        .filter { it.section == MemoryFindingSection.INTEGRITY }
        .map { finding ->
            MemoryDetailRowModel(
                label = finding.label,
                value = finding.severity.label,
                status = when (finding.severity) {
                    MemoryFindingSeverity.CRITICAL,
                    MemoryFindingSeverity.HIGH -> DetectorStatus.danger()

                    MemoryFindingSeverity.MEDIUM -> DetectorStatus.warning()
                    MemoryFindingSeverity.LOW -> DetectorStatus.info(InfoKind.SUPPORT)
                },
                detail = finding.detail,
                detailMonospace = finding.detailMonospace,
                icon = when (finding.integrityKind) {
                    MemoryIntegrityKind.CROSS_SEGMENT_JUMP -> MemoryRowIcon.TRAMPOLINE_JUMP
                    MemoryIntegrityKind.ELF_TEXT_CRC, null -> MemoryRowIcon.CODE_INTEGRITY
                },
            )
        }

    return MemoryIntegrityOverviewModel(
        visible = report.nativeAvailable || audit.available,
        checkedElfCount = report.elfTextCheckedCount,
        jumpHitCount = report.crossSegmentJumpCount,
        smallAnonSlabCount = audit.smallAnonExecSlabCount,
        jitCacheCount = audit.jitCodeCacheCount,
        metrics = listOf(elfMetric, externalMetric, jumpMetric, slabMetric),
        alert = alert,
        regionRows = regionRows,
        findingRows = findingRows,
    )
}
