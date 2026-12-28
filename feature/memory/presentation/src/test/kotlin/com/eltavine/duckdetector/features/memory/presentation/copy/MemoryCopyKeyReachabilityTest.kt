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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionEntry
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionKind
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionTitleKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFailureKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityAudit
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodDetail
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodSummary
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryCopyKeyReachabilityTest {

    @Test
    fun `every memory copy key is reachable from mapped card copy`() {
        val mapper = MemoryCardCopyMapper()
        val seen = mutableSetOf<MemoryCopyKey>()
        reports().forEach { report ->
            mapper.map(report).addKeys(seen)
        }

        val expected = MemoryCopyKey.entries.toSet()
        assertEquals("catalog must be exhaustive", expected, seen)
        assertEquals(MemoryCopyKey.entries.size, expected.size)
        assertTrue(expected.isNotEmpty())
    }

    private fun reports(): List<MemoryReport> {
        val summaries = listOf(
            MemoryMethodSummary.Mismatch,
            MemoryMethodSummary.Unavailable,
            MemoryMethodSummary.Clean,
            MemoryMethodSummary.HookLike,
            MemoryMethodSummary.JumpEntry,
            MemoryMethodSummary.UnsupportedAbi,
            MemoryMethodSummary.ExternalMismatch,
            MemoryMethodSummary.CrcMismatch,
            MemoryMethodSummary.CheckedUnverified(3, 1),
            MemoryMethodSummary.ExternalVerified(4),
            MemoryMethodSummary.InProcClean(5),
            MemoryMethodSummary.Hits(2),
            MemoryMethodSummary.Anomaly,
            MemoryMethodSummary.Review,
            MemoryMethodSummary.ObservationPartial,
            MemoryMethodSummary.Suspicious,
            MemoryMethodSummary.Observation,
        )
        val methods = summaries.mapIndexed { index, summary ->
            MemoryMethodResult(
                method = MemoryMethod.entries[index % MemoryMethod.entries.size],
                summary = "raw summary",
                outcome = MemoryMethodOutcome.entries[index % MemoryMethodOutcome.entries.size],
                detail = "raw detail",
                summaryCopy = summary,
                detailCopy = MemoryMethodDetail.entries[index % MemoryMethodDetail.entries.size],
            )
        }
        val findings = listOf(
            finding(MemoryFindingSection.HOOK, MemoryFindingSeverity.CRITICAL),
            finding(MemoryFindingSection.HOOK, MemoryFindingSeverity.LOW),
            finding(MemoryFindingSection.MAPS, MemoryFindingSeverity.HIGH),
            finding(MemoryFindingSection.FD, MemoryFindingSeverity.MEDIUM),
            finding(MemoryFindingSection.SIGNAL, MemoryFindingSeverity.MEDIUM),
            finding(MemoryFindingSection.VDSO, MemoryFindingSeverity.LOW),
            finding(MemoryFindingSection.LINKER, MemoryFindingSeverity.HIGH),
            integrityFinding(MemoryFindingSeverity.CRITICAL, MemoryIntegrityKind.ELF_TEXT_CRC),
            integrityFinding(MemoryFindingSeverity.HIGH, MemoryIntegrityKind.CROSS_SEGMENT_JUMP),
        )
        val regions = MemoryExecRegionKind.entries.map {
            MemoryExecRegionEntry(it, "raw title", "raw summary")
        } + MemoryExecRegionEntry(
            MemoryExecRegionKind.TRAMPOLINE_SLAB,
            "[anonymous r-x]",
            "raw summary",
            MemoryExecRegionTitleKind.ANONYMOUS_RX,
        )
        return listOf(
            MemoryReport.loading(),
            MemoryReport.failed("raw failure"),
            MemoryReport.failed("ignored").copy(errorMessage = null),
            MemoryReport.failed("Memory scan failed.", MemoryFailureKind.SCAN_FAILED),
            MemoryReport.failed(
                "Native memory snapshot was unavailable.",
                MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
            ),
            MemoryReport.failed(
                "Native memory snapshot was unavailable: timeout",
                MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
                "timeout",
            ),
            ready(),
            ready(nativeAvailable = false),
            ready(findings = listOf(finding(MemoryFindingSection.HOOK, MemoryFindingSeverity.MEDIUM))),
            ready(
                methods = methods,
                findings = findings,
                elfTextCheckedCount = 5,
                externalViewAvailable = true,
                externalViewModified = true,
                elfTextModified = true,
                crossSegmentJump = true,
                crossSegmentJumpCount = 2,
                audit = MemoryIntegrityAudit(
                    available = true,
                    smallAnonExecSlabCount = 2,
                    jitCodeCacheCount = 3,
                    entries = regions,
                ),
            ),
            ready(elfTextCheckedCount = 7, crossSegmentJumpCount = 3),
            ready(elfTextCheckedCount = 7, externalViewAvailable = true, elfTextModified = true),
            ready(audit = MemoryIntegrityAudit(available = true, smallAnonExecSlabCount = 2)),
            ready(elfTextCheckedCount = 7, elfTextUnverifiedCount = 2),
            ready(jumpScanSupported = false),
            ready(jumpScanAvailable = false),
        )
    }

    private fun MemoryCardCopy.addKeys(out: MutableSet<MemoryCopyKey>) {
        addText(title, out)
        addText(subtitle, out)
        addText(verdict, out)
        addText(summary, out)
        with(sections) {
            listOf(integrity, hooks, mappings, loader, impact, methods, scan).forEach { addText(it, out) }
        }
        headerFacts.forEach { addText(it.label, out); addText(it.value, out) }
        listOf(hookRows, mappingRows, loaderRows, methodRows, scanRows).forEach { rows -> rows.forEach { addRow(it, out) } }
        impactItems.forEach { addText(it.text, out) }
        with(integrity) {
            listOf(checkedElfCount, jumpHitCount, smallAnonSlabCount, jitCacheCount).forEach { addText(it, out) }
            metrics.forEach { addText(it.label, out); addText(it.value, out) }
            alert?.let { addText(it.title, out); addText(it.detail, out) }
            regionRows.forEach { addText(it.groupLabel, out); addText(it.title, out); addText(it.summary, out) }
            findingRows.forEach { addRow(it, out) }
        }
        with(inspector) {
            listOf(action, title, summary, closeLabel, overviewTitle, emptyTitle, emptySummary).forEach { addText(it, out) }
            metrics.forEach { addText(it.label, out); addText(it.value, out) }
        }
    }

    private fun addRow(row: MemoryRowCopy, out: MutableSet<MemoryCopyKey>) {
        addText(row.label, out)
        addText(row.value, out)
        addText(row.detail, out)
    }

    private fun addText(text: UiText?, out: MutableSet<MemoryCopyKey>) {
        when (text) {
            null, is UiText.Literal -> Unit
            is UiText.Message -> {
                out += text.key as MemoryCopyKey
                text.args.forEach { addArg(it, out) }
            }
            is UiText.Plural -> {
                out += text.key as MemoryCopyKey
                text.args.forEach { addArg(it, out) }
            }
        }
    }

    private fun addArg(arg: TextArg, out: MutableSet<MemoryCopyKey>) {
        when (arg) {
            is TextArg.Literal, is TextArg.Count -> Unit
            is TextArg.Nested -> addText(arg.text, out)
        }
    }

    private fun finding(section: MemoryFindingSection, severity: MemoryFindingSeverity) = MemoryFinding(
        id = "id-${section.name}-${severity.name}",
        section = section,
        category = section.name,
        label = "raw ${section.name} label",
        detail = "raw ${section.name} detail",
        severity = severity,
        detailMonospace = false,
    )

    private fun integrityFinding(severity: MemoryFindingSeverity, kind: MemoryIntegrityKind) = MemoryFinding(
        id = "id-${kind.name}",
        section = MemoryFindingSection.INTEGRITY,
        category = kind.name,
        label = "raw ${kind.name} label",
        detail = "raw ${kind.name} detail",
        severity = severity,
        detailMonospace = true,
        integrityKind = kind,
    )

    private fun ready(
        nativeAvailable: Boolean = true,
        findings: List<MemoryFinding> = emptyList(),
        methods: List<MemoryMethodResult> = emptyList(),
        audit: MemoryIntegrityAudit = MemoryIntegrityAudit(),
        elfTextCheckedCount: Int = 0,
        elfTextUnverifiedCount: Int = 0,
        externalViewAvailable: Boolean = false,
        externalViewModified: Boolean = false,
        elfTextModified: Boolean = false,
        jumpScanSupported: Boolean = true,
        jumpScanAvailable: Boolean = true,
        crossSegmentJump: Boolean = false,
        crossSegmentJumpCount: Int = 0,
    ) = MemoryReport.loading().copy(
        stage = MemoryStage.READY,
        nativeAvailable = nativeAvailable,
        findings = findings,
        methods = methods,
        integrityAudit = audit,
        elfTextCheckedCount = elfTextCheckedCount,
        elfTextUnverifiedCount = elfTextUnverifiedCount,
        externalViewAvailable = externalViewAvailable,
        externalViewModified = externalViewModified,
        elfTextModified = elfTextModified,
        jumpScanSupported = jumpScanSupported,
        jumpScanAvailable = jumpScanAvailable,
        crossSegmentJump = crossSegmentJump,
        crossSegmentJumpCount = crossSegmentJumpCount,
    )
}
