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

import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionEntry
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionKind
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionTitleKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingCopy
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityAudit
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.UiText as DomainUiText
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.NOT_AVAILABLE
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.count
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.countText
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.msg
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.plural
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.ready
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryIntegrityCopyMapperTest {

    @Test
    fun `non ready reports hide integrity with zero counts and no rows`() {
        for (report in listOf(MemoryReport.loading(), MemoryReport.failed("raw error"))) {
            val copy = buildIntegrityCopy(report)
            assertFalse(copy.visible)
            assertEquals(countText(0), copy.checkedElfCount)
            assertEquals(countText(0), copy.jumpHitCount)
            assertEquals(countText(0), copy.smallAnonSlabCount)
            assertEquals(countText(0), copy.jitCacheCount)
            assertTrue(copy.metrics.isEmpty())
            assertNull(copy.alert)
            assertTrue(copy.regionRows.isEmpty())
            assertTrue(copy.findingRows.isEmpty())
        }
    }

    @Test
    fun `integrity visibility and slab metric follow native and audit availability`() {
        val unavailable = buildIntegrityCopy(ready(nativeAvailable = false))
        assertFalse(unavailable.visible)
        assertEquals(NOT_AVAILABLE, unavailable.metric(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS).value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unavailable.metric(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS).status)

        val auditOnly = buildIntegrityCopy(
            ready(nativeAvailable = false, audit = MemoryIntegrityAudit(available = true)),
        )
        assertTrue(auditOnly.visible)
        assertEquals(countText(0), auditOnly.metric(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS).value)
        assertEquals(DetectorStatus.allClear(), auditOnly.metric(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS).status)

        val slabRisk = buildIntegrityCopy(
            ready(audit = MemoryIntegrityAudit(available = true, smallAnonExecSlabCount = 2, jitCodeCacheCount = 3)),
        )
        assertTrue(slabRisk.visible)
        assertEquals(plural(MemoryCopyKey.PLURAL_SLABS, 2, count(2)),
            slabRisk.metric(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS).value)
        assertEquals(DetectorStatus.warning(), slabRisk.metric(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS).status)
        assertEquals(plural(MemoryCopyKey.ALERT_SLAB_TITLE, 2), slabRisk.alert?.title)
        assertEquals(plural(MemoryCopyKey.ALERT_SLAB_DETAIL, 2, count(2)), slabRisk.alert?.detail)
        assertEquals(DetectorStatus.warning(), slabRisk.alert?.status)
        assertEquals(countText(3), slabRisk.jitCacheCount)
    }

    @Test
    fun `CRC and external view metrics cover modified unavailable partial verified and in process states`() {
        data class Case(
            val report: MemoryReport,
            val crc: UiText,
            val crcStatus: DetectorStatus,
            val external: UiText,
            val externalStatus: DetectorStatus,
        )
        val cases = listOf(
            Case(ready(elfTextCheckedCount = 7, externalViewAvailable = true, externalViewModified = true),
                msg(MemoryCopyKey.VALUE_MISMATCH), DetectorStatus.danger(),
                msg(MemoryCopyKey.VALUE_TAMPERED), DetectorStatus.danger()),
            Case(ready(elfTextCheckedCount = 7, externalViewAvailable = true, elfTextModified = true),
                msg(MemoryCopyKey.VALUE_MISMATCH), DetectorStatus.danger(),
                msg(MemoryCopyKey.VALUE_VERIFIED), DetectorStatus.allClear()),
            Case(ready(elfTextCheckedCount = 0),
                NOT_AVAILABLE, DetectorStatus.info(InfoKind.SUPPORT),
                NOT_AVAILABLE, DetectorStatus.info(InfoKind.SUPPORT)),
            Case(ready(elfTextCheckedCount = 7, elfTextUnverifiedCount = 2),
                msg(MemoryCopyKey.VALUE_PARTIAL, count(7)), DetectorStatus.info(InfoKind.SUPPORT),
                msg(MemoryCopyKey.VALUE_IN_PROCESS), DetectorStatus.info(InfoKind.SUPPORT)),
            Case(ready(elfTextCheckedCount = 7, externalViewAvailable = true),
                msg(MemoryCopyKey.VALUE_CLEAN_COUNT, count(7)), DetectorStatus.allClear(),
                msg(MemoryCopyKey.VALUE_VERIFIED), DetectorStatus.allClear()),
            Case(ready(elfTextCheckedCount = 7),
                msg(MemoryCopyKey.VALUE_CLEAN_COUNT, count(7)), DetectorStatus.allClear(),
                msg(MemoryCopyKey.VALUE_IN_PROCESS), DetectorStatus.info(InfoKind.SUPPORT)),
        )
        for (case in cases) {
            val copy = buildIntegrityCopy(case.report)
            val crc = copy.metric(MemoryIntegrityMetricKind.ELF_TEXT_CRC)
            assertEquals(case.crc, crc.value)
            assertEquals(case.crcStatus, crc.status)
            assertEquals(msg(MemoryCopyKey.METHOD_ELF_TEXT_CRC), crc.label)
            val external = copy.metric(MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW)
            assertEquals(case.external, external.value)
            assertEquals(case.externalStatus, external.status)
            assertEquals(msg(MemoryCopyKey.METRIC_EXTERNAL_PROCESS_VIEW), external.label)
        }
    }

    @Test
    fun `jump scan metric covers clean hit unsupported and unavailable`() {
        val clean = buildIntegrityCopy(ready())
        assertEquals(msg(MemoryCopyKey.VALUE_CLEAN), clean.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).value)
        assertEquals(DetectorStatus.allClear(), clean.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).status)
        assertEquals(msg(MemoryCopyKey.METRIC_ARM64_JUMP_SCAN), clean.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).label)

        val hit = buildIntegrityCopy(ready(crossSegmentJumpCount = 3))
        assertEquals(plural(MemoryCopyKey.PLURAL_HITS, 3, count(3)),
            hit.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).value)
        assertEquals(DetectorStatus.danger(), hit.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).status)
        assertEquals(plural(MemoryCopyKey.ALERT_JUMP_DETAIL, 3, count(3)), hit.alert?.detail)
        assertEquals(msg(MemoryCopyKey.ALERT_JUMP_TITLE), hit.alert?.title)
        assertEquals(DetectorStatus.danger(), hit.alert?.status)
        assertEquals(countText(3), hit.jumpHitCount)

        val hitWithTrueFlagOnly = buildIntegrityCopy(ready(crossSegmentJump = true))
        assertEquals(plural(MemoryCopyKey.PLURAL_HITS, 0, count(0)),
            hitWithTrueFlagOnly.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).value)
        assertEquals(DetectorStatus.danger(), hitWithTrueFlagOnly.alert?.status)

        val unsupported = buildIntegrityCopy(ready(jumpScanSupported = false))
        assertEquals(msg(MemoryCopyKey.VALUE_UNSUPPORTED),
            unsupported.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT),
            unsupported.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).status)

        val unavailable = buildIntegrityCopy(ready(jumpScanAvailable = false))
        assertEquals(msg(MemoryCopyKey.VALUE_UNAVAILABLE),
            unavailable.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT),
            unavailable.metric(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN).status)
    }

    @Test
    fun `integrity alert precedence is external then jump then elf then slab`() {
        val all = ready(
            elfTextCheckedCount = 7,
            externalViewAvailable = true,
            externalViewModified = true,
            elfTextModified = true,
            crossSegmentJumpCount = 1,
            audit = MemoryIntegrityAudit(available = true, smallAnonExecSlabCount = 2),
        )
        assertEquals(
            MemoryAlertCopy(msg(MemoryCopyKey.ALERT_EXTERNAL_TITLE), msg(MemoryCopyKey.ALERT_EXTERNAL_DETAIL), DetectorStatus.danger()),
            buildIntegrityCopy(all).alert,
        )
        assertEquals(
            MemoryAlertCopy(msg(MemoryCopyKey.ALERT_JUMP_TITLE),
                plural(MemoryCopyKey.ALERT_JUMP_DETAIL, 1, count(1)), DetectorStatus.danger()),
            buildIntegrityCopy(all.copy(externalViewModified = false)).alert,
        )
        assertEquals(
            MemoryAlertCopy(msg(MemoryCopyKey.ALERT_ELF_TITLE), msg(MemoryCopyKey.ALERT_ELF_DETAIL), DetectorStatus.danger()),
            buildIntegrityCopy(all.copy(externalViewModified = false, crossSegmentJumpCount = 0)).alert,
        )
        val elfOnly = buildIntegrityCopy(
            ready(elfTextModified = true, audit = MemoryIntegrityAudit(available = true, smallAnonExecSlabCount = 2)),
        )
        assertEquals(MemoryAlertCopy(msg(MemoryCopyKey.ALERT_ELF_TITLE), msg(MemoryCopyKey.ALERT_ELF_DETAIL),
            DetectorStatus.danger()), elfOnly.alert)
        assertNull(buildIntegrityCopy(ready()).alert)
    }

    @Test
    fun `region rows map audit kinds to fixed labels and keep raw entry text literal`() {
        val entries = MemoryExecRegionKind.entries.mapIndexed { index, kind ->
            MemoryExecRegionEntry(kind, "raw title %1\$s '$index'", "raw summary — $index")
        }
        val copy = buildIntegrityCopy(
            ready(
                elfTextCheckedCount = 4,
                audit = MemoryIntegrityAudit(
                    available = true,
                    monitoredCoreElfCount = 5,
                    smallAnonExecSlabCount = 2,
                    jitCodeCacheCount = 3,
                    memfdOrAshmemExecCount = 1,
                    entries = entries,
                ),
            ),
        )
        assertEquals(countText(4), copy.checkedElfCount)
        assertEquals(countText(0), copy.jumpHitCount)
        assertEquals(countText(2), copy.smallAnonSlabCount)
        assertEquals(countText(3), copy.jitCacheCount)
        assertEquals(entries.size, copy.regionRows.size)
        entries.zip(copy.regionRows).forEach { (entry, row) ->
            assertEquals(msg(entry.kind.expectedKey()), row.groupLabel)
            assertEquals(UiText.Literal(entry.title), row.title)
            assertEquals(UiText.Literal(entry.summary), row.summary)
        }
    }

    @Test
    fun `integrity finding rows keep raw evidence literal and choose icon by typed kind`() {
        val findings = listOf(
            integrityFinding("raw crc label %1\$s", "raw crc detail", MemoryFindingSeverity.CRITICAL, MemoryIntegrityKind.ELF_TEXT_CRC),
            integrityFinding("raw jump label", "raw jump detail", MemoryFindingSeverity.HIGH, MemoryIntegrityKind.CROSS_SEGMENT_JUMP),
            integrityFinding("raw unknown label", "raw unknown detail", MemoryFindingSeverity.MEDIUM, null),
        )
        val rows = buildIntegrityCopy(ready(findings = findings)).findingRows
        assertEquals(3, rows.size)
        findings.zip(rows).forEach { (finding, row) ->
            assertEquals(UiText.Literal(finding.label), row.label)
            assertEquals(UiText.Literal(finding.detail), row.detail)
            assertTrue(row.detailMonospace)
        }
        assertEquals(
            listOf(MemoryRowIcon.CODE_INTEGRITY, MemoryRowIcon.TRAMPOLINE_JUMP, MemoryRowIcon.CODE_INTEGRITY),
            rows.map { it.icon },
        )
        assertEquals(
            listOf(msg(MemoryCopyKey.VALUE_CRITICAL), msg(MemoryCopyKey.VALUE_HIGH), msg(MemoryCopyKey.VALUE_REVIEW)),
            rows.map { it.value },
        )
    }

    @Test
    fun `integrity finding rows prefer typed copy and fall back per field`() {
        val finding = MemoryFinding(
            id = "typed-integrity",
            section = MemoryFindingSection.INTEGRITY,
            category = "ELF_TEXT_CRC",
            label = "canonical label",
            detail = "canonical detail",
            severity = MemoryFindingSeverity.HIGH,
            detailMonospace = true,
            integrityKind = MemoryIntegrityKind.ELF_TEXT_CRC,
            copy = MemoryFindingCopy(
                label = DomainCopyText.Message(MemoryNativeCopyId.PROCFS_TIMING_ELEVATED, emptyList()),
                detail = DomainCopyText.Message(
                    MemoryNativeCopyId.PROCFS_TIMING_DETAIL_UNSUPPORTED,
                    emptyList(),
                ),
            ),
        )
        val row = buildIntegrityCopy(ready(findings = listOf(finding))).findingRows.single()

        assertEquals(
            CopyUiText.Message(MemoryNativeCopyKey.PROCFS_TIMING_ELEVATED, emptyList()),
            row.label,
        )
        assertEquals(
            CopyUiText.Message(MemoryNativeCopyKey.PROCFS_TIMING_DETAIL_UNSUPPORTED, emptyList()),
            row.detail,
        )
        assertTrue(row.detailMonospace)
        assertEquals(MemoryRowIcon.CODE_INTEGRITY, row.icon)

        val typed = checkNotNull(finding.copy)
        val labelOnly = finding.copy(copy = MemoryFindingCopy(label = typed.label))
        val fallbackRow = buildIntegrityCopy(ready(findings = listOf(labelOnly))).findingRows.single()
        assertEquals(
            CopyUiText.Message(MemoryNativeCopyKey.PROCFS_TIMING_ELEVATED, emptyList()),
            fallbackRow.label,
        )
        assertEquals(CopyUiText.Literal("canonical detail"), fallbackRow.detail)
    }

    @Test
    fun `anonymous slab title maps to fixed copy while observed mapping names stay literal`() {
        val observed = MemoryExecRegionEntry(
            MemoryExecRegionKind.TRAMPOLINE_SLAB,
            "[anon:dalvik-jit-code-cache]",
            "raw summary",
        )
        val anonymous = MemoryExecRegionEntry(
            MemoryExecRegionKind.TRAMPOLINE_SLAB,
            "[anonymous r-x]",
            "raw summary",
            MemoryExecRegionTitleKind.ANONYMOUS_RX,
        )
        val rows = buildIntegrityCopy(
            ready(audit = MemoryIntegrityAudit(available = true, entries = listOf(observed, anonymous))),
        ).regionRows

        assertEquals(UiText.Literal("[anon:dalvik-jit-code-cache]"), rows[0].title)
        assertEquals(msg(MemoryCopyKey.REGION_TITLE_ANONYMOUS_RX), rows[1].title)
        assertEquals(msg(MemoryCopyKey.REGION_TRAMPOLINE_SLAB), rows[1].groupLabel)
        assertEquals(UiText.Literal("raw summary"), rows[1].summary)
    }

    @Test
    fun `inspector maps titles and typed telemetry counts`() {
        val entries = listOf(
            MemoryExecRegionEntry(MemoryExecRegionKind.CORE_SYSTEM_ELF, "title", "summary"),
            MemoryExecRegionEntry(MemoryExecRegionKind.JIT_CODE_CACHE, "title2", "summary2"),
        )
        val copy = buildInspectorCopy(
            ready(
                elfTextCheckedCount = 4,
                crossSegmentJumpCount = 1,
                audit = MemoryIntegrityAudit(
                    available = true,
                    smallAnonExecSlabCount = 2,
                    jitCodeCacheCount = 3,
                    entries = entries,
                ),
            ),
        )
        assertEquals(msg(MemoryCopyKey.INSPECTOR_ACTION, count(2)), copy.action)
        assertEquals(msg(MemoryCopyKey.INSPECTOR_TITLE), copy.title)
        assertEquals(msg(MemoryCopyKey.INSPECTOR_SUMMARY), copy.summary)
        assertEquals(msg(MemoryCopyKey.INSPECTOR_CLOSE), copy.closeLabel)
        assertEquals(msg(MemoryCopyKey.INSPECTOR_OVERVIEW), copy.overviewTitle)
        assertEquals(msg(MemoryCopyKey.INSPECTOR_EMPTY_TITLE), copy.emptyTitle)
        assertEquals(msg(MemoryCopyKey.INSPECTOR_EMPTY_SUMMARY), copy.emptySummary)
        assertEquals(
            listOf(
                msg(MemoryCopyKey.INSPECTOR_CHECKED_ELFS) to countText(4),
                msg(MemoryCopyKey.INSPECTOR_JUMP_HITS) to countText(1),
                msg(MemoryCopyKey.INSPECTOR_ANON_SLABS) to countText(2),
                msg(MemoryCopyKey.INSPECTOR_JIT_CACHES) to countText(3),
            ),
            copy.metrics.map { it.label to it.value },
        )
        val loading = buildInspectorCopy(MemoryReport.loading())
        assertEquals(msg(MemoryCopyKey.INSPECTOR_ACTION, count(0)), loading.action)
        assertTrue(loading.metrics.all { it.value == countText(0) })
    }

    private fun MemoryIntegrityOverviewCopy.metric(kind: MemoryIntegrityMetricKind): MemoryMetricCopy =
        metrics.single { it.kind == kind }

    private fun MemoryExecRegionKind.expectedKey(): MemoryCopyKey = when (this) {
        MemoryExecRegionKind.CORE_SYSTEM_ELF -> MemoryCopyKey.REGION_CORE_SYSTEM_ELF
        MemoryExecRegionKind.TRAMPOLINE_SLAB -> MemoryCopyKey.REGION_TRAMPOLINE_SLAB
        MemoryExecRegionKind.JIT_CODE_CACHE -> MemoryCopyKey.REGION_JIT_CODE_CACHE
        MemoryExecRegionKind.FD_OR_MEMFD_EXEC -> MemoryCopyKey.REGION_FD_OR_MEMFD_EXEC
    }

    private fun integrityFinding(
        label: String,
        detail: String,
        severity: MemoryFindingSeverity,
        kind: MemoryIntegrityKind?,
    ) = MemoryFinding(
        id = "id-$label",
        section = MemoryFindingSection.INTEGRITY,
        category = kind?.name ?: "UNKNOWN",
        label = label,
        detail = detail,
        severity = severity,
        detailMonospace = true,
        integrityKind = kind,
    )

}
