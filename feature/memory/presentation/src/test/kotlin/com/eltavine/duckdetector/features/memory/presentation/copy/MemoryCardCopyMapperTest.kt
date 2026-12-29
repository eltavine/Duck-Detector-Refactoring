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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodDetail
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodSummary
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.presentation.MemoryCardModelMapper
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryCardCopyMapperTest {
    private val mapper = MemoryCardCopyMapper()

    @Test
    fun `loading maps fixed text to messages and carries no stage raw evidence`() {
        val copy = mapper.map(MemoryReport.loading())

        assertEquals(msg(MemoryCopyKey.TITLE), copy.title)
        assertEquals(msg(MemoryCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(msg(MemoryCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(msg(MemoryCopyKey.SUMMARY_LOADING), copy.summary)
        assertEquals(msg(MemoryCopyKey.SECTION_INTEGRITY), copy.sections.integrity)
        assertEquals(msg(MemoryCopyKey.SECTION_HOOKS), copy.sections.hooks)
        assertEquals(msg(MemoryCopyKey.SECTION_MAPPINGS), copy.sections.mappings)
        assertEquals(msg(MemoryCopyKey.SECTION_LOADER), copy.sections.loader)
        assertEquals(msg(MemoryCopyKey.SECTION_IMPACT), copy.sections.impact)
        assertEquals(msg(MemoryCopyKey.SECTION_METHODS), copy.sections.methods)
        assertEquals(msg(MemoryCopyKey.SECTION_SCAN), copy.sections.scan)
        assertEquals(MemoryHeaderFact.entries, copy.headerFacts.map { it.fact })
        assertTrue(copy.headerFacts.all { it.value == msg(MemoryCopyKey.VALUE_PENDING) })
        assertTrue(copy.headerFacts.all { it.status == DetectorStatus.info(InfoKind.SUPPORT) })
        assertEquals(listOf(msg(MemoryCopyKey.ROW_HOOKS)), copy.hookRows.map { it.label })
        assertEquals(listOf(msg(MemoryCopyKey.ROW_MAPPINGS)), copy.mappingRows.map { it.label })
        assertEquals(listOf(msg(MemoryCopyKey.ROW_LOADER)), copy.loaderRows.map { it.label })
        assertTrue(copy.hookRows.all { it.value == msg(MemoryCopyKey.VALUE_PENDING) })
        assertEquals(msg(MemoryCopyKey.IMPACT_GATHERING), copy.impactItems.single().text)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), copy.impactItems.single().status)
        assertEquals(MemoryMethod.entries.size, copy.methodRows.size)
        assertEquals(6, copy.scanRows.size)
        assertTrue(copy.methodRows.all { it.value == msg(MemoryCopyKey.VALUE_PENDING) })
        assertTrue(copy.scanRows.all { it.value == msg(MemoryCopyKey.VALUE_PENDING) })
        assertFalse(copy.integrity.visible)
        assertTrue(copy.integrity.metrics.isEmpty())
        assertEquals(msg(MemoryCopyKey.INSPECTOR_ACTION, count(0)), copy.inspector.action)
    }

    @Test
    fun `failed keeps the error string literal and uses fixed messages only without one`() {
        val rawError = "native bridge failed: /data/app/%1${'$'}s's libmemory.so — 原始错误"
        val copy = mapper.map(MemoryReport.failed(rawError))

        assertEquals(msg(MemoryCopyKey.SUBTITLE_FAILED), copy.subtitle)
        assertEquals(msg(MemoryCopyKey.VERDICT_FAILED), copy.verdict)
        assertEquals(UiText.Literal(rawError), copy.summary)
        assertEquals(UiText.Literal(rawError), copy.impactItems.single().text)
        assertTrue(copy.headerFacts.all { it.value == msg(MemoryCopyKey.VALUE_ERROR) })
        assertTrue(copy.hookRows.all { it.value == msg(MemoryCopyKey.VALUE_ERROR) })
        assertTrue(copy.methodRows.all { it.value == msg(MemoryCopyKey.VALUE_ERROR) })
        assertTrue(copy.scanRows.all { it.value == msg(MemoryCopyKey.VALUE_ERROR) })
        assertFalse(copy.integrity.visible)

        val fallback = mapper.map(MemoryReport.failed("ignored").copy(errorMessage = null))
        assertEquals(msg(MemoryCopyKey.SUMMARY_FAILED_FALLBACK), fallback.summary)
        assertEquals(msg(MemoryCopyKey.IMPACT_FAILED_FALLBACK), fallback.impactItems.single().text)
    }

    @Test
    fun `ready verdicts and impact follow danger then review then reduced coverage then clean`() {
        val dangerFindings = listOf(
            finding(MemoryFindingSection.HOOK, MemoryFindingSeverity.CRITICAL, "hook critical"),
            finding(MemoryFindingSection.MAPS, MemoryFindingSeverity.HIGH, "maps high"),
            finding(MemoryFindingSection.FD, MemoryFindingSeverity.MEDIUM, "fd review"),
            finding(MemoryFindingSection.SIGNAL, MemoryFindingSeverity.LOW, "signal low"),
        )
        val danger = mapper.map(ready(findings = dangerFindings))
        assertEquals(plural(MemoryCopyKey.VERDICT_DANGER, 2, count(2)), danger.verdict)
        assertEquals(msg(MemoryCopyKey.SUMMARY_DANGER), danger.summary)
        assertEquals(
            listOf(
                msg(MemoryCopyKey.IMPACT_DANGER_DIRECT) to DetectorStatus.danger(),
                msg(MemoryCopyKey.IMPACT_DANGER_SCOPE) to DetectorStatus.warning(),
            ),
            danger.impactItems.map { it.text to it.status },
        )
        assertEquals(
            mapOf(
                MemoryHeaderFact.CRITICAL to (msg(MemoryCopyKey.VALUE_COUNT, count(2)) to DetectorStatus.danger()),
                MemoryHeaderFact.REVIEW to (msg(MemoryCopyKey.VALUE_COUNT, count(1)) to DetectorStatus.warning()),
                MemoryHeaderFact.HOOKS to (msg(MemoryCopyKey.VALUE_COUNT, count(1)) to DetectorStatus.danger()),
                MemoryHeaderFact.RUNTIME to (msg(MemoryCopyKey.VALUE_COUNT, count(3)) to DetectorStatus.danger()),
            ),
            danger.headerFacts.associate { it.fact to (it.value to it.status) },
        )

        val review = mapper.map(
            ready(findings = listOf(finding(MemoryFindingSection.FD, MemoryFindingSeverity.MEDIUM, "fd review"))),
        )
        assertEquals(msg(MemoryCopyKey.VERDICT_REVIEW), review.verdict)
        assertEquals(msg(MemoryCopyKey.SUMMARY_REVIEW), review.summary)
        assertEquals(
            listOf(
                msg(MemoryCopyKey.IMPACT_REVIEW_WEAKER) to DetectorStatus.warning(),
                msg(MemoryCopyKey.IMPACT_REVIEW_HYGIENE) to DetectorStatus.info(InfoKind.SUPPORT),
            ),
            review.impactItems.map { it.text to it.status },
        )

        val reducedByNative = mapper.map(ready(nativeAvailable = false))
        assertEquals(msg(MemoryCopyKey.VERDICT_REDUCED), reducedByNative.verdict)
        assertEquals(msg(MemoryCopyKey.SUMMARY_REDUCED), reducedByNative.summary)
        assertEquals(
            listOf(
                msg(MemoryCopyKey.IMPACT_CLEAN_UNAVAILABLE) to DetectorStatus.info(InfoKind.SUPPORT),
                msg(MemoryCopyKey.IMPACT_CLEAN_SCOPE) to DetectorStatus.info(InfoKind.SUPPORT),
            ),
            reducedByNative.impactItems.map { it.text to it.status },
        )
        val reducedBySupport = mapper.map(
            ready(methods = listOf(method(MemoryMethod.MAPS_SMAPS, summary = MemoryMethodSummary.Clean,
                detailCopy = MemoryMethodDetail.MAPS_SMAPS, outcome = MemoryMethodOutcome.SUPPORT))),
        )
        assertEquals(msg(MemoryCopyKey.VERDICT_REDUCED), reducedBySupport.verdict)
        assertEquals(msg(MemoryCopyKey.SUMMARY_REDUCED), reducedBySupport.summary)

        val clean = mapper.map(ready())
        assertEquals(msg(MemoryCopyKey.VERDICT_CLEAN), clean.verdict)
        assertEquals(msg(MemoryCopyKey.SUMMARY_CLEAN), clean.summary)
        assertTrue(clean.headerFacts.all { it.value == msg(MemoryCopyKey.VALUE_CLEAN) })
        assertTrue(clean.headerFacts.all { it.status == DetectorStatus.allClear() })
        assertEquals(
            listOf(
                msg(MemoryCopyKey.IMPACT_CLEAN_DIRECT) to DetectorStatus.allClear(),
                msg(MemoryCopyKey.IMPACT_CLEAN_SCOPE) to DetectorStatus.info(InfoKind.SUPPORT),
            ),
            clean.impactItems.map { it.text to it.status },
        )
        assertEquals(msg(MemoryCopyKey.VALUE_CLEAN), clean.hookRows.single().value)
        assertEquals(msg(MemoryCopyKey.SLICE_CLEAN_DETAIL), clean.hookRows.single().detail)
        assertEquals(msg(MemoryCopyKey.SUBTITLE_READY, count(MemoryMethod.entries.size)), clean.subtitle)
    }

    @Test
    fun `typed method summaries map exhaustively and raw fallbacks stay literal`() {
        val expected = listOf(
            MemoryMethodSummary.Mismatch to msg(MemoryCopyKey.VALUE_MISMATCH),
            MemoryMethodSummary.Unavailable to msg(MemoryCopyKey.VALUE_UNAVAILABLE),
            MemoryMethodSummary.Clean to msg(MemoryCopyKey.VALUE_CLEAN),
            MemoryMethodSummary.HookLike to msg(MemoryCopyKey.SUMMARY_VALUE_HOOK_LIKE),
            MemoryMethodSummary.JumpEntry to msg(MemoryCopyKey.SUMMARY_VALUE_JUMP_ENTRY),
            MemoryMethodSummary.UnsupportedAbi to msg(MemoryCopyKey.SUMMARY_VALUE_UNSUPPORTED_ABI),
            MemoryMethodSummary.ExternalMismatch to msg(MemoryCopyKey.SUMMARY_VALUE_EXTERNAL_MISMATCH),
            MemoryMethodSummary.CrcMismatch to msg(MemoryCopyKey.SUMMARY_VALUE_CRC_MISMATCH),
            MemoryMethodSummary.CheckedUnverified(7, 2) to
                msg(MemoryCopyKey.SUMMARY_VALUE_CHECKED_UNVERIFIED, count(7), count(2)),
            MemoryMethodSummary.ExternalVerified(9) to
                msg(MemoryCopyKey.SUMMARY_VALUE_EXT_VERIFIED, count(9)),
            MemoryMethodSummary.InProcClean(5) to
                msg(MemoryCopyKey.SUMMARY_VALUE_IN_PROC_CLEAN, count(5)),
            MemoryMethodSummary.Hits(3) to plural(MemoryCopyKey.PLURAL_HITS, 3, count(3)),
            MemoryMethodSummary.Anomaly to msg(MemoryCopyKey.SUMMARY_VALUE_ANOMALY),
            MemoryMethodSummary.Review to msg(MemoryCopyKey.VALUE_REVIEW),
            MemoryMethodSummary.ObservationPartial to msg(MemoryCopyKey.SUMMARY_VALUE_OBSERVATION_PARTIAL),
            MemoryMethodSummary.Suspicious to msg(MemoryCopyKey.SUMMARY_VALUE_SUSPICIOUS),
            MemoryMethodSummary.Observation to msg(MemoryCopyKey.SUMMARY_VALUE_OBSERVATION),
        )
        for ((summary, text) in expected) {
            val rawSummary = "canonical summary %1\$s: $summary"
            val row = mapper.map(
                ready(methods = listOf(method(MemoryMethod.GOT_PLT_RESOLUTION, summary = summary))),
            ).methodRows.single()
            assertEquals("summary $summary", text, row.value)
            assertEquals(msg(MemoryCopyKey.METHOD_GOT_PLT_RESOLUTION), row.label)
            assertEquals(msg(MemoryCopyKey.METHOD_DETAIL_MAPS_SMAPS), row.detail)
            assertFalse(rawSummary.isBlank())
        }

        val rawRow = mapper.map(
            ready(methods = listOf(method(MemoryMethod.ENTRY_PROLOGUE, summary = null, detailCopy = null))),
        ).methodRows.single()
        assertEquals(UiText.Literal(rawSummary), rawRow.value)
        assertEquals(UiText.Literal(rawDetail), rawRow.detail)
    }

    @Test
    fun `every typed method detail and outcome maps to its own message and status`() {
        val detailKeys = mapOf(
            MemoryMethodDetail.GOT_PLT_RESOLUTION to MemoryCopyKey.METHOD_DETAIL_GOT_PLT_RESOLUTION,
            MemoryMethodDetail.ENTRY_PROLOGUE to MemoryCopyKey.METHOD_DETAIL_ENTRY_PROLOGUE,
            MemoryMethodDetail.ELF_TEXT_CRC to MemoryCopyKey.METHOD_DETAIL_ELF_TEXT_CRC,
            MemoryMethodDetail.CROSS_SEGMENT_JUMPS to MemoryCopyKey.METHOD_DETAIL_CROSS_SEGMENT_JUMPS,
            MemoryMethodDetail.MAPS_SMAPS to MemoryCopyKey.METHOD_DETAIL_MAPS_SMAPS,
            MemoryMethodDetail.FD_BACKED_CODE to MemoryCopyKey.METHOD_DETAIL_FD_BACKED_CODE,
            MemoryMethodDetail.SIGNAL_HANDLERS to MemoryCopyKey.METHOD_DETAIL_SIGNAL_HANDLERS,
            MemoryMethodDetail.LOADER_VISIBILITY to MemoryCopyKey.METHOD_DETAIL_LOADER_VISIBILITY,
            MemoryMethodDetail.LOADER_VISIBILITY_NO_VDSO to MemoryCopyKey.METHOD_DETAIL_LOADER_VISIBILITY_NO_VDSO,
            MemoryMethodDetail.JNI_TABLES_UNAVAILABLE to MemoryCopyKey.METHOD_DETAIL_JNI_TABLES_UNAVAILABLE,
        )
        assertEquals(MemoryMethodDetail.entries.toSet(), detailKeys.keys)
        for ((detail, key) in detailKeys) {
            val row = mapper.map(
                ready(methods = listOf(method(MemoryMethod.ELF_TEXT_CRC, detailCopy = detail))),
            ).methodRows.single()
            assertEquals(msg(key), row.detail)
        }

        val statuses = mapOf(
            MemoryMethodOutcome.CLEAN to DetectorStatus.allClear(),
            MemoryMethodOutcome.REVIEW to DetectorStatus.warning(),
            MemoryMethodOutcome.DETECTED to DetectorStatus.danger(),
            MemoryMethodOutcome.SUPPORT to DetectorStatus.info(InfoKind.SUPPORT),
        )
        assertEquals(MemoryMethodOutcome.entries.toSet(), statuses.keys)
        for ((outcome, status) in statuses) {
            val row = mapper.map(
                ready(methods = listOf(method(MemoryMethod.SIGNAL_HANDLERS, outcome = outcome))),
            ).methodRows.single()
            assertEquals(status, row.status)
        }
        val icons = mapper.map(
            ready(methods = MemoryMethod.entries.map { method(it) }),
        ).methodRows.map { it.icon }
        assertEquals(
            listOf(null, null, MemoryRowIcon.CODE_INTEGRITY, MemoryRowIcon.TRAMPOLINE_JUMP,
                null, null, MemoryRowIcon.SIGNAL_HANDLER, null, null),
            icons,
        )
    }

    @Test
    fun `findings route by section and retain raw labels and details as literals`() {
        val rawLabel = "Raw label %1\$s /data/app/lib.so — 标签"
        val rawDetail = "/apex/com.android.runtime/lib64/bionic/libc.so+0x1234 mismatch 'quoted'"
        val specs = listOf(
            Triple(MemoryFindingSection.HOOK, MemoryFindingSeverity.CRITICAL, null),
            Triple(MemoryFindingSection.MAPS, MemoryFindingSeverity.HIGH, null),
            Triple(MemoryFindingSection.FD, MemoryFindingSeverity.MEDIUM, null),
            Triple(MemoryFindingSection.SIGNAL, MemoryFindingSeverity.LOW, null),
            Triple(MemoryFindingSection.VDSO, MemoryFindingSeverity.MEDIUM, null),
            Triple(MemoryFindingSection.LINKER, MemoryFindingSeverity.HIGH, null),
            Triple(MemoryFindingSection.INTEGRITY, MemoryFindingSeverity.LOW, MemoryIntegrityKind.ELF_TEXT_CRC),
            Triple(MemoryFindingSection.INTEGRITY, MemoryFindingSeverity.HIGH, MemoryIntegrityKind.CROSS_SEGMENT_JUMP),
        )
        val findings = specs.mapIndexed { index, (section, severity, kind) ->
            MemoryFinding(
                id = "finding-$index",
                section = section,
                category = "CATEGORY_$index",
                label = "$rawLabel#$index",
                detail = "$rawDetail#$index",
                severity = severity,
                detailMonospace = index % 2 == 0,
                integrityKind = kind,
            )
        }
        val copy = mapper.map(ready(findings = findings))

        assertEquals(listOf(0), copy.hookRows.map { it.label.rawIndex() })
        assertEquals(listOf(1, 2), copy.mappingRows.map { it.label.rawIndex() })
        assertEquals(listOf(3, 4, 5), copy.loaderRows.map { it.label.rawIndex() })
        assertEquals(listOf(6, 7), copy.integrity.findingRows.map { it.label.rawIndex() })
        val allRows = copy.hookRows + copy.mappingRows + copy.loaderRows + copy.integrity.findingRows
        for (row in allRows) {
            val index = row.label.rawIndex()
            val finding = findings[index]
            assertEquals(UiText.Literal(finding.label), row.label)
            assertEquals(UiText.Literal(finding.detail), row.detail)
            assertEquals(finding.detailMonospace, row.detailMonospace)
            val (text, status) = when (finding.severity) {
                MemoryFindingSeverity.CRITICAL -> msg(MemoryCopyKey.VALUE_CRITICAL) to DetectorStatus.danger()
                MemoryFindingSeverity.HIGH -> msg(MemoryCopyKey.VALUE_HIGH) to DetectorStatus.danger()
                MemoryFindingSeverity.MEDIUM -> msg(MemoryCopyKey.VALUE_REVIEW) to DetectorStatus.warning()
                MemoryFindingSeverity.LOW -> msg(MemoryCopyKey.VALUE_LOW) to DetectorStatus.info(InfoKind.SUPPORT)
            }
            assertEquals(text, row.value)
            assertEquals(status, row.status)
        }
        assertEquals(
            mapOf(
                3 to MemoryRowIcon.SIGNAL_HANDLER,
                4 to MemoryRowIcon.VDSO,
                6 to MemoryRowIcon.CODE_INTEGRITY,
                7 to MemoryRowIcon.TRAMPOLINE_JUMP,
            ),
            allRows.filter { it.icon != null }.associate { row ->
                row.label.rawIndex() to row.icon
            },
        )
        assertEquals(
            listOf(MemoryRowIcon.CODE_INTEGRITY, MemoryRowIcon.TRAMPOLINE_JUMP),
            copy.integrity.findingRows.map { it.icon },
        )
    }

    @Test
    fun `card model keeps canonical fields and exposes the same typed copy`() {
        val report = ready(
            findings = listOf(finding(MemoryFindingSection.HOOK, MemoryFindingSeverity.HIGH, "raw label")),
        )
        val model = MemoryCardModelMapper().map(report)
        val copy = mapper.map(report)

        assertEquals(copy, model.copy)
        assertEquals("Memory", model.title)
        assertEquals(1, model.hookRows.size)
        assertEquals("raw label", model.hookRows.single().label)
        assertEquals(4, model.headerFacts.size)
        assertEquals(copy.headerFacts.map { it.fact }, model.headerFacts.map { it.fact })
    }

    private fun UiText.rawIndex(): Int = (this as UiText.Literal).value.substringAfterLast('#').toInt()

    private fun finding(
        section: MemoryFindingSection,
        severity: MemoryFindingSeverity,
        label: String,
    ) = MemoryFinding(
        id = "id-$label",
        section = section,
        category = section.name,
        label = label,
        detail = "raw detail $label",
        severity = severity,
        detailMonospace = false,
    )

    private fun method(
        method: MemoryMethod,
        summary: MemoryMethodSummary? = MemoryMethodSummary.Clean,
        detailCopy: MemoryMethodDetail? = MemoryMethodDetail.MAPS_SMAPS,
        outcome: MemoryMethodOutcome = MemoryMethodOutcome.CLEAN,
    ) = MemoryMethodResult(
        method = method,
        summary = rawSummary,
        outcome = outcome,
        detail = rawDetail,
        summaryCopy = summary,
        detailCopy = detailCopy,
    )

    private fun ready(
        findings: List<MemoryFinding> = emptyList(),
        nativeAvailable: Boolean = true,
        methods: List<MemoryMethodResult> = emptyList(),
    ) = MemoryReport.loading().copy(
        stage = MemoryStage.READY,
        nativeAvailable = nativeAvailable,
        findings = findings,
        methods = methods,
    )

    private fun msg(key: MemoryCopyKey, vararg args: TextArg) = UiText.Message(key, args.toList())

    private fun plural(key: MemoryCopyKey, count: Int, vararg args: TextArg) =
        UiText.Plural(key, count.toLong(), args.toList())

    private fun count(value: Int) = TextArg.Count(value.toLong())

    private companion object {
        const val rawSummary = "canonical summary %1\$s"
        const val rawDetail = "raw detail 'quoted' — 细节"
    }
}
