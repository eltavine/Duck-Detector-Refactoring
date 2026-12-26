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

import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon
import org.junit.Assert.assertEquals
import org.junit.Test

class MemoryCardRowIconTest {

    private val mapper = MemoryCardModelMapper()

    @Test
    fun `vDSO and signal findings carry their icons and other findings carry none`() {
        val model = mapper.map(
            MemoryReport.loading().copy(
                stage = MemoryStage.READY,
                findings = listOf(
                    finding(MemoryFindingSection.VDSO, "vDSO base mismatch"),
                    finding(MemoryFindingSection.SIGNAL, "Anonymous signal handler"),
                    finding(MemoryFindingSection.LINKER, "Hidden loader entry"),
                ),
            ),
        )

        assertEquals(
            mapOf(
                "vDSO base mismatch" to MemoryRowIcon.VDSO,
                "Anonymous signal handler" to MemoryRowIcon.SIGNAL_HANDLER,
                "Hidden loader entry" to null,
            ),
            model.loaderRows.associate { it.label to it.icon },
        )
    }

    @Test
    fun `the signal handler method carries the signal icon, loading or ready`() {
        val loading = mapper.map(MemoryReport.loading())
        val ready = mapper.map(
            MemoryReport.loading().copy(
                stage = MemoryStage.READY,
                methods = MemoryMethod.entries.map { method ->
                    MemoryMethodResult(method, "Clean", MemoryMethodOutcome.CLEAN, "detail")
                },
            ),
        )

        listOf(loading, ready).forEach { model ->
            assertEquals(
                listOf(
                    null,
                    null,
                    MemoryRowIcon.CODE_INTEGRITY,
                    MemoryRowIcon.TRAMPOLINE_JUMP,
                    null,
                    null,
                    MemoryRowIcon.SIGNAL_HANDLER,
                    null,
                ),
                model.methodRows.map { it.icon },
            )
            assertEquals(MemoryMethod.entries.map { it.label }, model.methodRows.map { it.label })
        }
    }

    @Test
    fun `integrity overview surfaces alert and four telemetry chips when external view diverges`() {
        val model = mapper.map(
            MemoryReport.loading().copy(
                stage = MemoryStage.READY,
                elfTextCheckedCount = 3,
                externalViewAvailable = true,
                externalViewModified = true,
                elfTextModified = true,
                crossSegmentJump = true,
                crossSegmentJumpCount = 1,
            ),
        )

        assertEquals(true, model.integrityOverview.visible)
        assertEquals(4, model.integrityOverview.metrics.size)
        assertEquals(
            "External process view diverged from backing ELF",
            model.integrityOverview.alert?.title,
        )
    }

    @Test
    fun `integrity overview and scan rows preserve unsupported ABI and unverified ELF coverage`() {
        val model = mapper.map(
            MemoryReport.loading().copy(
                stage = MemoryStage.READY,
                elfTextCheckedCount = 2,
                elfTextUnverifiedCount = 1,
                jumpScanSupported = false,
                jumpScanAvailable = false,
            ),
        )

        val elfChip = model.integrityOverview.metrics.single {
            it.kind == com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind.ELF_TEXT_CRC
        }
        val jumpChip = model.integrityOverview.metrics.single {
            it.kind == com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind.ARM64_JUMP_SCAN
        }
        assertEquals("2 partial", elfChip.value)
        assertEquals(com.eltavine.duckdetector.core.evidence.DetectionSeverity.INFO, elfChip.status.severity)
        assertEquals("Unsupported", jumpChip.value)
        assertEquals(com.eltavine.duckdetector.core.evidence.DetectionSeverity.INFO, jumpChip.status.severity)
        assertEquals(
            "Unsupported ABI",
            model.scanRows.single { it.label == "Cross-segment jumps" }.value,
        )
    }

    @Test
    fun `integrity findings route to integrity overview and danger verdict without affecting hook rows or count`() {
        val report = MemoryReport.loading().copy(
            stage = MemoryStage.READY,
            elfTextCheckedCount = 3,
            externalViewAvailable = true,
            externalViewModified = true,
            elfTextModified = true,
            crossSegmentJump = true,
            crossSegmentJumpCount = 1,
            findings = listOf(
                MemoryFinding(
                    id = "ext",
                    section = MemoryFindingSection.INTEGRITY,
                    category = "ELF_EXTERNAL_VIEW",
                    label = "External process_vm_readv CRC mismatch (libc.so)",
                    detail = "/apex/com.android.runtime/lib64/bionic/libc.so mismatch",
                    severity = MemoryFindingSeverity.CRITICAL,
                    detailMonospace = true,
                    integrityKind = MemoryIntegrityKind.ELF_TEXT_CRC,
                ),
                MemoryFinding(
                    id = "jump",
                    section = MemoryFindingSection.INTEGRITY,
                    category = "INLINE_JUMP",
                    label = "Cross-segment jump to untrusted exec memory",
                    detail = "libc.so+0x1234 (ADRP+ADD+BR) -> 0x7000000000 in [anonymous]",
                    severity = MemoryFindingSeverity.HIGH,
                    detailMonospace = true,
                    integrityKind = MemoryIntegrityKind.CROSS_SEGMENT_JUMP,
                ),
            ),
        )

        val model = mapper.map(report)

        assertEquals(0, report.hookFindingCount)
        assertEquals(2, report.dangerFindingCount)
        assertEquals(
            com.eltavine.duckdetector.core.evidence.DetectionSeverity.DANGER,
            model.status.severity,
        )
        val criticalFact = model.headerFacts.single {
            it.fact == com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact.CRITICAL
        }
        val hooksFact = model.headerFacts.single {
            it.fact == com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact.HOOKS
        }
        assertEquals("2", criticalFact.value)
        assertEquals(com.eltavine.duckdetector.core.evidence.DetectionSeverity.DANGER, criticalFact.status.severity)
        assertEquals("Clean", hooksFact.value)
        assertEquals("Clean", model.hookRows.single().value)
        assertEquals(0, model.hookFindingCount)
        assertEquals(2, model.integrityOverview.findingRows.size)
        assertEquals(
            listOf(MemoryRowIcon.CODE_INTEGRITY, MemoryRowIcon.TRAMPOLINE_JUMP),
            model.integrityOverview.findingRows.map { it.icon },
        )
    }

    @Test
    fun `only hook section findings arm the hook alert count`() {
        val model = mapper.map(
            MemoryReport.loading().copy(
                stage = MemoryStage.READY,
                findings = listOf(
                    finding(MemoryFindingSection.HOOK, "Function entry redirection (libc.so)"),
                    finding(MemoryFindingSection.INTEGRITY, "Cross-segment jump to untrusted exec memory"),
                    finding(MemoryFindingSection.MAPS, "Anonymous executable mapping"),
                    finding(MemoryFindingSection.SIGNAL, "Anonymous signal handler"),
                ),
            ),
        )

        assertEquals(1, model.hookFindingCount)
        assertEquals(
            listOf("Function entry redirection (libc.so)"),
            model.hookRows.map { it.label },
        )
    }

    private fun finding(section: MemoryFindingSection, label: String) = MemoryFinding(
        id = label,
        section = section,
        category = section.name,
        label = label,
        detail = "detail",
        severity = MemoryFindingSeverity.MEDIUM,
        detailMonospace = false,
    )
}
