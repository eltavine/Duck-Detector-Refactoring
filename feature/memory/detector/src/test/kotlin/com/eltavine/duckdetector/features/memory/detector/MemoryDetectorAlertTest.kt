/*
 * Copyright 2026 Duck Apps Contributor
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

import com.eltavine.duckdetector.core.detector.DetectorAlertItem
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.presentation.MemoryCardModelMapper
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryCardModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MemoryDetectorAlertTest {

    @Test
    fun `ready hook findings arm the alert in report order with their evidence`() {
        val report = MemoryReport.loading().copy(
            stage = MemoryStage.READY,
            findings = listOf(
                finding(
                    section = MemoryFindingSection.HOOK,
                    label = "Function entry redirection (libc.so)",
                    detail = "libc.so+0x1000 -> 0x7000000000",
                    severity = MemoryFindingSeverity.HIGH,
                    monospace = true,
                ),
                finding(
                    section = MemoryFindingSection.INTEGRITY,
                    label = "Cross-segment jump to untrusted exec memory",
                ),
                finding(
                    section = MemoryFindingSection.HOOK,
                    label = "GOT/PLT entry points outside its ELF image",
                    detail = "libart.so GOT slot 0x30",
                    severity = MemoryFindingSeverity.MEDIUM,
                ),
            ),
        )

        val alert = MemoryDetector.alert(report)

        assertEquals(2, alert?.count)
        assertEquals(
            listOf(
                DetectorAlertItem(
                    label = "Function entry redirection (libc.so)",
                    detail = "libc.so+0x1000 -> 0x7000000000",
                    detailMonospace = true,
                ),
                DetectorAlertItem(
                    label = "GOT/PLT entry points outside its ELF image",
                    detail = "libart.so GOT slot 0x30",
                    detailMonospace = false,
                ),
            ),
            alert?.items,
        )
    }

    @Test
    fun `non-hook and unfinished reports do not arm the alert`() {
        val nonHookFindings = listOf(
            finding(MemoryFindingSection.INTEGRITY, "Cross-segment jump to untrusted exec memory"),
            finding(MemoryFindingSection.MAPS, "Anonymous executable mapping"),
            finding(MemoryFindingSection.SIGNAL, "Anonymous signal handler"),
            finding(MemoryFindingSection.LINKER, "Deleted executable library"),
        )

        assertNull(
            MemoryDetector.alert(
                MemoryReport.loading().copy(stage = MemoryStage.READY, findings = nonHookFindings),
            ),
        )
        assertNull(
            MemoryDetector.alert(
                MemoryReport.loading().copy(
                    stage = MemoryStage.LOADING,
                    findings = listOf(finding(MemoryFindingSection.HOOK, "Hook during loading")),
                ),
            ),
        )
        assertNull(
            MemoryDetector.alert(
                MemoryReport.loading().copy(
                    stage = MemoryStage.FAILED,
                    findings = listOf(finding(MemoryFindingSection.HOOK, "Hook after failure")),
                ),
            ),
        )
    }

    @Test
    fun `a memory card projection that drops hook evidence arms the alert`() {
        val alert = MemoryDetector.alertFor(
            MemoryReport.loading().copy(stage = MemoryStage.READY, findings = emptyList()),
        ) { report ->
            val model = MemoryCardModelMapper().map(report)
            if (report.findings.any { it.id == MemoryDetector.PROJECTION_PROBE_ID }) {
                model.copy(
                    verdict = "All Clear",
                    summary = "All Clear",
                    hookRows = emptyList(),
                    hookFindingCount = 0,
                )
            } else {
                model
            }
        }

        assertEquals(1, alert?.count)
        assertEquals(
            listOf(
                DetectorAlertItem(
                    label = MemoryDetector.PROJECTION_TAMPER_LABEL,
                    detail = "The Memory card shows different hook evidence than the completed Memory report.",
                ),
            ),
            alert?.items,
        )
    }

    @Test
    fun `a DANGER probe status replaced by ALL_CLEAR arms the alert`() {
        val alert = MemoryDetector.alertFor(
            MemoryReport.loading().copy(stage = MemoryStage.READY, findings = emptyList()),
        ) { report ->
            val model = MemoryCardModelMapper().map(report)
            if (report.findings.any { it.id == MemoryDetector.PROJECTION_PROBE_ID }) {
                model.copy(status = DetectorStatus.allClear())
            } else {
                model
            }
        }

        assertEquals(MemoryDetector.PROJECTION_TAMPER_LABEL, alert?.items?.single()?.label)
    }

    @Test
    fun `raw hook findings stay listed before a projection tamper item`() {
        val rawFinding = finding(
            section = MemoryFindingSection.HOOK,
            label = "Function entry redirection (libc.so)",
            detail = "libc.so+0x1000 -> 0x7000000000",
            severity = MemoryFindingSeverity.HIGH,
            monospace = true,
        )
        val alert = MemoryDetector.alertFor(
            MemoryReport.loading().copy(stage = MemoryStage.READY, findings = listOf(rawFinding)),
        ) { report ->
            val model = MemoryCardModelMapper().map(report)
            if (report.findings.any { it.id == MemoryDetector.PROJECTION_PROBE_ID }) {
                model.copy(hookRows = emptyList(), hookFindingCount = 0)
            } else {
                model
            }
        }

        assertEquals(2, alert?.count)
        assertEquals(
            listOf(
                "Function entry redirection (libc.so)",
                MemoryDetector.PROJECTION_TAMPER_LABEL,
            ),
            alert?.items?.map { it.label },
        )
        assertEquals(rawFinding.detail, alert?.items?.first()?.detail)
    }

    @Test
    fun `unfinished reports arm nothing without projecting a probe`() {
        var projections = 0
        val project: (MemoryReport) -> MemoryCardModel = {
            projections += 1
            throw AssertionError("unfinished report must not be projected")
        }

        assertNull(
            MemoryDetector.alertFor(MemoryReport.loading(), project),
        )
        assertNull(
            MemoryDetector.alertFor(MemoryReport.failed("native probe failed"), project),
        )
        assertEquals(0, projections)
    }

    private fun finding(
        section: MemoryFindingSection,
        label: String,
        detail: String = "detail",
        severity: MemoryFindingSeverity = MemoryFindingSeverity.MEDIUM,
        monospace: Boolean = false,
    ) = MemoryFinding(
        id = label,
        section = section,
        category = section.name,
        label = label,
        detail = detail,
        severity = severity,
        detailMonospace = monospace,
    )
}
