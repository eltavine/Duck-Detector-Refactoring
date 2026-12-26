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
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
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
