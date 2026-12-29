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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.NOT_AVAILABLE
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.count
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.countText
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.finding
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.msg
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyFixtures.ready
import org.junit.Assert.assertEquals
import org.junit.Test

class MemoryScanCopyMapperTest {

    @Test
    fun `scan rows map counts ELF coverage jump states and native availability`() {
        val clean = scanRows(ready())
        assertEquals(
            listOf(countText(0), countText(0), countText(0), countText(0), countText(0), msg(MemoryCopyKey.VALUE_LOADED)),
            clean.map { it.value },
        )
        assertEquals(
            listOf(DetectorStatus.allClear(), DetectorStatus.allClear(), DetectorStatus.allClear(),
                DetectorStatus.info(InfoKind.SUPPORT), DetectorStatus.allClear(), DetectorStatus.allClear()),
            clean.map { it.status },
        )
        assertEquals(
            listOf(
                MemoryCopyKey.SCAN_DANGER_FINDINGS, MemoryCopyKey.SCAN_REVIEW_FINDINGS,
                MemoryCopyKey.SCAN_MODIFIED_FUNCTIONS, MemoryCopyKey.SCAN_ELF_TEXT_SEGMENTS,
                MemoryCopyKey.METHOD_CROSS_SEGMENT_JUMPS, MemoryCopyKey.SCAN_NATIVE_LIBRARY,
            ).map { msg(it) },
            clean.map { it.label },
        )

        val unavailable = scanRows(ready(nativeAvailable = false))
        assertEquals(
            listOf(NOT_AVAILABLE, NOT_AVAILABLE, NOT_AVAILABLE, NOT_AVAILABLE, NOT_AVAILABLE,
                msg(MemoryCopyKey.VALUE_UNAVAILABLE)),
            unavailable.map { it.value },
        )
        assertEquals(DetectorStatus.info(InfoKind.ERROR), unavailable.last().status)

        val unverified = scanRows(ready(elfTextCheckedCount = 7, elfTextUnverifiedCount = 2))
        assertEquals(msg(MemoryCopyKey.SCAN_ELF_TEXT_UNVERIFIED, count(7), count(2)), unverified[3].value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unverified[3].status)

        val processVm = scanRows(ready(elfTextCheckedCount = 7, externalViewAvailable = true))
        assertEquals(msg(MemoryCopyKey.SCAN_ELF_TEXT_PROCESS_VM, count(7)), processVm[3].value)
        assertEquals(DetectorStatus.allClear(), processVm[3].status)

        val inProc = scanRows(ready(elfTextCheckedCount = 7))
        assertEquals(msg(MemoryCopyKey.SCAN_ELF_TEXT_IN_PROC, count(7)), inProc[3].value)
        assertEquals(DetectorStatus.allClear(), inProc[3].status)

        val tampered = scanRows(ready(elfTextCheckedCount = 7, externalViewAvailable = true, externalViewModified = true))
        assertEquals(msg(MemoryCopyKey.SCAN_ELF_TEXT_PROCESS_VM, count(7)), tampered[3].value)
        assertEquals(DetectorStatus.danger(), tampered[3].status)

        val unsupported = scanRows(ready(jumpScanSupported = false))
        assertEquals(msg(MemoryCopyKey.SUMMARY_VALUE_UNSUPPORTED_ABI), unsupported[4].value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unsupported[4].status)
        val jumpUnavailable = scanRows(ready(jumpScanAvailable = false))
        assertEquals(msg(MemoryCopyKey.VALUE_UNAVAILABLE), jumpUnavailable[4].value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), jumpUnavailable[4].status)

        val hits = scanRows(ready(crossSegmentJump = true, crossSegmentJumpCount = 3, modifiedFunctionCount = 2,
            findings = listOf(finding(MemoryFindingSeverity.CRITICAL), finding(MemoryFindingSeverity.MEDIUM))))
        assertEquals(countText(1), hits[0].value)
        assertEquals(DetectorStatus.danger(), hits[0].status)
        assertEquals(countText(1), hits[1].value)
        assertEquals(DetectorStatus.warning(), hits[1].status)
        assertEquals(countText(2), hits[2].value)
        assertEquals(DetectorStatus.warning(), hits[2].status)
        assertEquals(countText(3), hits[4].value)
        assertEquals(DetectorStatus.danger(), hits[4].status)
    }

    private fun scanRows(report: MemoryReport): List<MemoryRowCopy> = MemoryMethodCopyMapper.mapScanRows(report)
}
