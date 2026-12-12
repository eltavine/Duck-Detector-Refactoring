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

package com.eltavine.duckdetector.features.memory.data.repository

import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Test

class MemoryIntegrityMethodsTest {

    private val repository = MemoryRepository()

    @Test
    fun `elf text crc method distinguishes external verification, in-process clean, and mismatch`() {
        val extClean = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                elfTextCheckedCount = 3,
                externalViewAvailable = true,
            ),
        ).single { it.method == MemoryMethod.ELF_TEXT_CRC }
        assertEquals("3 ext-verified", extClean.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, extClean.outcome)

        val inProcClean = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                elfTextCheckedCount = 3,
                externalViewAvailable = false,
            ),
        ).single { it.method == MemoryMethod.ELF_TEXT_CRC }
        assertEquals("3 in-proc clean", inProcClean.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, inProcClean.outcome)

        val extMismatch = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                elfTextCheckedCount = 3,
                externalViewAvailable = true,
                externalViewModified = true,
                elfTextModified = true,
            ),
        ).single { it.method == MemoryMethod.ELF_TEXT_CRC }
        assertEquals("External mismatch", extMismatch.summary)
        assertEquals(MemoryMethodOutcome.DETECTED, extMismatch.outcome)
        val partial = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                elfTextCheckedCount = 2,
                elfTextUnverifiedCount = 1,
                externalViewAvailable = false,
            ),
        ).single { it.method == MemoryMethod.ELF_TEXT_CRC }
        assertEquals("2 checked · 1 unverified", partial.summary)
        assertEquals(MemoryMethodOutcome.SUPPORT, partial.outcome)

        val noneChecked = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                elfTextCheckedCount = 0,
                elfTextUnverifiedCount = 3,
            ),
        ).single { it.method == MemoryMethod.ELF_TEXT_CRC }
        assertEquals("Unavailable", noneChecked.summary)
        assertEquals(MemoryMethodOutcome.SUPPORT, noneChecked.outcome)
    }

    @Test
    fun `cross segment jumps method distinguishes unsupported ABI, unavailable reader, clean, and detected`() {
        val unsupported = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                jumpScanSupported = false,
                jumpScanAvailable = false,
            ),
        ).single { it.method == MemoryMethod.CROSS_SEGMENT_JUMPS }
        assertEquals("Unsupported ABI", unsupported.summary)
        assertEquals(MemoryMethodOutcome.SUPPORT, unsupported.outcome)

        val unavailable = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                jumpScanSupported = true,
                jumpScanAvailable = false,
            ),
        ).single { it.method == MemoryMethod.CROSS_SEGMENT_JUMPS }
        assertEquals("Unavailable", unavailable.summary)
        assertEquals(MemoryMethodOutcome.SUPPORT, unavailable.outcome)

        val clean = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                jumpScanSupported = true,
                jumpScanAvailable = true,
            ),
        ).single { it.method == MemoryMethod.CROSS_SEGMENT_JUMPS }
        assertEquals("Clean", clean.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, clean.outcome)

        val detected = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                jumpScanSupported = true,
                jumpScanAvailable = true,
                crossSegmentJump = true,
                crossSegmentJumpCount = 2,
            ),
        ).single { it.method == MemoryMethod.CROSS_SEGMENT_JUMPS }
        assertEquals("2 hit(s)", detected.summary)
        assertEquals(MemoryMethodOutcome.DETECTED, detected.outcome)
    }

    @Test
    fun `code integrity and jump scan hits leave GOT PLT and entry prologue clean`() {
        val methods = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                hookChecksRan = true,
                entryChecksSupported = true,
                elfTextCheckedCount = 3,
                externalViewAvailable = true,
                externalViewModified = true,
                elfTextModified = true,
                jumpScanSupported = true,
                jumpScanAvailable = true,
                crossSegmentJump = true,
                crossSegmentJumpCount = 2,
            ),
        )

        val gotPlt = methods.single { it.method == MemoryMethod.GOT_PLT_RESOLUTION }
        val entry = methods.single { it.method == MemoryMethod.ENTRY_PROLOGUE }
        val elfCrc = methods.single { it.method == MemoryMethod.ELF_TEXT_CRC }
        val jumpScan = methods.single { it.method == MemoryMethod.CROSS_SEGMENT_JUMPS }

        assertEquals(MemoryMethodOutcome.CLEAN, gotPlt.outcome)
        assertEquals("Clean", gotPlt.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, entry.outcome)
        assertEquals("Clean", entry.summary)
        assertEquals(MemoryMethodOutcome.DETECTED, elfCrc.outcome)
        assertEquals(MemoryMethodOutcome.DETECTED, jumpScan.outcome)
    }
}
