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

package com.eltavine.duckdetector.features.heapresidue.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Guards the relations between budgets; a spool below the parse budget drops parseable evidence. */
class HeapDumpBudgetsTest {
    @Test fun spoolCapacityCoversParseBudget() {
        assertTrue(HeapDumpBudgets.SPOOL_CAPACITY_BYTES >= HeapDumpBudgets.PARSE_BUDGET_BYTES)
    }

    @Test fun directoryBudgetHoldsEveryRetainedSpool() {
        assertEquals(
            HeapDumpBudgets.SPOOL_CAPACITY_BYTES * HeapDumpBudgets.RETAINED_DUMP_COUNT,
            HeapDumpBudgets.DIRECTORY_BUDGET_BYTES,
        )
    }

    @Test fun copiesAcrossChunkBoundaryAtLimit() {
        val bytes = ByteArray(65537) { it.toByte() }
        val output = ByteArrayOutputStream()
        copyHeapSnapshot(bytes.inputStream(), output, bytes.size.toLong())
        assertArrayEquals(bytes, output.toByteArray())
    }

    @Test fun rejectsEmptyAndOversizedSnapshots() {
        for (size in listOf(0, 11)) {
            assertThrows(IllegalStateException::class.java) {
                copyHeapSnapshot(ByteArray(size).inputStream(), ByteArrayOutputStream(), 10)
            }
        }
    }
}
