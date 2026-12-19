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

package com.eltavine.duckdetector.features.zygisk.data.native

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState

class ZygiskNativeBridgeTest {

    private val bridge = ZygiskNativeBridge()

    @Test
    fun `bridge prefix distinguishes a missing or malformed field from a negative`() {
        assertEquals(null, bridge.parse("AVAILABLE=1").zygiskBridge)
        assertEquals(null, bridge.parse("AVAILABLE=1\nZYGISK_BRIDGE=0\nZYGISK_BRIDGE=1").zygiskBridge)
        assertEquals(null, bridge.parse("AVAILABLE=1\nZYGISK_BRIDGE=2").zygiskBridge)
        assertEquals(false, bridge.parse("AVAILABLE=1\nZYGISK_BRIDGE=0").zygiskBridge)
        assertEquals(true, bridge.parse("AVAILABLE=1\nZYGISK_BRIDGE=1").zygiskBridge)
    }

    private fun evaluatedPayload(entries: Int = 10, cleared: Int = 0, gaps: Int = 0, callbacks: Int = 0) = """
        AVAILABLE=1
        ATEXIT_TABLE_STATE=COLLECTED
        ATEXIT_TABLE_ENTRIES=$entries
        ATEXIT_TABLE_NULLS=$cleared
        ATEXIT_TABLE_GAPS=$gaps
        ATEXIT_TABLE_CALLBACKS=$callbacks
        ATEXIT_TABLE_DETAIL=Bounded table
    """.trimIndent()

    @Test
    fun `evaluated coverage requires every count and explanation`() {
        val complete = evaluatedPayload()
        listOf("ENTRIES", "NULLS", "GAPS", "CALLBACKS", "DETAIL").forEach { field ->
            val incomplete = complete.lineSequence().filterNot { it.startsWith("ATEXIT_TABLE_$field=") }.joinToString("\n")
            assertThrows(IllegalArgumentException::class.java) { bridge.parse(incomplete) }
        }
        assertEquals(ZygiskAtexitState.COLLECTED, bridge.parse(complete).atexitTable.state)
    }

    @Test
    fun `contradictory evaluated counts are rejected`() {
        listOf(
            evaluatedPayload(entries = 0),
            evaluatedPayload(cleared = 11),
            evaluatedPayload(cleared = 3, gaps = 2),
            evaluatedPayload(cleared = 5, callbacks = 6),
        ).forEach { payload ->
            assertThrows(IllegalArgumentException::class.java) { bridge.parse(payload) }
        }
    }

    @Test
    fun `dumpability preserves zero without treating missing values as zero`() {
        assertEquals(-1, bridge.parse("AVAILABLE=1").atexitTable.dumpable)
        listOf("0", "1", "2").forEach {
            assertEquals(it.toInt(), bridge.parse("AVAILABLE=1\nATEXIT_TABLE_DUMPABLE=$it").atexitTable.dumpable)
        }
        listOf("-1", "3", "bad").forEach {
            assertEquals(-1, bridge.parse("AVAILABLE=1\nATEXIT_TABLE_DUMPABLE=$it").atexitTable.dumpable)
        }
    }

    @Test
    fun `malformed table counts do not become a zero evidence result`() {
        listOf("-1", "invalid", "999999999999999999999").forEach { count ->
            assertThrows(IllegalArgumentException::class.java) {
                bridge.parse("AVAILABLE=1\nATEXIT_TABLE_ENTRIES=$count")
            }
        }
    }

    @Test
    fun `missing unknown and unavailable table states do not become evaluated`() {
        assertEquals(ZygiskAtexitState.NOT_COLLECTED, bridge.parse("AVAILABLE=1").atexitTable.state)
        assertEquals(ZygiskAtexitState.NOT_COLLECTED, bridge.parse("AVAILABLE=1\nATEXIT_TABLE_STATE=NEW_LAYOUT").atexitTable.state)
        listOf("UNSUPPORTED", "UNAVAILABLE", "PERMISSION_DENIED", "BUSY", "INVALID").forEach { state ->
            val result = bridge.parse("AVAILABLE=1\nATEXIT_TABLE_STATE=$state")
            assertEquals(state, result.atexitTable.state.name)
            assertFalse(result.atexitTable.hasEvidence)
        }
        assertThrows(IllegalArgumentException::class.java) {
            bridge.parse("AVAILABLE=1\nATEXIT_TABLE_STATE=PARTIAL")
        }
    }

    @Test
    fun `table residue preserves counts and escaped failure details`() {
        val table = bridge.parse("""
            AVAILABLE=1
            ATEXIT_TABLE_STATE=PARTIAL
            ATEXIT_TABLE_ENTRIES=456
            ATEXIT_TABLE_NULLS=36
            ATEXIT_TABLE_GAPS=1
            ATEXIT_TABLE_CALLBACKS=2
            ATEXIT_TABLE_DETAIL=Read table\nOne unresolved callback
        """.trimIndent()).atexitTable
        assertEquals(ZygiskAtexitState.PARTIAL, table.state)
        assertEquals(456, table.entries)
        assertEquals(36, table.nullEntries)
        assertEquals(36, table.extractedEntries)
        assertEquals(1, table.anchoredGaps)
        assertEquals(2, table.anonymousCallbacks)
        assertFalse(table.metadataDrift)
        assertTrue(table.hasEvidence)
        assertEquals("Read table\nOne unresolved callback", table.detail)
    }

    @Test
    fun `solist accounting preserves evaluated partial and unavailable states`() {
        val partial = bridge.parse("""
            AVAILABLE=1
            SOLIST_ACCOUNTING_STATE=PARTIAL
            SOLIST_COUNTERS_EVALUATED=1
            SOLIST_ALLOCATOR_EVALUATED=0
            SOLIST_DLPI_ADDS=12
            SOLIST_DLPI_SUBS=0
            SOLIST_OBSERVED_ENTRIES=12
            SOLIST_MATCHED_BLOCKS=0
            SOLIST_UNFILLED_HOLES=0
            SOLIST_RECLAIMED_BLOCKS=0
            SOLIST_ACCOUNTING_REASON=dt_debug_unavailable
        """.trimIndent()).solistAccounting
        assertEquals(ZygiskSolistAccountingState.PARTIAL, partial.state)
        assertTrue(partial.countersEvaluated)
        assertFalse(partial.allocatorEvaluated)
        assertEquals(12L, partial.dlpiAdds)
        assertEquals("dt_debug_unavailable", partial.reason)

        val unavailable = bridge.parse("""
            AVAILABLE=1
            SOLIST_ACCOUNTING_STATE=UNAVAILABLE
            SOLIST_COUNTERS_EVALUATED=0
            SOLIST_ALLOCATOR_EVALUATED=0
            SOLIST_ACCOUNTING_REASON=counters_unavailable
        """.trimIndent()).solistAccounting
        assertEquals(ZygiskSolistAccountingState.UNAVAILABLE, unavailable.state)
        assertFalse(unavailable.countersEvaluated)
        assertEquals("counters_unavailable", unavailable.reason)
    }

    @Test
    fun `atexit metadata drift decodes extracted mismatch and rejects contradictions`() {
        val drifted = bridge.parse("""
            AVAILABLE=1
            ATEXIT_TABLE_STATE=COLLECTED
            ATEXIT_TABLE_ENTRIES=1547
            ATEXIT_TABLE_NULLS=0
            ATEXIT_TABLE_EXTRACTED=4
            ATEXIT_TABLE_GAPS=0
            ATEXIT_TABLE_CALLBACKS=0
            ATEXIT_TABLE_METADATA_DRIFT=1
            ATEXIT_TABLE_DETAIL=Read 1547 exit handlers
        """.trimIndent()).atexitTable
        assertEquals(ZygiskAtexitState.COLLECTED, drifted.state)
        assertEquals(0, drifted.nullEntries)
        assertEquals(4, drifted.extractedEntries)
        assertTrue(drifted.metadataDrift)
        assertTrue(drifted.hasEvidence)

        listOf(
            """
                AVAILABLE=1
                ATEXIT_TABLE_STATE=COLLECTED
                ATEXIT_TABLE_ENTRIES=10
                ATEXIT_TABLE_NULLS=2
                ATEXIT_TABLE_EXTRACTED=2
                ATEXIT_TABLE_GAPS=0
                ATEXIT_TABLE_CALLBACKS=0
                ATEXIT_TABLE_METADATA_DRIFT=1
                ATEXIT_TABLE_DETAIL=Equal counts marked drifted
            """.trimIndent(),
            """
                AVAILABLE=1
                ATEXIT_TABLE_STATE=COLLECTED
                ATEXIT_TABLE_ENTRIES=10
                ATEXIT_TABLE_NULLS=0
                ATEXIT_TABLE_EXTRACTED=3
                ATEXIT_TABLE_GAPS=0
                ATEXIT_TABLE_CALLBACKS=0
                ATEXIT_TABLE_METADATA_DRIFT=0
                ATEXIT_TABLE_DETAIL=Unequal counts marked clean
            """.trimIndent(),
            """
                AVAILABLE=1
                ATEXIT_TABLE_STATE=COLLECTED
                ATEXIT_TABLE_ENTRIES=10
                ATEXIT_TABLE_NULLS=0
                ATEXIT_TABLE_GAPS=0
                ATEXIT_TABLE_CALLBACKS=0
                ATEXIT_TABLE_METADATA_DRIFT=1
                ATEXIT_TABLE_DETAIL=Missing extracted count
            """.trimIndent(),
        ).forEach { invalid ->
            assertThrows(IllegalArgumentException::class.java) { bridge.parse(invalid) }
        }
    }

    @Test
    fun `parse decodes scalar keys and traces`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                HEAP_AVAILABLE=1
                TRACER_PID=42
                STRONG_HITS=1
                HEURISTIC_HITS=2
                LINKER_HOOK_HITS=1
                VMAP_HITS=1
                HEAP_HITS=1
                TRACE=LINKER	DANGER	Linker hook	dlopen resolved outside linker @ 0x1234
                TRACE=HEAP	WARNING	Heap entropy	free-kept heap crossed threshold\nfordblks stayed elevated
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertTrue(snapshot.heapAvailable)
        assertEquals(42, snapshot.tracerPid)
        assertEquals(1, snapshot.strongHitCount)
        assertEquals(2, snapshot.heuristicHitCount)
        assertEquals(2, snapshot.traces.size)
        assertEquals("LINKER", snapshot.traces[0].group)
        assertTrue(snapshot.traces[1].detail.contains('\n'))
    }

    @Test
    fun `parse falls back safely on blank raw data`() {
        val snapshot = bridge.parse("")

        assertFalse(snapshot.available)
        assertFalse(snapshot.heapAvailable)
        assertEquals(0, snapshot.strongHitCount)
        assertTrue(snapshot.traces.isEmpty())
    }

    @Test
    fun `parse decodes NeoZygisk TMP_PATH marker trace`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                STRONG_HITS=1
                TRACE=RUNTIME	DANGER	NeoZygisk environment marker	Environment contains NeoZygisk marker: TMP_PATH=/data/adb/neozygisk.
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertEquals(1, snapshot.strongHitCount)
        assertEquals(1, snapshot.traces.size)
        assertEquals("RUNTIME", snapshot.traces[0].group)
        assertEquals("DANGER", snapshot.traces[0].severity)
        assertEquals("NeoZygisk environment marker", snapshot.traces[0].label)
        assertEquals(
            "Environment contains NeoZygisk marker: TMP_PATH=/data/adb/neozygisk.",
            snapshot.traces[0].detail,
        )
    }

    @Test
    fun `atexit unmapped callbacks decode and reject count overflow`() {
        val parsed = bridge.parse(
            """
                AVAILABLE=1
                ATEXIT_TABLE_STATE=COLLECTED
                ATEXIT_TABLE_ENTRIES=10
                ATEXIT_TABLE_NULLS=2
                ATEXIT_TABLE_EXTRACTED=2
                ATEXIT_TABLE_GAPS=0
                ATEXIT_TABLE_CALLBACKS=1
                ATEXIT_TABLE_UNMAPPED_CALLBACKS=2
                ATEXIT_TABLE_METADATA_DRIFT=0
                ATEXIT_TABLE_DETAIL=Read 10 exit handlers
            """.trimIndent(),
        ).atexitTable
        assertEquals(2, parsed.unmappedCallbacks)
        assertTrue(parsed.hasEvidence)

        val overflow = """
            AVAILABLE=1
            ATEXIT_TABLE_STATE=COLLECTED
            ATEXIT_TABLE_ENTRIES=10
            ATEXIT_TABLE_NULLS=6
            ATEXIT_TABLE_EXTRACTED=6
            ATEXIT_TABLE_GAPS=0
            ATEXIT_TABLE_CALLBACKS=3
            ATEXIT_TABLE_UNMAPPED_CALLBACKS=2
            ATEXIT_TABLE_METADATA_DRIFT=0
            ATEXIT_TABLE_DETAIL=Exceeds live entries
        """.trimIndent()
        assertThrows(IllegalArgumentException::class.java) { bridge.parse(overflow) }
    }

    @Test
    fun `pthread key table preserves counts and rejects missing or contradictory payloads`() {
        val observed = bridge.parse(
            """
                AVAILABLE=1
                PTHREAD_KEY_HITS=2
                PTHREAD_KEY_STATE=COLLECTED
                PTHREAD_KEY_DUMPABLE=0
                PTHREAD_KEY_ACTIVE=4
                PTHREAD_KEY_DELETED=2
                PTHREAD_KEY_STALE_UNMAPPED=1
                PTHREAD_KEY_DANGLING_ACTIVE=0
                PTHREAD_KEY_ANONYMOUS=1
                PTHREAD_KEY_DETAIL=Read Bionic pthread_key table
            """.trimIndent(),
        )
        assertEquals(2, observed.pthreadKeyHitCount)
        assertEquals(com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState.COLLECTED, observed.pthreadKeyTable.state)
        assertEquals(0, observed.pthreadKeyTable.dumpable)
        assertEquals(4, observed.pthreadKeyTable.activeKeys)
        assertEquals(2, observed.pthreadKeyTable.deletedKeys)
        assertEquals(1, observed.pthreadKeyTable.staleUnmappedDestructors)
        assertEquals(0, observed.pthreadKeyTable.danglingActiveDestructors)
        assertEquals(1, observed.pthreadKeyTable.anonymousDestructors)
        assertTrue(observed.pthreadKeyTable.hasEvidence)

        listOf("UNSUPPORTED", "UNAVAILABLE", "PERMISSION_DENIED", "INVALID").forEach { state ->
            val result = bridge.parse("AVAILABLE=1\nPTHREAD_KEY_STATE=$state")
            assertEquals(state, result.pthreadKeyTable.state.name)
            assertFalse(result.pthreadKeyTable.hasEvidence)
        }

        listOf(
            // Missing required count fields for COLLECTED
            "AVAILABLE=1\nPTHREAD_KEY_STATE=COLLECTED\nPTHREAD_KEY_ACTIVE=2",
            // COLLECTED with zero verified active keys
            """
                AVAILABLE=1
                PTHREAD_KEY_STATE=COLLECTED
                PTHREAD_KEY_ACTIVE=0
                PTHREAD_KEY_DELETED=1
                PTHREAD_KEY_STALE_UNMAPPED=1
                PTHREAD_KEY_DANGLING_ACTIVE=0
                PTHREAD_KEY_ANONYMOUS=0
                PTHREAD_KEY_DETAIL=No active keys
            """.trimIndent(),
            // Stale unmapped exceeds deleted count
            """
                AVAILABLE=1
                PTHREAD_KEY_STATE=COLLECTED
                PTHREAD_KEY_ACTIVE=3
                PTHREAD_KEY_DELETED=1
                PTHREAD_KEY_STALE_UNMAPPED=2
                PTHREAD_KEY_DANGLING_ACTIVE=0
                PTHREAD_KEY_ANONYMOUS=0
                PTHREAD_KEY_DETAIL=Overflow stale
            """.trimIndent(),
            // Total slots exceeds Bionic 130-slot bound
            """
                AVAILABLE=1
                PTHREAD_KEY_STATE=COLLECTED
                PTHREAD_KEY_ACTIVE=100
                PTHREAD_KEY_DELETED=31
                PTHREAD_KEY_STALE_UNMAPPED=0
                PTHREAD_KEY_DANGLING_ACTIVE=0
                PTHREAD_KEY_ANONYMOUS=0
                PTHREAD_KEY_DETAIL=Exceeds 130 slots
            """.trimIndent(),
        ).forEach { invalid ->
            assertThrows(IllegalArgumentException::class.java) { bridge.parse(invalid) }
        }
    }
}
