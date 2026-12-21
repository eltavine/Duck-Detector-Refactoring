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

package com.eltavine.duckdetector.features.lsposed.data.native

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedNativeBridgeTest {

    private val bridge = LSPosedNativeBridge()

    @Test
    fun artSnapshotMergesWithoutLosingEarlyHeapOrMaps() {
        val heap = bridge.parse("AVAILABLE=1\nHEAP_AVAILABLE=1\nEARLY_HEAP_CAPTURED=1")
        val maps = bridge.parse("AVAILABLE=1\nMAPS_AVAILABLE=1\nMAPS_HITS=2")
        val art = bridge.parse(
            "AVAILABLE=1\nART_CLASSLOADER_AVAILABLE=1\nART_CLASSLOADER_COUNT=24\nART_CLASSLOADER_HITS=1"
        )
        val merged = bridge.mergeSnapshots(heap, maps, art)
        assertTrue(merged.earlyHeap.captured)
        assertTrue(merged.mapsAvailable)
        assertEquals(2, merged.mapsHitCount)
        assertTrue(merged.artClassLoaderAvailable)
        assertEquals(24, merged.artClassLoaderCount)
        assertEquals(1, merged.artClassLoaderHitCount)
    }

    @Test
    fun artResultRemainsAvailableWhenOtherNativeCollectorsCannotRead() {
        val art = bridge.parse("AVAILABLE=1\nART_CLASSLOADER_AVAILABLE=1\nART_CLASSLOADER_COUNT=3")
        val merged = bridge.mergeSnapshots(LSPosedNativeSnapshot(), LSPosedNativeSnapshot(), art)
        assertTrue(merged.available)
        assertTrue(merged.artClassLoaderAvailable)
        assertEquals(3, merged.artClassLoaderCount)
        assertFalse(merged.heapAvailable)
        assertFalse(merged.mapsAvailable)
    }

    @Test
    fun unsupportedArtSnapshotDoesNotBecomeClean() {
        val heap = bridge.parse("AVAILABLE=1\nEARLY_HEAP_CAPTURED=1")
        val maps = bridge.parse("AVAILABLE=1\nMAPS_AVAILABLE=1")
        val art = bridge.parse("AVAILABLE=1\nART_CLASSLOADER_AVAILABLE=0")
        val merged = bridge.mergeSnapshots(heap, maps, art)
        assertFalse(merged.artClassLoaderAvailable)
        assertEquals(0, merged.artClassLoaderCount)
    }

    @Test
    fun `parse decodes snapshot entries and traces`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                MAPS_AVAILABLE=1
                HEAP_AVAILABLE=1
                MAPS_HITS=2
                MAPS_SCANNED=412
                HEAP_HITS=1
                HEAP_SCANNED=4
                HEAP_PHASE=runtime-scan
                EARLY_HEAP_CAPTURED=1
                EARLY_HEAP_AVAILABLE=1
                EARLY_HEAP_HITS=1
                EARLY_HEAP_SCANNED=3
                EARLY_HEAP_MATCH=lsposed	org.lsposed.manager	[anon:dalvik-zygote space]	early-native-activity	tail	56	0
                TRACE=MAPS	DANGER	LSPosed runtime mapping	/system/framework/lsposed.dex
                TRACE=HEAP	DANGER	Heap residual	Keyword sample matched in [anon:dalvik-main space]; keyword=org.lsposed; identifier=org.lsposed.example_zygote; sample=head; region_offset=1234; context=startup-argument-like; phase=runtime-scan
                HEAP_MATCH=1	org.lsposed	org.lsposed.example_zygote	[anon:dalvik-main space]	runtime-scan	head	1234	1
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertTrue(snapshot.mapsAvailable)
        assertTrue(snapshot.heapAvailable)
        assertEquals(2, snapshot.mapsHitCount)
        assertEquals(4, snapshot.heapScannedRegions)
        assertEquals("runtime-scan", snapshot.heapPhase)
        assertTrue(snapshot.earlyHeap.captured)
        assertTrue(snapshot.earlyHeap.available)
        assertEquals(1, snapshot.earlyHeap.hitCount)
        assertEquals(3, snapshot.earlyHeap.scannedRegions)
        assertEquals(1, snapshot.earlyHeap.matches.size)
        assertEquals("early-native-activity", snapshot.earlyHeap.phase)
        assertEquals("runtime-scan", snapshot.runtimeHeap.phase)
        assertEquals("org.lsposed.manager", snapshot.earlyHeap.matches.single().identifier)
        assertEquals("early-native-activity", snapshot.earlyHeap.matches.single().phase)
        assertEquals(2, snapshot.traces.size)
        assertEquals("HEAP", snapshot.traces.last().group)
        assertEquals(null, snapshot.traces.first().heapEvidence)
        val heap = snapshot.traces.last().heapEvidence!!
        assertEquals("org.lsposed", heap.keyword)
        assertEquals("org.lsposed.example_zygote", heap.identifier)
        assertEquals("[anon:dalvik-main space]", heap.region)
        assertEquals("runtime-scan", heap.phase)
        assertEquals("head", heap.sample)
        assertEquals(1234L, heap.regionOffset)
        assertTrue(heap.startupArgumentLike)
        assertTrue(snapshot.traces.last().detail.contains("identifier=org.lsposed.example_zygote"))
        assertTrue(snapshot.traces.last().detail.contains("context=startup-argument-like"))
        assertTrue(snapshot.traces.last().detail.contains("phase=runtime-scan"))
        assertEquals(1, snapshot.runtimeHeap.matches.size)
        assertEquals(heap, snapshot.runtimeHeap.matches.single())
    }

    @Test
    fun `parse falls back safely on blank raw data`() {
        val snapshot = bridge.parse("")

        assertFalse(snapshot.available)
        assertFalse(snapshot.mapsAvailable)
        assertFalse(snapshot.heapAvailable)
        assertFalse(snapshot.earlyHeap.captured)
        assertFalse(snapshot.runtimeHeap.captured)
        assertTrue(snapshot.traces.isEmpty())
        assertEquals(0, snapshot.mapsHitCount)
    }

    @Test
    fun `structured evidence does not parse display text or require it on legacy traces`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                TRACE=HEAP	DANGER	Heap residual	keyword=edxposed; do not parse this text
                HEAP_MATCH=0	lsposed		[anon:dalvik-main space]	runtime-fallback	tail	42	0
                TRACE=HEAP	DANGER	Heap residual	legacy trace without fields
            """.trimIndent(),
        )
        val typed = snapshot.traces.first().heapEvidence!!
        assertEquals("lsposed", typed.keyword)
        assertEquals(null, typed.identifier)
        assertEquals("runtime-fallback", typed.phase)
        assertEquals(42L, typed.regionOffset)
        assertFalse(typed.startupArgumentLike)
        assertEquals(null, typed.surroundingToken)
        assertEquals(null, snapshot.traces.last().heapEvidence)
    }

    @Test
    fun `native heap evidence retains bounded diagnostic token`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                EARLY_HEAP_CAPTURED=1
                EARLY_HEAP_MATCH=lsposed		[anon:dalvik-main space]	early-native-activity	resident	18187127	0	io.github.lsposed.disableflagsecure
                TRACE=HEAP	WARNING	Heap residual	Diagnostic
                HEAP_MATCH=0	lsposed		[anon:dalvik-main space]	runtime-scan	resident	18187127	0	io.github.lsposed.disableflagsecure
            """.trimIndent().replace("\\t", "\t"),
        )
        assertEquals("io.github.lsposed.disableflagsecure", snapshot.earlyHeap.matches.single().surroundingToken)
        assertEquals("io.github.lsposed.disableflagsecure", snapshot.traces.single().heapEvidence?.surroundingToken)
    }

    @Test
    fun `malformed or misattributed metadata cannot alter traces`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                HEAP_MATCH=0	lsposed		region	early-native-activity	head	4	1
                TRACE=MAPS	DANGER	LSPosed runtime mapping	maps detail
                TRACE=HEAP	DANGER	Heap residual	heap detail
                HEAP_MATCH=1	lsposed		region	early-native-activity	head	-1	1
                HEAP_MATCH=999	lsposed		region	early-native-activity	head	4	1
            """.trimIndent(),
        )
        assertEquals(2, snapshot.traces.size)
        assertTrue(snapshot.traces.all { it.heapEvidence == null })
    }

    @Test
    fun `early unavailable is distinct from runtime success and from missing startup capture`() {
        val raw = """
            AVAILABLE=1
            HEAP_AVAILABLE=1
            HEAP_HITS=1
            HEAP_SCANNED=5
            EARLY_HEAP_CAPTURED=1
            EARLY_HEAP_AVAILABLE=0
            EARLY_HEAP_HITS=0
            EARLY_HEAP_SCANNED=0
            TRACE=HEAP	DANGER	Heap residual	runtime finding
            HEAP_MATCH=0	lsposed		[anon:dalvik-main space]	runtime-scan	head	24	0
        """.trimIndent()
        val recovered = bridge.parse(raw)
        assertTrue(recovered.earlyHeap.captured)
        assertFalse(recovered.earlyHeap.available)
        assertTrue(recovered.runtimeHeap.available)
        assertEquals(1, recovered.runtimeHeap.hitCount)
        assertEquals("lsposed", recovered.runtimeHeap.matches.single().keyword)
        val absent = bridge.parse(raw.replace("EARLY_HEAP_CAPTURED=1", "EARLY_HEAP_CAPTURED=0"))
        assertFalse(absent.earlyHeap.captured)
        assertTrue(absent.earlyHeap.matches.isEmpty())
        assertEquals(1, absent.runtimeHeap.hitCount)
    }

    @Test
    fun `early findings do not become runtime traces`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                HEAP_AVAILABLE=1
                HEAP_HITS=0
                HEAP_SCANNED=4
                EARLY_HEAP_CAPTURED=1
                EARLY_HEAP_AVAILABLE=1
                EARLY_HEAP_HITS=1
                EARLY_HEAP_SCANNED=2
                EARLY_HEAP_MATCH=lsposed	org.lsposed.manager	[anon:dalvik-main space]	early-native-activity	head	8	0
            """.trimIndent(),
        )
        assertTrue(snapshot.traces.isEmpty())
        assertEquals(0, snapshot.runtimeHeap.hitCount)
        assertEquals(1, snapshot.earlyHeap.hitCount)
        assertEquals("lsposed", snapshot.earlyHeap.matches.single().keyword)
    }

    @Test
    fun `split JNI snapshots keep early runtime and maps observations independently`() {
        val heap = bridge.parse(
            """
                AVAILABLE=1
                HEAP_AVAILABLE=1
                HEAP_HITS=1
                HEAP_SCANNED=4
                HEAP_PHASE=runtime-scan
                EARLY_HEAP_CAPTURED=1
                EARLY_HEAP_AVAILABLE=1
                EARLY_HEAP_HITS=1
                EARLY_HEAP_SCANNED=2
                EARLY_HEAP_MATCH=org.lsposed	org.lsposed.manager	[anon:dalvik-main space]	early-native-activity	head	12	0
                TRACE=HEAP	DANGER	Heap residual	runtime heap
                HEAP_MATCH=0	lsposed		[anon:dalvik-zygote space]	runtime-scan	tail	24	0
            """.trimIndent(),
        )
        val maps = bridge.parse(
            """
                AVAILABLE=1
                MAPS_AVAILABLE=1
                MAPS_HITS=1
                MAPS_SCANNED=244
                TRACE=MAPS	DANGER	LSPosed runtime mapping	/system/framework/lsposed.dex
            """.trimIndent(),
        )
        val merged = bridge.mergeSnapshots(heap, maps)
        assertTrue(merged.available)
        assertTrue(merged.heapAvailable)
        assertTrue(merged.mapsAvailable)
        assertEquals(1, merged.mapsHitCount)
        assertEquals(1, merged.heapHitCount)
        assertEquals(1, merged.earlyHeap.hitCount)
        assertEquals(2, merged.traces.size)
        assertEquals("MAPS", merged.traces.first().group)
        assertEquals("HEAP", merged.traces.last().group)
        assertEquals("lsposed", merged.runtimeHeap.matches.single().keyword)
        assertEquals("org.lsposed.manager", merged.earlyHeap.matches.single().identifier)
    }

    @Test
    fun `maps failure cannot erase already sampled runtime heap`() {
        val heap = bridge.parse(
            """
                AVAILABLE=1
                HEAP_AVAILABLE=1
                HEAP_HITS=1
                HEAP_SCANNED=3
                TRACE=HEAP	DANGER	Heap residual	runtime finding
            """.trimIndent(),
        )
        val merged = bridge.mergeSnapshots(heap, LSPosedNativeSnapshot())
        assertTrue(merged.available)
        assertTrue(merged.heapAvailable)
        assertFalse(merged.mapsAvailable)
        assertEquals(1, merged.heapHitCount)
        assertEquals(1, merged.traces.size)
    }

    @Test
    fun `successful maps never masks a failed heap collection`() {
        val maps = bridge.parse(
            """
                AVAILABLE=1
                MAPS_AVAILABLE=1
                MAPS_HITS=1
                TRACE=MAPS	DANGER	LSPosed runtime mapping	/system/framework/lsposed.dex
            """.trimIndent(),
        )
        val merged = bridge.mergeSnapshots(LSPosedNativeSnapshot(), maps)
        assertTrue(merged.available)
        assertTrue(merged.mapsAvailable)
        assertFalse(merged.heapAvailable)
        assertFalse(merged.runtimeHeap.captured)
        assertTrue(merged.runtimeHeap.matches.isEmpty())
    }

    @Test
    fun `resident coverage and budget exhaustion remain separate for each heap phase`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                HEAP_AVAILABLE=1
                HEAP_SCANNED=2
                HEAP_MAPPED_BYTES=805306368
                HEAP_RESIDENT_BYTES=50331648
                HEAP_READ_BYTES=33554432
                HEAP_BUDGET_EXHAUSTED=1
                HEAP_COVERAGE_COMPLETE=0
                EARLY_HEAP_CAPTURED=1
                EARLY_HEAP_AVAILABLE=1
                EARLY_HEAP_SCANNED=2
                EARLY_HEAP_MAPPED_BYTES=805306368
                EARLY_HEAP_RESIDENT_BYTES=20971520
                EARLY_HEAP_READ_BYTES=20971520
                EARLY_HEAP_BUDGET_EXHAUSTED=0
                EARLY_HEAP_COVERAGE_COMPLETE=1
            """.trimIndent(),
        )
        assertTrue(snapshot.runtimeHeap.coverageKnown)
        assertTrue(snapshot.earlyHeap.coverageKnown)
        assertEquals(50331648L, snapshot.runtimeHeap.residentBytes)
        assertEquals(33554432L, snapshot.runtimeHeap.readBytes)
        assertTrue(snapshot.runtimeHeap.budgetExhausted)
        assertFalse(snapshot.runtimeHeap.coverageComplete)
        assertEquals(20971520L, snapshot.earlyHeap.readBytes)
        assertTrue(snapshot.earlyHeap.coverageComplete)
        assertFalse(snapshot.earlyHeap.budgetExhausted)
        val merged = bridge.mergeSnapshots(snapshot, bridge.parse("AVAILABLE=1\nMAPS_AVAILABLE=1"))
        assertEquals(snapshot.runtimeHeap.readBytes, merged.runtimeHeap.readBytes)
        assertEquals(snapshot.earlyHeap.residentBytes, merged.earlyHeap.residentBytes)
        assertFalse(merged.runtimeHeap.coverageComplete)
    }
}
