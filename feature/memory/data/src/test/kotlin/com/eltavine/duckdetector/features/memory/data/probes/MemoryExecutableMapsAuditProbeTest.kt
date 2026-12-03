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

package com.eltavine.duckdetector.features.memory.data.probes

import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryExecutableMapsAuditProbeTest {

    private val probe = MemoryExecutableMapsAuditProbe()

    @Test
    fun `classifies core ELFs, sub-256 KiB trampoline slabs, JIT caches, and memfd code`() {
        val maps = listOf(
            "7a00000000-7a00090000 r-xp 00040000 fe:01 101 /apex/com.android.runtime/lib64/bionic/libc.so",
            "7a01000000-7a01500000 r-xp 00100000 fe:02 202 /apex/com.android.art/lib64/libart.so",
            "7b00000000-7b00004000 r-xp 00000000 00:00 0",
            "7c00000000-7c02000000 r-xp 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
            "7d00000000-7d00010000 r-xp 00000000 00:05 999 /memfd:lsplant (deleted)",
        )
        val status = listOf("Name:\tapp_process64", "TracerPid:\t4321")

        val audit = probe.evaluate(maps, status)

        assertTrue(audit.available)
        assertFalse(audit.aotEngineDetected)
        assertEquals(2, audit.monitoredCoreElfCount)
        assertEquals(1, audit.smallAnonExecSlabCount)
        assertEquals(1, audit.jitCodeCacheCount)
        assertEquals(1, audit.memfdOrAshmemExecCount)
        assertEquals(4321, audit.tracerPid)
        assertTrue(audit.entries.any { it.kind == MemoryExecRegionKind.TRAMPOLINE_SLAB })
        assertTrue(audit.entries.any { it.kind == MemoryExecRegionKind.FD_OR_MEMFD_EXEC })
    }

    @Test
    fun `detects Flutter AOT runtime libraries when present`() {
        val maps = listOf(
            "7e00000000-7e00800000 r-xp 00000000 fe:05 555 /data/app/example/lib/arm64/libflutter.so",
            "7f00000000-7f00008000 r-xp 00000000 00:00 0",
        )

        val audit = probe.evaluate(maps)

        assertTrue(audit.aotEngineDetected)
        assertEquals(1, audit.smallAnonExecSlabCount)
    }
}
