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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import com.eltavine.duckdetector.core.native.NativePayloadContractViolation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxIsolatedProbeSnapshotTest {

    private val complete = SelinuxIsolatedProbeSnapshot(
        available = true,
        state = SelinuxIsolatedProbeState.COMPLETE,
        uid = 1099123,
        context = "u:r:isolated_app:s0:c512,c768",
        tracerPid = 0,
        dataDir = "/data/user/10/com.eltavine.duckdetector",
        statRet = 0,
        statErrno = 0,
        enforceState = SelinuxIsolatedEnforceState.NONZERO,
        enforceValue = 1,
    )

    @Test
    fun `encode and parse round trip preserves raw fields`() {
        val raw = SelinuxIsolatedProbePayloadCodec.encode(complete)
        val parsed = SelinuxIsolatedProbeSnapshot.parse(raw)
        assertEquals(complete, parsed)
    }

    @Test
    fun `escaped reason and newline in path survive the round trip`() {
        val snapshot = SelinuxIsolatedProbeSnapshot(
            state = SelinuxIsolatedProbeState.UNAVAILABLE,
            reason = "line one\nline two\twith tab",
        )
        val parsed = SelinuxIsolatedProbeSnapshot.parse(SelinuxIsolatedProbePayloadCodec.encode(snapshot))
        assertEquals("line one\nline two\twith tab", parsed.reason)
        assertEquals(SelinuxIsolatedProbeState.UNAVAILABLE, parsed.state)
    }

    @Test
    fun `blank payload is an unavailable snapshot`() {
        val parsed = SelinuxIsolatedProbeSnapshot.parse("")
        assertEquals(SelinuxIsolatedProbeState.UNAVAILABLE, parsed.state)
        assertEquals(false, parsed.available)
        assertNull(parsed.enforceValue)
    }

    @Test
    fun `missing required key is rejected`() {
        val raw = SelinuxIsolatedProbePayloadCodec.encode(complete)
            .lines()
            .filterNot { it.startsWith("STAT_ERRNO=") }
            .joinToString("\n")
        val error = assertThrows(NativePayloadContractViolation::class.java) {
            SelinuxIsolatedProbeSnapshot.parse(raw)
        }
        assertTrue(error.message.orEmpty().contains("STAT_ERRNO"))
    }

    @Test
    fun `response validation rejects a non isolated uid`() {
        val raw = SelinuxIsolatedProbePayloadCodec.encode(complete.copy(uid = 10123))
        val parsed = parseIsolatedProbeResponse(raw)
        assertEquals(false, parsed.available)
        assertEquals(SelinuxIsolatedProbeState.UNAVAILABLE, parsed.state)
        assertTrue(parsed.reason.orEmpty().contains("Isolated UID check failed"))
    }

    @Test
    fun `response validation accepts an isolated uid`() {
        val raw = SelinuxIsolatedProbePayloadCodec.encode(complete)
        assertEquals(complete, parseIsolatedProbeResponse(raw))
    }
}
