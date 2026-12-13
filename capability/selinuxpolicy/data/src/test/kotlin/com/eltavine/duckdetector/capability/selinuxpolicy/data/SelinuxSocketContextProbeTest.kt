// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.capability.selinuxpolicy.data

import org.junit.Assert.*
import org.junit.Test

class SelinuxSocketContextProbeTest {
    private class Io : SocketContextIo {
        var calls = 0
        var changed = false
        var answer = SocketContextAttempt(error = 22)
        override fun context(): String = if (changed) "u:r:ksu:s0" else "u:r:app_zygote:s0:c512,c768"
        override fun uid(): Int = 10123
        override fun pid(): Int = 123
        override fun enforcing(): Boolean = true
        override fun attempt(context: String): SocketContextAttempt { calls++; return answer }
    }

    @Test fun `collector retains every round and control`() {
        val io = Io()
        val raw = SelinuxSocketContextProbe(io).collect()
        assertEquals(3 * (6 + selinuxSocketContextTargets().size), io.calls)
        assertTrue(raw.contains("socket_context_complete=1 identity_unchanged=1"))
        val snapshot = SelinuxContextValiditySnapshot(socketContextRaw = raw)
        val parsed = SelinuxContextValidityBridge().parse(SelinuxContextValidityPayloadCodec.encode(snapshot))
        assertEquals(raw, parsed.socketContextRaw)
        assertNull(SelinuxContextValidityBridge().parse("AVAILABLE=1\n").socketContextRaw)
    }

    @Test fun `success and setup failures stop without completed evidence`() {
        for (answer in listOf(SocketContextAttempt(result = 0), SocketContextAttempt(setupError = 13, result = -2))) {
            val io = Io().also { it.answer = answer }
            val raw = SelinuxSocketContextProbe(io).collect()
            assertEquals(1, io.calls)
            assertFalse(raw.contains("socket_context_complete=1"))
        }
    }

    @Test fun `wrong carrier cannot run requests`() {
        val io = Io().also { it.changed = true }
        val raw = SelinuxSocketContextProbe(io).collect()
        assertEquals(0, io.calls)
        assertFalse(raw.contains("socket_context_complete=1"))
    }
}
