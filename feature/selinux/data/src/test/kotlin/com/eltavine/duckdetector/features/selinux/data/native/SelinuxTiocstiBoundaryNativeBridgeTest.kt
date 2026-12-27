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

package com.eltavine.duckdetector.features.selinux.data.native

import com.eltavine.duckdetector.core.native.NativePayloadContractViolation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxTiocstiBoundaryNativeBridgeTest {

    private val payload = """
        STATE=COMPLETE
        UID=10123
        CONTEXT=u:r:untrusted_app_34:s0:c512,c768
        TRACER_PID=0
        PTMX_OPEN_ERRNO=0
        PTN=3
        TIOCGPTN_ERRNO=0
        TIOCSPTLCK_ERRNO=0
        PTS_OPEN_ERRNO=0
        TIOCSTI_RET=-1
        TIOCSTI_ERRNO=13
    """.trimIndent()

    @Test
    fun `parses a complete boundary observation`() {
        val snapshot = SelinuxTiocstiBoundaryNativeBridge().parse(payload)
        assertEquals(SelinuxTiocstiBoundaryState.COMPLETE, snapshot.state)
        assertEquals(10123, snapshot.uid)
        assertEquals("u:r:untrusted_app_34:s0:c512,c768", snapshot.context)
        assertEquals(0, snapshot.tracerPid)
        assertEquals(3, snapshot.ptn)
        assertEquals(-1, snapshot.tiocstiRet)
        assertEquals(13, snapshot.tiocstiErrno)
    }

    @Test
    fun `decodes escaped reason and preserves unavailable state`() {
        val raw = """
            STATE=UNAVAILABLE
            UID=10123
            CONTEXT=
            TRACER_PID=0
            PTMX_OPEN_ERRNO=13
            PTN=-1
            TIOCGPTN_ERRNO=-1
            TIOCSPTLCK_ERRNO=-1
            PTS_OPEN_ERRNO=-1
            TIOCSTI_RET=-1
            TIOCSTI_ERRNO=0
            REASON=open /dev/ptmx failed\nretry=no
        """.trimIndent()
        val snapshot = SelinuxTiocstiBoundaryNativeBridge().parse(raw)
        assertEquals(SelinuxTiocstiBoundaryState.UNAVAILABLE, snapshot.state)
        assertEquals("open /dev/ptmx failed\nretry=no", snapshot.reason)
        assertEquals(13, snapshot.ptmxOpenErrno)
    }

    @Test
    fun `missing required key is rejected`() {
        val broken = payload.lines().filterNot { it.startsWith("TIOCSTI_ERRNO=") }.joinToString("\n")
        val error = assertThrows(NativePayloadContractViolation::class.java) {
            SelinuxTiocstiBoundaryNativeBridge().parse(broken)
        }
        assertTrue(error.message.orEmpty().contains("TIOCSTI_ERRNO"))
    }

    @Test
    fun `unknown state is rejected`() {
        val broken = payload.replace("STATE=COMPLETE", "STATE=SOMETHING_ELSE")
        assertThrows(IllegalStateException::class.java) {
            SelinuxTiocstiBoundaryNativeBridge().parse(broken)
        }
    }
}
