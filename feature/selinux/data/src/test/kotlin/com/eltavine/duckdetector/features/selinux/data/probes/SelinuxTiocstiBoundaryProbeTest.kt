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

package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundarySnapshot
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundaryState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxTiocstiBoundaryProbeTest {

    private fun snapshot(
        state: SelinuxTiocstiBoundaryState = SelinuxTiocstiBoundaryState.COMPLETE,
        ret: Int = -1,
        errno: Int = 0,
        context: String = "u:r:untrusted_app_34:s0:c512,c768",
        tracer: Int = 0,
        reason: String? = null,
    ) = SelinuxTiocstiBoundarySnapshot(
        state = state,
        uid = 10123,
        context = context,
        tracerPid = tracer,
        ptmxOpenErrno = 0,
        ptn = 3,
        tiocgptnErrno = 0,
        tiocsptlckErrno = 0,
        ptsOpenErrno = 0,
        tiocstiRet = ret,
        tiocstiErrno = errno,
        reason = reason,
    )

    @Test
    fun `eacces is the stock enforcing denial`() {
        val result = SelinuxTiocstiBoundaryProbe.interpret(snapshot(errno = 13), SelinuxMode.ENFORCING)
        assertEquals(SelinuxOracle.TIOCSTI_BOUNDARY, result.oracle)
        assertEquals(SelinuxTiocstiBoundaryVerdict.DENIED_EACCES, result.tiocstiBoundary?.verdict)
        assertEquals(true, result.isSecure)
        assertEquals("Denied (EACCES)", result.status)
        assertTrue(result.details.orEmpty().contains("does not prove an unmodified policy"))
    }

    @Test
    fun `non eacces errno raises danger while enforcing`() {
        val result = SelinuxTiocstiBoundaryProbe.interpret(snapshot(errno = 1), SelinuxMode.ENFORCING)
        assertEquals(SelinuxTiocstiBoundaryVerdict.NOT_DENIED, result.tiocstiBoundary?.verdict)
        assertEquals(false, result.isSecure)
        assertTrue(result.details.orEmpty().contains("not root-tool identification"))
    }

    @Test
    fun `successful ioctl raises danger while enforcing`() {
        val result = SelinuxTiocstiBoundaryProbe.interpret(snapshot(ret = 0, errno = 0), SelinuxMode.ENFORCING)
        assertEquals(SelinuxTiocstiBoundaryVerdict.ALLOWED, result.tiocstiBoundary?.verdict)
        assertEquals(false, result.isSecure)
    }

    @Test
    fun `non eacces and success stay informational in permissive mode`() {
        val denied = SelinuxTiocstiBoundaryProbe.interpret(snapshot(errno = 1), SelinuxMode.PERMISSIVE)
        assertEquals(SelinuxTiocstiBoundaryVerdict.NOT_DENIED, denied.tiocstiBoundary?.verdict)
        assertNull(denied.isSecure)
        val allowed = SelinuxTiocstiBoundaryProbe.interpret(snapshot(ret = 0), SelinuxMode.PERMISSIVE)
        assertNull(allowed.isSecure)
    }

    @Test
    fun `unknown mode still treats a non denied ioctl as strong evidence`() {
        val result = SelinuxTiocstiBoundaryProbe.interpret(snapshot(ret = 0), SelinuxMode.UNKNOWN)
        assertEquals(false, result.isSecure)
    }

    @Test
    fun `traced and unavailable states never produce a finding`() {
        val traced = SelinuxTiocstiBoundaryProbe.interpret(
            snapshot(state = SelinuxTiocstiBoundaryState.TRACED, tracer = 42, reason = "TracerPid is nonzero"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE, traced.tiocstiBoundary?.verdict)
        assertNull(traced.isSecure)
        val unavailable = SelinuxTiocstiBoundaryProbe.interpret(
            snapshot(state = SelinuxTiocstiBoundaryState.UNAVAILABLE, reason = "open /dev/ptmx failed"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxTiocstiBoundaryVerdict.UNAVAILABLE, unavailable.tiocstiBoundary?.verdict)
        assertNull(unavailable.isSecure)
    }

    @Test
    fun `a privileged host context stays inconclusive`() {
        val result = SelinuxTiocstiBoundaryProbe.interpret(
            snapshot(ret = 0, context = "u:r:platform_app:s0"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE, result.tiocstiBoundary?.verdict)
        assertNull(result.isSecure)
        assertTrue(result.details.orEmpty().contains("untrusted_app"))
    }

    @Test
    fun `missing snapshot is unavailable`() {
        val result = SelinuxTiocstiBoundaryProbe.interpret(null, SelinuxMode.ENFORCING)
        assertEquals(SelinuxTiocstiBoundaryVerdict.UNAVAILABLE, result.tiocstiBoundary?.verdict)
        assertFalse(result.isSecure == false)
    }
}
