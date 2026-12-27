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

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedEnforceState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeSnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SelinuxIsolatedBoundaryProbeTest {

    private fun snapshot(
        state: SelinuxIsolatedProbeState = SelinuxIsolatedProbeState.COMPLETE,
        uid: Int = 1099123,
        context: String = "u:r:isolated_app:s0:c512,c768",
        statRet: Int = -1,
        statErrno: Int = 13,
        enforceState: SelinuxIsolatedEnforceState = SelinuxIsolatedEnforceState.NOT_READ,
        enforceValue: Int? = null,
        reason: String? = null,
    ) = SelinuxIsolatedProbeSnapshot(
        available = state == SelinuxIsolatedProbeState.COMPLETE,
        state = state,
        uid = uid,
        context = context,
        tracerPid = 0,
        dataDir = "/data/user/10/com.eltavine.duckdetector",
        statRet = statRet,
        statErrno = statErrno,
        enforceState = enforceState,
        enforceValue = enforceValue,
        reason = reason,
    )

    @Test
    fun `eacces on the app data directory is the stock denial`() {
        val result = SelinuxIsolatedBoundaryProbe.interpret(snapshot(), SelinuxMode.ENFORCING)
        assertEquals(SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY, result.oracle)
        assertEquals(SelinuxIsolatedBoundaryVerdict.DENIED_EACCES, result.isolatedBoundary?.verdict)
        assertEquals(true, result.isSecure)
        assertEquals("Denied (EACCES)", result.status)
    }

    @Test
    fun `stat success while enforcing raises danger`() {
        val result = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(
                statRet = 0,
                statErrno = 0,
                enforceState = SelinuxIsolatedEnforceState.NONZERO,
                enforceValue = 1,
            ),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, result.isolatedBoundary?.verdict)
        assertEquals(false, result.isSecure)
        assertEquals("Access allowed while enforcing", result.status)
    }

    @Test
    fun `stat success with enforce zero is attributed to permissive mode`() {
        val result = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(statRet = 0, statErrno = 0, enforceState = SelinuxIsolatedEnforceState.ZERO, enforceValue = 0),
            SelinuxMode.PERMISSIVE,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE, result.isolatedBoundary?.verdict)
        assertNull(result.isSecure)
    }

    @Test
    fun `unreadable enforce falls back to the resolved report mode`() {
        val enforcing = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(statRet = 0, statErrno = 0, enforceState = SelinuxIsolatedEnforceState.UNREADABLE),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, enforcing.isolatedBoundary?.verdict)
        assertEquals(false, enforcing.isSecure)
        val unknown = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(statRet = 0, statErrno = 0, enforceState = SelinuxIsolatedEnforceState.UNPARSEABLE),
            SelinuxMode.UNKNOWN,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE, unknown.isolatedBoundary?.verdict)
        assertNull(unknown.isSecure)
    }

    @Test
    fun `enoent and other stat errors stay inconclusive instead of clean`() {
        val enoent = SelinuxIsolatedBoundaryProbe.interpret(snapshot(statErrno = 2), SelinuxMode.ENFORCING)
        assertEquals(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE, enoent.isolatedBoundary?.verdict)
        assertNull(enoent.isSecure)
        val other = SelinuxIsolatedBoundaryProbe.interpret(snapshot(statErrno = 1), SelinuxMode.ENFORCING)
        assertEquals(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE, other.isolatedBoundary?.verdict)
        assertNull(other.isSecure)
    }

    @Test
    fun `unsupported traced and unavailable states never produce a finding`() {
        val unsupported = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(state = SelinuxIsolatedProbeState.UNSUPPORTED, uid = 10123),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.UNSUPPORTED, unsupported.isolatedBoundary?.verdict)
        val traced = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(state = SelinuxIsolatedProbeState.TRACED, reason = "TracerPid is nonzero"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE, traced.isolatedBoundary?.verdict)
        assertNull(traced.isSecure)
        val unavailable = SelinuxIsolatedBoundaryProbe.interpret(
            SelinuxIsolatedProbeSnapshot(reason = "timed out"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.UNAVAILABLE, unavailable.isolatedBoundary?.verdict)
        assertNull(unavailable.isSecure)
        val missing = SelinuxIsolatedBoundaryProbe.interpret(null, SelinuxMode.ENFORCING)
        assertEquals(SelinuxIsolatedBoundaryVerdict.UNAVAILABLE, missing.isolatedBoundary?.verdict)
    }

    @Test
    fun `unexpected domain or non isolated uid is never strong evidence`() {
        val domain = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(statRet = 0, statErrno = 0, enforceState = SelinuxIsolatedEnforceState.NONZERO, enforceValue = 1,
                context = "u:r:untrusted_app:s0"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE, domain.isolatedBoundary?.verdict)
        assertNull(domain.isSecure)
        val uid = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(uid = 10123, statRet = 0, statErrno = 0,
                enforceState = SelinuxIsolatedEnforceState.NONZERO, enforceValue = 1),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.UNSUPPORTED, uid.isolatedBoundary?.verdict)
        assertNull(uid.isSecure)
    }
}
