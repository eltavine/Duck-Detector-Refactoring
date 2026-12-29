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

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedEnforceState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeSnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Typed copy reachability for every isolated app-data boundary probe branch. */
class SelinuxIsolatedBoundaryTypedCopyTest {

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

    private fun DomainCopyText<*>.keys(): List<SelinuxCopyKey> = when (this) {
        is DomainCopyText.Message<*> -> listOf(key as SelinuxCopyKey) + args.flatMap { it.keys() }
        is DomainCopyText.Plural<*> -> listOf(key as SelinuxCopyKey) + args.flatMap { it.keys() }
        is DomainCopyText.Literal -> emptyList()
        is DomainCopyText.Join -> emptyList()
    }

    private fun DomainCopyArg<*>.keys(): List<SelinuxCopyKey> = when (this) {
        is DomainCopyArg.Nested -> text.keys()
        is DomainCopyArg.Literal, is DomainCopyArg.Count -> emptyList()
        is DomainCopyArg.Extra<*> -> emptyList()
    }

    private fun DomainCopyText<SelinuxCopyKey>.message(key: SelinuxCopyKey): DomainCopyText.Message<SelinuxCopyKey> {
        val message = this as DomainCopyText.Message<SelinuxCopyKey>
        assertEquals(key, message.key)
        return message
    }

    private fun detailKeys(result: com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult) =
        result.detailCopy.orEmpty().map { it.keys().first() }

    @Test
    fun `denied and enforcing access branches carry typed status details and evidence`() {
        val denied = SelinuxIsolatedBoundaryProbe.interpret(snapshot(), SelinuxMode.ENFORCING)
        assertTrue(denied.details.orEmpty().contains("EACCES is the expected stock denial"))
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
            (denied.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_DENIED_EACCES),
            detailKeys(denied),
        )
        val evidence = denied.detailCopy.orEmpty().first().message(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE)
        assertEquals(
            listOf(
                "ENFORCING", "1099123", "u:r:isolated_app:s0:c512,c768", "0",
                "/data/user/10/com.eltavine.duckdetector", "-1", "13", "NOT_READ", "n/a",
            ),
            evidence.args.map { (it as DomainCopyArg.Literal).value },
        )

        val allowed = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(
                statRet = 0,
                statErrno = 0,
                enforceState = SelinuxIsolatedEnforceState.NONZERO,
                enforceValue = 1,
            ),
            SelinuxMode.ENFORCING,
        )
        assertEquals("Access allowed while enforcing", allowed.status)
        assertTrue(allowed.details.orEmpty().contains("not identification of a root tool"))
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING,
            (allowed.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_ALLOWED_ENFORCING),
            detailKeys(allowed),
        )
        val allowedEvidence = allowed.detailCopy.orEmpty().first().message(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE)
        assertEquals("NONZERO", (allowedEvidence.args[7] as DomainCopyArg.Literal).value)
        assertEquals("1", (allowedEvidence.args[8] as DomainCopyArg.Literal).value)
    }

    @Test
    fun `permissive and unresolved enforce states are typed without changing verdicts`() {
        val permissive = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(
                statRet = 0,
                statErrno = 0,
                enforceState = SelinuxIsolatedEnforceState.ZERO,
                enforceValue = 0,
            ),
            SelinuxMode.PERMISSIVE,
        )
        assertNull(permissive.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE,
            (permissive.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_ALLOWED_PERMISSIVE),
            detailKeys(permissive),
        )

        val unreadable = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(statRet = 0, statErrno = 0, enforceState = SelinuxIsolatedEnforceState.UNREADABLE),
            SelinuxMode.ENFORCING,
        )
        assertTrue(unreadable.details.orEmpty().contains("Access succeeded while SELinux was enforcing"))
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING,
            (unreadable.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_ALLOWED_ENFORCING),
            detailKeys(unreadable),
        )

        val unresolved = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(statRet = 0, statErrno = 0, enforceState = SelinuxIsolatedEnforceState.UNPARSEABLE),
            SelinuxMode.UNKNOWN,
        )
        assertNull(unresolved.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
            (unresolved.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_ENFORCE_UNRESOLVED),
            detailKeys(unresolved),
        )
    }

    @Test
    fun `errno branches preserve inconclusive status and explain unresolved paths`() {
        val enoent = SelinuxIsolatedBoundaryProbe.interpret(snapshot(statErrno = 2), SelinuxMode.ENFORCING)
        assertNull(enoent.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
            (enoent.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_PATH_UNRESOLVED),
            detailKeys(enoent),
        )

        val other = SelinuxIsolatedBoundaryProbe.interpret(snapshot(statErrno = 1), SelinuxMode.ENFORCING)
        assertNull(other.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
            (other.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE), detailKeys(other))
    }

    @Test
    fun `ineligible uid and unexpected domain stay non strong with typed notes`() {
        val uid = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(
                uid = 10123,
                statRet = 0,
                statErrno = 0,
                enforceState = SelinuxIsolatedEnforceState.NONZERO,
                enforceValue = 1,
            ),
            SelinuxMode.ENFORCING,
        )
        assertNull(uid.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_UNSUPPORTED,
            (uid.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_UID_RANGE),
            detailKeys(uid),
        )

        val domain = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(
                statRet = 0,
                statErrno = 0,
                enforceState = SelinuxIsolatedEnforceState.NONZERO,
                enforceValue = 1,
                context = "u:r:untrusted_app:s0",
            ),
            SelinuxMode.ENFORCING,
        )
        assertNull(domain.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
            (domain.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_ISOLATED_CONTEXT_MISMATCH),
            detailKeys(domain),
        )
    }

    @Test
    fun `traced unsupported and unavailable states localize reasons and fallback`() {
        val traced = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(state = SelinuxIsolatedProbeState.TRACED, reason = "TracerPid is nonzero"),
            SelinuxMode.ENFORCING,
        )
        assertNull(traced.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
            (traced.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_BOUNDARY_REASON),
            detailKeys(traced),
        )
        val reason = traced.detailCopy.orEmpty()[1].message(K.DETAIL_BOUNDARY_REASON)
        assertEquals(listOf("TracerPid is nonzero"), reason.args.map { (it as DomainCopyArg.Literal).value })

        val unsupported = SelinuxIsolatedBoundaryProbe.interpret(
            snapshot(state = SelinuxIsolatedProbeState.UNSUPPORTED, reason = "isolated probe unsupported"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(
            SelinuxCommonCopyKey.VALUE_UNSUPPORTED,
            (unsupported.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_BOUNDARY_REASON),
            detailKeys(unsupported),
        )

        val unavailable = SelinuxIsolatedBoundaryProbe.interpret(
            SelinuxIsolatedProbeSnapshot(reason = "timed out"),
            SelinuxMode.ENFORCING,
        )
        assertNull(unavailable.isSecure)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_UNAVAILABLE,
            (unavailable.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE, K.DETAIL_BOUNDARY_REASON),
            detailKeys(unavailable),
        )

        val missing = SelinuxIsolatedBoundaryProbe.interpret(null, SelinuxMode.ENFORCING)
        assertNull(missing.isSecure)
        assertEquals("Unavailable", missing.status)
        assertEquals("No isolated app-data boundary observation.", missing.details)
        assertEquals(
            SelinuxCommonCopyKey.VALUE_UNAVAILABLE,
            (missing.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(listOf(K.DETAIL_ISOLATED_NO_OBSERVATION), detailKeys(missing))
    }
}
