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

import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundarySnapshot
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundaryState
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

/** Typed copy reachability for every TIOCSTI boundary probe branch; canonical strings stay intact. */
class SelinuxTiocstiBoundaryTypedCopyTest {

    private fun snapshot(
        state: SelinuxTiocstiBoundaryState = SelinuxTiocstiBoundaryState.COMPLETE,
        ret: Int = -1,
        errno: Int = 0,
        context: String = "u:r:untrusted_app_34:s0:c512,c768",
        reason: String? = null,
    ) = SelinuxTiocstiBoundarySnapshot(
        state = state,
        uid = 10123,
        context = context,
        tracerPid = 0,
        ptmxOpenErrno = 0,
        ptn = 3,
        tiocgptnErrno = 0,
        tiocsptlckErrno = 0,
        ptsOpenErrno = 0,
        tiocstiRet = ret,
        tiocstiErrno = errno,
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

    @Test
    fun `denied and strong bypass branches carry typed status details and evidence`() {
        val denied = SelinuxTiocstiBoundaryProbe.interpret(snapshot(errno = 13), SelinuxMode.ENFORCING)
        assertEquals("Denied (EACCES)", denied.status)
        assertTrue(denied.details.orEmpty().contains("does not prove an unmodified policy"))
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
            (denied.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        val deniedDetails = denied.detailCopy.orEmpty().map { it.keys().first() }
        assertEquals(listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_TIOCSTI_DENIED_EACCES), deniedDetails)
        val evidence = denied.detailCopy.orEmpty().first().message(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE)
        assertEquals(
            listOf(
                "ENFORCING", "10123", "u:r:untrusted_app_34:s0:c512,c768", "0",
                "0", "3", "0", "0", "0", "-1", "13",
            ),
            evidence.args.map { (it as DomainCopyArg.Literal).value },
        )

        val notDenied = SelinuxTiocstiBoundaryProbe.interpret(snapshot(errno = 1), SelinuxMode.ENFORCING)
        assertTrue(notDenied.details.orEmpty().contains("not root-tool identification"))
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
            (notDenied.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_TIOCSTI_NOT_DENIED_STRONG),
            notDenied.detailCopy.orEmpty().map { it.keys().first() },
        )
        val strongNote = notDenied.detailCopy.orEmpty()[1].message(K.DETAIL_TIOCSTI_NOT_DENIED_STRONG)
        assertEquals(listOf("ENFORCING"), strongNote.args.map { (it as DomainCopyArg.Literal).value })

        val allowed = SelinuxTiocstiBoundaryProbe.interpret(snapshot(ret = 0), SelinuxMode.ENFORCING)
        assertEquals("TIOCSTI succeeded", allowed.status)
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED,
            (allowed.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key,
        )
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_TIOCSTI_NOT_DENIED_STRONG),
            allowed.detailCopy.orEmpty().map { it.keys().first() },
        )
    }

    @Test
    fun `permissive and disabled modes qualify status and detail through typed arguments`() {
        val permissive = SelinuxTiocstiBoundaryProbe.interpret(snapshot(errno = 1), SelinuxMode.PERMISSIVE)
        assertNull(permissive.isSecure)
        assertEquals("Not denied by SELinux (permissive)", permissive.status)
        assertEquals(
            listOf(
                K.STATUS_BOUNDARY_VERDICT_WITH_MODE,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
                SelinuxCommonCopyKey.VALUE_PERMISSIVE,
            ),
            requireNotNull(permissive.statusCopy).keys(),
        )
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_TIOCSTI_NOT_DENIED_MODE),
            permissive.detailCopy.orEmpty().map { it.keys().first() },
        )
        val permissiveNote = permissive.detailCopy.orEmpty()[1].message(K.DETAIL_TIOCSTI_NOT_DENIED_MODE)
        assertEquals(listOf("PERMISSIVE"), permissiveNote.args.map { (it as DomainCopyArg.Literal).value })

        val disabled = SelinuxTiocstiBoundaryProbe.interpret(snapshot(ret = 0), SelinuxMode.DISABLED)
        assertNull(disabled.isSecure)
        assertEquals(
            listOf(
                K.STATUS_BOUNDARY_VERDICT_WITH_MODE,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED,
                SelinuxCommonCopyKey.VALUE_DISABLED,
            ),
            requireNotNull(disabled.statusCopy).keys(),
        )
        val disabledNote = disabled.detailCopy.orEmpty()[1].message(K.DETAIL_TIOCSTI_NOT_DENIED_MODE)
        assertEquals(listOf("DISABLED"), disabledNote.args.map { (it as DomainCopyArg.Literal).value })
    }

    @Test
    fun `inconclusive and unexpected domain branches keep typed reasons and notes`() {
        val traced = SelinuxTiocstiBoundaryProbe.interpret(
            snapshot(state = SelinuxTiocstiBoundaryState.TRACED, reason = "TracerPid is nonzero"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxCommonCopyKey.VALUE_INCONCLUSIVE, (traced.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key)
        assertTrue(traced.details.orEmpty().contains("reason=TracerPid is nonzero"))
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_BOUNDARY_REASON),
            traced.detailCopy.orEmpty().map { it.keys().first() },
        )
        val reason = traced.detailCopy.orEmpty()[1].message(K.DETAIL_BOUNDARY_REASON)
        assertEquals(listOf("TracerPid is nonzero"), reason.args.map { (it as DomainCopyArg.Literal).value })

        val domain = SelinuxTiocstiBoundaryProbe.interpret(
            snapshot(ret = 0, context = "u:r:platform_app:s0"),
            SelinuxMode.ENFORCING,
        )
        assertTrue(domain.details.orEmpty().contains("untrusted_app"))
        assertEquals(SelinuxCommonCopyKey.VALUE_INCONCLUSIVE, (domain.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key)
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_TIOCSTI_CONTEXT_NOT_ORDINARY),
            domain.detailCopy.orEmpty().map { it.keys().first() },
        )
    }

    @Test
    fun `unavailable states are typed without changing canonical unavailable text`() {
        val unavailable = SelinuxTiocstiBoundaryProbe.interpret(
            snapshot(state = SelinuxTiocstiBoundaryState.UNAVAILABLE, reason = "open /dev/ptmx failed"),
            SelinuxMode.ENFORCING,
        )
        assertEquals(SelinuxCommonCopyKey.VALUE_UNAVAILABLE, (unavailable.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key)
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE, K.DETAIL_BOUNDARY_REASON),
            unavailable.detailCopy.orEmpty().map { it.keys().first() },
        )
        val reason = unavailable.detailCopy.orEmpty()[1].message(K.DETAIL_BOUNDARY_REASON)
        assertEquals(listOf("open /dev/ptmx failed"), reason.args.map { (it as DomainCopyArg.Literal).value })

        val missing = SelinuxTiocstiBoundaryProbe.interpret(null, SelinuxMode.ENFORCING)
        assertNull(missing.isSecure)
        assertEquals("Unavailable", missing.status)
        assertEquals("No TIOCSTI boundary observation.", missing.details)
        assertEquals(SelinuxCommonCopyKey.VALUE_UNAVAILABLE, (missing.statusCopy as DomainCopyText.Message<SelinuxCopyKey>).key)
        assertEquals(
            listOf(K.DETAIL_TIOCSTI_NO_OBSERVATION),
            missing.detailCopy.orEmpty().map { it.keys().first() },
        )
    }
}
