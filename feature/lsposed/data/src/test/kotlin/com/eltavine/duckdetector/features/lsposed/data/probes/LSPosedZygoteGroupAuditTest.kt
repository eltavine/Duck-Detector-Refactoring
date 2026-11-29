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

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessProfile
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.features.lsposed.data.repository.zygotePermissionMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedZygoteGroupAuditTest {
    private val probe = LSPosedZygotePermissionProbe()
    private val isolated = HelperProcessSnapshot(
        available = true, profile = HelperProcessProfile.ISOLATED,
        parentPid = 250, supplementaryGids = setOf(0, 3009, 1065),
    )

    private fun host(status: String? = "Groups: 3003") = probe.evaluate(
        setOf(android.Manifest.permission.INTERNET), status,
    )

    @Test fun `normal app does not need readproc when the isolated helper has it`() {
        val result = host().withIsolatedGroups(isolated, 250)
        assertTrue(result.available)
        assertTrue(result.signals.isEmpty())
        assertEquals(LSPosedReadprocState.PRESENT, result.isolatedReadproc)
        assertEquals(LSPosedMethodOutcome.CLEAN, zygotePermissionMethod(result).outcome)
    }

    @Test fun `missing isolated readproc warns through the existing method`() {
        for (groups in listOf(setOf(0, 1065), emptySet())) {
            val result = host().withIsolatedGroups(isolated.copy(supplementaryGids = groups), 250)
            assertTrue(result.available)
            assertEquals(0, result.mismatchCount)
            assertEquals(LSPosedReadprocState.MISSING, result.isolatedReadproc)
            assertEquals(LSPosedSignalSeverity.WARNING, result.signals.single().severity)
            val method = zygotePermissionMethod(result)
            assertEquals(LSPosedMethod.ZYGOTE_PERMISSIONS, method.method)
            assertEquals(LSPosedMethodOutcome.WARNING, method.outcome)
        }
    }

    @Test fun `failed wrong profile and wrong parent snapshots never imply missing groups`() {
        val snapshots = listOf(
            isolated.copy(available = false),
            isolated.copy(supplementaryGids = null),
            isolated.copy(profile = HelperProcessProfile.REGULAR),
            isolated.copy(parentPid = 1),
            isolated.copy(parentPid = 251),
        )
        for (snapshot in snapshots) {
            val result = host().withIsolatedGroups(snapshot, 250)
            assertFalse(result.available)
            assertTrue(result.signals.isEmpty())
            assertEquals(LSPosedReadprocState.UNKNOWN, result.isolatedReadproc)
            assertEquals(LSPosedMethodOutcome.SUPPORT, zygotePermissionMethod(result).outcome)
        }
    }

    @Test fun `host permission mismatch remains detected when isolated groups are unknown`() {
        val result = host("Groups: 9997").withIsolatedGroups(isolated.copy(available = false), 250)
        assertFalse(result.available)
        assertEquals(1, result.mismatchCount)
        assertEquals(LSPosedSignalSeverity.DANGER, result.signals.single().severity)
        assertEquals(LSPosedMethodOutcome.DETECTED, zygotePermissionMethod(result).outcome)
    }

    @Test fun `missing readproc remains a warning when host groups are unreadable`() {
        val result = host(null).withIsolatedGroups(isolated.copy(supplementaryGids = emptySet()), 250)
        assertFalse(result.available)
        assertEquals(LSPosedSignalSeverity.WARNING, result.signals.single().severity)
        assertEquals(LSPosedMethodOutcome.WARNING, zygotePermissionMethod(result).outcome)
    }

    @Test fun `no mapped grants does not skip the isolated readproc audit`() {
        val result = probe.evaluate(emptySet(), null)
            .withIsolatedGroups(isolated.copy(supplementaryGids = emptySet()), 250)
        assertEquals(0, result.auditedGrantCount)
        assertEquals(LSPosedReadprocState.MISSING, result.isolatedReadproc)
        assertEquals(LSPosedMethodOutcome.WARNING, zygotePermissionMethod(result).outcome)
    }

    @Test fun `malformed host groups are unavailable instead of a permission mismatch`() {
        val result = host("Groups: 0 hidden 9997").withIsolatedGroups(isolated, 250)
        assertFalse(result.available)
        assertEquals(0, result.mismatchCount)
        assertTrue(result.signals.isEmpty())
    }
}
