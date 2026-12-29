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

package com.eltavine.duckdetector.features.zygisk.data.repository

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValiditySnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxDirtySepolicyRawSnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxDirtySepolicyRawState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxRawAccessObservation
import com.eltavine.duckdetector.features.zygisk.domain.ProviderPolicyFailure
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskProviderProbeTest {
    private val lock = "zygote -> unshare_lock_file lock"
    private val socket = "zygote -> zygisk_file write"
    private val raw = SelinuxDirtySepolicyRawSnapshot(
        state = SelinuxDirtySepolicyRawState.COMPLETE,
        stable = true,
        controlsPassed = true,
        avdSeqno = 3,
        allowedRules = listOf(lock),
        observations = List(2) {
            SelinuxRawAccessObservation("u:r:zygote:s0 -> u:object_r:unshare_lock_file:s0:file lock",
                "ALLOWED", "1 ffffffff 0 ffffffff 3 0")
        } + List(2) {
            SelinuxRawAccessObservation("u:r:zygote:s0 -> u:object_r:zygisk_file:s0:sock_file write",
                "INVALID_CONTEXT_EINVAL")
        },
    )
    private val trusted = SelinuxContextValiditySnapshot(
        available = true,
        carrierMatchesExpected = true,
        selinuxEnforced = true,
        dirtyPolicyAvailable = true,
        dirtyPolicyProbeAttempted = true,
        dirtyPolicyCarrierMatchesExpected = true,
        dirtyPolicyControlsPassed = true,
        dirtyPolicyStable = true,
        dirtyPolicyAccessControlAllowed = true,
        dirtyPolicyNegativeControlRejected = true,
        dirtyPolicyAdditionalRules = mapOf(lock to true, socket to false),
        dirtySepolicyRaw = raw,
    )

    @Test fun `controlled repeated allow is configuration context only`() = runBlocking {
        val result = providerObservation(false) { trusted }
        assertEquals(ProviderRuleState.ALLOWED, result.unshareLock)
        assertEquals(ProviderRuleState.INVALID_CONTEXT, result.zygiskSocket)
        assertFalse(result.limited)
        assertEquals(ZygiskMethodOutcome.SUPPORT, result.method().outcome)
        assertEquals("Zygisk Next policy", result.method().summary)
    }

    @Test fun `raw disagreement invalid controls and mixed generations never confirm a provider`() = runBlocking {
        for (snapshot in listOf(
            trusted.copy(dirtyPolicyAdditionalRules = mapOf(lock to false)),
            trusted.copy(dirtyPolicyNegativeControlRejected = false),
            trusted.copy(selinuxEnforced = false),
            trusted.copy(dirtySepolicyRaw = raw.copy(controlsPassed = false)),
            trusted.copy(dirtySepolicyRaw = raw.copy(permissiveDecisionSeen = true)),
            trusted.copy(dirtySepolicyRaw = raw.copy(stable = false)),
            trusted.copy(dirtySepolicyRaw = raw.copy(avdSeqno = 2)),
            trusted.copy(dirtySepolicyRaw = raw.copy(allowedRules = emptyList())),
            trusted.copy(dirtySepolicyRaw = raw.copy(apiDisagreements = listOf(lock))),
            trusted.copy(dirtySepolicyRaw = raw.copy(observations = raw.observations.drop(1))),
        )) {
            val result = providerObservation(false) { snapshot }
            assertFalse(result.hasEvidence)
            assertTrue(result.limited)
            assertEquals(ZygiskMethodOutcome.SUPPORT, result.method().outcome)
        }
    }

    @Test fun `stable socket rule groups both providers and trusted conflicting APIs suppress it`() = runBlocking {
        val socketOnly = trusted.copy(
            dirtyPolicyAdditionalRules = mapOf(lock to false, socket to true),
            dirtySepolicyRaw = raw.copy(
                allowedRules = listOf(socket),
                observations = raw.observations.map {
                    if (it.query.endsWith(" lock")) it.copy(outcome = "DENIED", response = "0 ffffffff 0 ffffffff 3 0")
                    else it.copy(outcome = "ALLOWED", response = "1 ffffffff 0 ffffffff 3 0")
                },
            ),
        )
        val result = providerObservation(false) { socketOnly }
        assertEquals(ProviderRuleState.DENIED, result.unshareLock)
        assertEquals("ReZygisk / NeoZygisk policy", result.method().summary)
        val conflict = providerObservation(false) {
            socketOnly.copy(
                javaDirtyPolicyAvailable = true, javaDirtyPolicyProbeAttempted = true,
                javaDirtyPolicyCarrierMatchesExpected = true, javaDirtyPolicyStable = true,
                javaDirtyPolicyControlsPassed = true, javaDirtyPolicyAccessControlAllowed = true,
                javaDirtyPolicyNegativeControlRejected = true,
                javaDirtyPolicyAdditionalRules = mapOf(socket to false),
            )
        }
        assertEquals(ProviderRuleState.CONFLICT, conflict.zygiskSocket)
        assertFalse(conflict.hasEvidence)
    }

    @Test fun `policy failure retains bridge indication and cancellation propagates`() {
        val result = runBlocking { providerObservation(true) { error("unavailable") } }
        assertTrue(result.limited)
        assertEquals("Magisk-style bridge · limited attribution", result.method().summary)
        assertEquals("unavailable", result.policyError)
        assertNull(result.policyFailure)
        assertThrows(CancellationException::class.java) {
            runBlocking { providerObservation(true) { throw CancellationException() } }
        }
    }

    @Test fun `fixed policy failures carry typed semantics while canonical english stays unchanged`() = runBlocking {
        val cases = listOf(
            Triple(trusted.copy(available = false), ProviderPolicyFailure.UNVERIFIED_APP_ZYGOTE, "Unverified app zygote"),
            Triple(trusted.copy(selinuxEnforced = false), ProviderPolicyFailure.ENFORCEMENT_NOT_VERIFIED, "Enforcement not verified"),
            Triple(trusted.copy(dirtyPolicyNegativeControlRejected = false), ProviderPolicyFailure.POLICY_CONTROLS_FAILED, "Policy controls failed"),
            Triple(trusted.copy(dirtySepolicyRaw = raw.copy(controlsPassed = false)), ProviderPolicyFailure.RAW_CHECKS_INCOMPLETE, "Raw policy checks incomplete"),
            Triple(trusted.copy(dirtySepolicyRaw = raw.copy(avdSeqno = 2)), ProviderPolicyFailure.INCONSISTENT_GENERATION, "Inconsistent policy generation"),
        )
        for ((snapshot, failure, canonical) in cases) {
            val result = providerObservation(false) { snapshot }
            assertFalse(result.hasEvidence)
            assertTrue(result.limited)
            assertEquals(failure, result.policyFailure)
            assertEquals(canonical, result.policyError)
            val method = result.method()
            assertEquals("Limited coverage", method.summary)
            assertTrue("canonical policyError should stay in method detail", method.detail.contains(canonical))
        }
        val collected = providerObservation(true) { throw IllegalStateException() }
        assertEquals(ProviderPolicyFailure.COLLECTION_FAILED, collected.policyFailure)
        assertEquals("Policy collection failed", collected.policyError)
        val rawReason = providerObservation(false) {
            trusted.copy(available = false, failureReason = "raw capability failure")
        }
        assertNull(rawReason.policyFailure)
        assertEquals("raw capability failure", rawReason.policyError)
    }
}
