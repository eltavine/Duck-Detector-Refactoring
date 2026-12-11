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

import com.eltavine.duckdetector.capability.selinuxpolicy.data.DedicatedCarrierState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValiditySnapshot
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedDirtyPolicyProbeTest {

    private val probe = LSPosedDirtyPolicyProbe()

    @Test
    fun `lsposed file rule becomes policy danger signal`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = true,
                dirtyPolicyStable = true,
                dirtyPolicyQueryMethod = "android.os.SELinux.checkSELinuxAccess",
                dirtyPolicyAccessControlAllowed = true,
                dirtyPolicyNegativeControlRejected = true,
                dirtyPolicyLsposedFileReadAllowed = true,
            ),
        )

        assertTrue(result.available)
        assertEquals("LSPosed rule present", result.summary)
        assertEquals(LSPosedMethodOutcome.DETECTED, result.outcome)
        assertEquals(1, result.hitCount)
        assertTrue(
            result.signals.any {
                it.group == LSPosedSignalGroup.POLICY &&
                    it.label == "LSPosed file read" &&
                    it.value == "Allowed"
            },
        )
    }

    @Test
    fun `non LSPosed root policy rule stays warning in LSPosed card`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = true,
                dirtyPolicyStable = true,
                dirtyPolicyQueryMethod = "android.os.SELinux.checkSELinuxAccess",
                dirtyPolicyAccessControlAllowed = true,
                dirtyPolicyNegativeControlRejected = true,
                dirtyPolicyMagiskBinderCallAllowed = true,
                dirtyPolicyKsuFileReadAllowed = false,
                dirtyPolicyLsposedFileReadAllowed = false,
            ),
        )

        assertTrue(result.available)
        assertEquals("1 dirty rule(s)", result.summary)
        assertEquals(LSPosedMethodOutcome.WARNING, result.outcome)
        assertEquals(1, result.hitCount)
        assertTrue(
            result.signals.any {
                it.group == LSPosedSignalGroup.POLICY &&
                    it.label == "Magisk binder" &&
                    it.severity == LSPosedSignalSeverity.WARNING
            },
        )
    }

    @Test
    fun `lsposed file rule from an oracle that failed its controls stays visible at lower confidence`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = false,
                dirtyPolicyStable = false,
                dirtyPolicyQueryMethod = "android.os.SELinux.checkSELinuxAccess",
                dirtyPolicyAccessControlAllowed = false,
                dirtyPolicyNegativeControlRejected = false,
                dirtyPolicyLsposedFileReadAllowed = true,
                dirtyPolicyFailureReason = "Dirty policy oracle self-test failed.",
            ),
        )

        assertFalse(result.available)
        assertEquals("LSPosed rule (untrusted oracle)", result.summary)
        assertEquals(LSPosedMethodOutcome.WARNING, result.outcome)
        assertEquals(1, result.hitCount)
        val signal = result.signals.single { it.label == "LSPosed file read" }
        assertEquals(LSPosedSignalSeverity.WARNING, signal.severity)
        assertTrue(signal.detail.contains("lower-confidence"))
        assertTrue(result.detail.contains("controls=failed"))
    }

    @Test
    fun `untrusted dirty policy carrier does not create signals`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:untrusted_app:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = false,
                dirtyPolicyControlsPassed = false,
                dirtyPolicyStable = false,
                dirtyPolicyLsposedFileReadAllowed = true,
                dirtyPolicyFailureReason = "Carrier context is not app_zygote.",
            ),
        )

        assertFalse(result.available)
        assertEquals(LSPosedMethodOutcome.SUPPORT, result.outcome)
        assertEquals("Untrusted carrier", result.summary)
        assertTrue(result.signals.isEmpty())
    }

    @Test
    fun `matched carrier without oracle verdict is not reported as carrier failure`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = false,
                dirtyPolicyProbeAttempted = false,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyFailureReason = "SELinux.checkSELinuxAccess unavailable from preload carrier.",
            ),
        )

        assertFalse(result.available)
        assertEquals(DedicatedCarrierState.OK, result.carrierState)
        assertEquals("Oracle unavailable", result.summary)
        assertEquals(LSPosedMethodOutcome.SUPPORT, result.outcome)
    }

    @Test
    fun `java and native dedicated dirty policy tracks both contribute signals`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = true,
                dirtyPolicyStable = true,
                dirtyPolicyAccessControlAllowed = true,
                dirtyPolicyNegativeControlRejected = true,
                dirtyPolicyLsposedFileReadAllowed = true,
                javaDirtyPolicyAvailable = true,
                javaDirtyPolicyProbeAttempted = true,
                javaDirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                javaDirtyPolicyCarrierMatchesExpected = true,
                javaDirtyPolicyControlsPassed = true,
                javaDirtyPolicyStable = true,
                javaDirtyPolicyAccessControlAllowed = true,
                javaDirtyPolicyNegativeControlRejected = true,
                javaDirtyPolicyMagiskBinderCallAllowed = true,
            ),
        )

        assertTrue(result.available)
        assertEquals(2, result.hitCount)
        assertTrue(result.signals.any { it.id == "policy_lsposed_file_read" })
        assertTrue(result.signals.any { it.id == "policy_magisk_binder_call" })
        assertTrue(result.detail.contains("Native dedicated="))
        assertTrue(result.detail.contains("Java dedicated="))
    }

    @Test
    fun `conflicting native and java dirty policy verdicts suppress lsposed policy signal`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = true,
                dirtyPolicyStable = true,
                dirtyPolicyAccessControlAllowed = true,
                dirtyPolicyNegativeControlRejected = true,
                dirtyPolicyLsposedFileReadAllowed = true,
                javaDirtyPolicyAvailable = true,
                javaDirtyPolicyProbeAttempted = true,
                javaDirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                javaDirtyPolicyCarrierMatchesExpected = true,
                javaDirtyPolicyControlsPassed = true,
                javaDirtyPolicyStable = true,
                javaDirtyPolicyAccessControlAllowed = true,
                javaDirtyPolicyNegativeControlRejected = true,
                javaDirtyPolicyLsposedFileReadAllowed = false,
            ),
        )

        assertTrue(result.available)
        assertEquals(0, result.hitCount)
        assertEquals(null, result.lsposedFileReadAllowed)
        assertEquals(LSPosedMethodOutcome.CLEAN, result.outcome)
    }

    @Test
    fun `a trusted denial outweighs an untrusted oracle's allowed answer`() {
        val result = probe.run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = true,
                dirtyPolicyStable = true,
                dirtyPolicyAccessControlAllowed = true,
                dirtyPolicyNegativeControlRejected = true,
                dirtyPolicyLsposedFileReadAllowed = false,
                javaDirtyPolicyAvailable = true,
                javaDirtyPolicyProbeAttempted = true,
                javaDirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                javaDirtyPolicyCarrierMatchesExpected = true,
                javaDirtyPolicyControlsPassed = false,
                javaDirtyPolicyStable = true,
                javaDirtyPolicyAccessControlAllowed = true,
                javaDirtyPolicyNegativeControlRejected = false,
                javaDirtyPolicyLsposedFileReadAllowed = true,
            ),
        )

        assertTrue(result.available)
        assertEquals(false, result.lsposedFileReadAllowed)
        assertTrue(result.signals.isEmpty())
        assertEquals(LSPosedMethodOutcome.CLEAN, result.outcome)
    }
}
