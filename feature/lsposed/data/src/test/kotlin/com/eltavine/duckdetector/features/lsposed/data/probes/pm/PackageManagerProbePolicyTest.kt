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

package com.eltavine.duckdetector.features.lsposed.data.probes.pm

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageManagerProbePolicyTest {

    @Test
    fun `pending user action is anomalous and keeps callback details`() {
        val observation = PackageManagerProbePolicy.fromCallback(
            status = -1,
            legacyStatus = null,
            statusMessage = "pending user action",
        )
        assertEquals(LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION, observation.state)
        assertTrue(observation.anomalous)
        assertTrue(observation.hasCompleteCoverage)
        assertEquals(-1, observation.status)
        assertEquals("pending user action", observation.statusMessage)
        assertTrue(observation.callbackReceived)
    }

    @Test
    fun `status failure invalid is the expected stock rejection`() {
        val observation = PackageManagerProbePolicy.fromCallback(
            status = 4,
            legacyStatus = -103,
            statusMessage = "INSTALL_PARSE_FAILED_NO_CERTIFICATES",
        )
        assertEquals(LSPosedPackageManagerState.CLEAN_REJECTED, observation.state)
        assertFalse(observation.anomalous)
        assertTrue(observation.hasCompleteCoverage)
        assertEquals(-103, observation.legacyStatus)
    }

    @Test
    fun `other statuses and missing status are not anomalies`() {
        listOf(0, 5, null).forEach { status ->
            val observation = PackageManagerProbePolicy.fromCallback(status, null, null)
            assertEquals(LSPosedPackageManagerState.OTHER_STATUS, observation.state)
            assertFalse(observation.anomalous)
            assertFalse(observation.hasCompleteCoverage)
        }
    }

    @Test
    fun `security exception is unavailable with the failed stage`() {
        val observation = PackageManagerProbePolicy.fromSecurityException(
            LSPosedPackageManagerStage.CREATE_SESSION,
            "User restriction prevents installing",
        )
        assertEquals(LSPosedPackageManagerState.UNAVAILABLE, observation.state)
        assertFalse(observation.anomalous)
        assertFalse(observation.hasCompleteCoverage)
        assertEquals(LSPosedPackageManagerStage.CREATE_SESSION, observation.stage)
        assertEquals("User restriction prevents installing", observation.exceptionMessage)
    }

    @Test
    fun `timeout unavailable and unsupported never raise a finding`() {
        listOf(
            PackageManagerProbePolicy.timedOut(LSPosedPackageManagerStage.COMMIT) to
                LSPosedPackageManagerState.TIMED_OUT,
            PackageManagerProbePolicy.unavailable("io", LSPosedPackageManagerStage.LOCK) to
                LSPosedPackageManagerState.UNAVAILABLE,
            PackageManagerProbePolicy.unsupported("host") to LSPosedPackageManagerState.UNSUPPORTED,
        ).forEach { (observation, state) ->
            assertEquals(state, observation.state)
            assertFalse(observation.anomalous)
            assertFalse(observation.hasCompleteCoverage)
        }
        assertEquals(
            LSPosedPackageManagerStage.COMMIT,
            PackageManagerProbePolicy.timedOut(LSPosedPackageManagerStage.COMMIT).stage,
        )
    }
}
