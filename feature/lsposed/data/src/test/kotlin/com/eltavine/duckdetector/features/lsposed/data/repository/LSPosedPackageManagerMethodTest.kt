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

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedPackageManagerMethodTest {

    @Test
    fun `anomalous pending user action emits one warning signal`() {
        val observation = LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION,
            status = -1,
            callbackReceived = true,
        )
        val signals = packageManagerSignal(observation)
        assertEquals(1, signals.size)
        val signal = signals.single()
        assertEquals("package_manager_validation_bypass", signal.id)
        assertEquals(LSPosedProbe.PACKAGE_MANAGER, signal.probe)
        assertEquals(LSPosedSignalSeverity.WARNING, signal.severity)
        assertEquals("Pending user action (-1)", signal.value)
        assertTrue(signal.detail.contains("does not identify LSPosed"))
        assertTrue(signal.detail.contains("status=-1"))
        assertTrue(signal.detail.contains("callback=received"))
        val method = packageManagerMethod(observation)
        assertEquals("Pending user action (-1)", method.summary)
        assertEquals(lsposedText(LSPosedCopyKey.SL_PACKAGE_MANAGER), signal.copy?.label)
        assertEquals(lsposedText(LSPosedCopyKey.MS_PM_PENDING), signal.copy?.value)
        assertEquals(lsposedText(LSPosedCopyKey.ML_PACKAGE_MANAGER), method.copy?.label)
        assertEquals(signal.copy?.value, method.copy?.summary)
    }

    @Test
    fun `security exception is unavailable with stage and emits no signal`() {
        val observation = LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.UNAVAILABLE,
            stage = LSPosedPackageManagerStage.CREATE_SESSION,
            exceptionMessage = "User restriction prevents installing",
        )
        assertTrue(packageManagerSignal(observation).isEmpty())
        assertFalse(observation.anomalous)
        assertFalse(observation.hasCompleteCoverage)
        assertEquals("Unavailable", packageManagerMethod(observation).summary)
        val method = packageManagerMethod(observation)
        val detail = method.detail
        val evidence = "state=UNAVAILABLE stage=CREATE_SESSION exception=User restriction prevents installing"
        assertEquals(lsposedText(LSPosedCopyKey.MD_PACKAGE_MANAGER, lsposedLiteral(evidence)), method.copy?.detail)
        assertTrue(detail.contains("stage=CREATE_SESSION"))
        assertTrue(detail.contains("exception=User restriction prevents installing"))
    }

    @Test
    fun `clean rejected and non anomalous states emit no signal`() {
        val clean = LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.CLEAN_REJECTED,
            status = 4,
            legacyStatus = -103,
            callbackReceived = true,
        )
        assertTrue(packageManagerSignal(clean).isEmpty())
        assertTrue(clean.hasCompleteCoverage)
        assertEquals("Expected rejection (4)", packageManagerMethod(clean).summary)
        assertTrue(packageManagerMethod(clean).detail.contains("legacy_status=-103"))
        assertTrue(packageManagerMethod(clean).detail.contains("not LSPosed identification"))
        listOf(
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.OTHER_STATUS, status = 0),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.TIMED_OUT, timedOut = true),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.UNAVAILABLE),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.UNSUPPORTED),
        ).forEach { observation ->
            assertTrue(packageManagerSignal(observation).isEmpty())
            assertFalse(observation.anomalous)
            assertFalse(observation.hasCompleteCoverage)
        }
    }
}
