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

package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PtyBinderObservationTest {
    private val control = "package:/data/app/example/base.apk\n"
    @Test fun samePackageOutputPreservesNativeTestPermissionLoopholePositive() {
        val result = PtyBinderObservation.classify(control, control.replace("\n", "\r\n"), null, false)
        assertEquals(NativeRootFindingSeverity.DANGER, result.severity)
        assertEquals("Detected", result.value)
    }
    @Test fun rejectionRequiresRepeatedControl() {
        assertEquals("Rejected", PtyBinderObservation.classify(control, null, control, true).value)
        assertEquals("Unavailable", PtyBinderObservation.classify(control, null, null, true).value)
        assertEquals("Unavailable", PtyBinderObservation.classify(control, null, "denied", true).value)
    }
    @Test fun completedTransactionIsPositiveEvenWhenOutputDoesNotMatch() {
        for (candidate in listOf("", "SecurityException", "package:/other/base.apk")) {
            assertEquals(NativeRootFindingSeverity.DANGER,
                PtyBinderObservation.classify(control, candidate, null, false).severity)
        }
        assertEquals("Unavailable", PtyBinderObservation.classify(control, null, null, false).value)
        assertEquals("Unavailable", PtyBinderObservation.classify("denied", control, null, false).value)
    }
    @Test fun lateCompletedPositiveSurvivesUnavailableOrRejectedScan() {
        val positive = PtyBinderObservation.classify(control, "", null, false)
        val unavailable = PtyBinderObservation.classify(control, null, null, false)
        val rejected = PtyBinderObservation.classify(control, null, control, true)
        for (current in listOf(unavailable, rejected)) {
            val retained = PtyBinderObservation.retainPositive(current, positive)
            assertEquals(NativeRootFindingSeverity.DANGER, retained.severity)
            assertTrue(retained.detail.contains("current observation: " + current.value))
        }
        assertEquals(unavailable, PtyBinderObservation.retainPositive(unavailable, null))
        assertEquals(positive, PtyBinderObservation.retainPositive(positive, positive))
    }
}
