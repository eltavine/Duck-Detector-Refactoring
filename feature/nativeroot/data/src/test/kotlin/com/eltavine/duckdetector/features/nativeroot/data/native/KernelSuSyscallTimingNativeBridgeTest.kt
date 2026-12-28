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

package com.eltavine.duckdetector.features.nativeroot.data.native

import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelSuSyscallTimingNativeBridgeTest {
    private val bridge = KernelSuSyscallTimingNativeBridge()
    private fun packet(
        count: Long,
        state: Long = 0,
        restored: Long = 1,
        controlAnomalies: Long = 12,
        attempts: Long = 1,
        freqStepped: Long = 0,
    ) = longArrayOf(
        2, state, count, 7, 1, restored, 19200000, 10000, 10000,
        controlAnomalies, attempts, freqStepped,
    )

    @Test fun strictThresholdAndOutcomes() {
        assertFalse(bridge.parse(packet(7000)).detected)
        assertTrue(bridge.parse(packet(7001)).detected)
        assertTrue(bridge.parse(packet(10000)).detected)
        assertEquals(10000, bridge.parse(packet(7001)).faccessatFailures)
        assertEquals(10000, bridge.parse(packet(7001)).fchownatFailures)
        assertEquals(12, bridge.parse(packet(7001)).controlAnomalies)
        assertEquals(1, bridge.parse(packet(7001)).attempts)
    }

    @Test fun unrelatedFailureDoesNotErasePositiveEvidence() {
        assertTrue(bridge.parse(packet(7001, restored = 0)).detected)
        assertFalse(bridge.parse(packet(7001, state = 2)).detected)
        assertEquals(KernelSuSyscallTimingState.UNSUPPORTED, bridge.parse(packet(0, state = 1)).state)
    }

    @Test fun frequencyStepOrUnstableControlStaysInconclusiveNotPositive() {
        val observation = bridge.parse(
            packet(count = 8114, state = 3, controlAnomalies = 7067, attempts = 3, freqStepped = 1),
        )
        assertEquals(KernelSuSyscallTimingState.INCONCLUSIVE, observation.state)
        assertFalse(observation.detected)
        assertTrue(observation.frequencyStepped)
        assertEquals(7067, observation.controlAnomalies)
        assertTrue(observation.detail.contains("scaling_cur_freq"))
        assertTrue(observation.detail.contains("7067/1000"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun malformedCountIsRejected() {
        bridge.parse(packet(10001))
    }
}
