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
    private fun packet(count: Long, state: Long = 0, restored: Long = 1) =
        longArrayOf(1, state, count, 7, 1, restored, 19200000, 10000, 10000)

    @Test fun strictThresholdAndOutcomes() {
        assertFalse(bridge.parse(packet(7000)).detected)
        assertTrue(bridge.parse(packet(7001)).detected)
        assertTrue(bridge.parse(packet(10000)).detected)
        assertEquals(10000, bridge.parse(packet(7001)).faccessatFailures)
        assertEquals(10000, bridge.parse(packet(7001)).fchownatFailures)
    }

    @Test fun unrelatedFailureDoesNotErasePositiveEvidence() {
        assertTrue(bridge.parse(packet(7001, restored = 0)).detected)
        assertFalse(bridge.parse(packet(7001, state = 2)).detected)
        assertEquals(KernelSuSyscallTimingState.UNSUPPORTED, bridge.parse(packet(0, state = 1)).state)
    }

    @Test(expected = IllegalArgumentException::class)
    fun malformedCountIsRejected() {
        bridge.parse(packet(10001))
    }
}
