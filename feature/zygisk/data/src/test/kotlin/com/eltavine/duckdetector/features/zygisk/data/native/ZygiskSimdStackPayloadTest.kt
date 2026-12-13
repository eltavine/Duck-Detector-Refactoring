// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.data.native

import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import org.junit.Assert.*
import org.junit.Test

class ZygiskSimdStackPayloadTest {
    private val bridge = ZygiskNativeBridge()
    private fun payload(locators: String = "1", descriptors: String = "0") =
        "AVAILABLE=1\nSIMD_STACK_STATE=COLLECTED\nSIMD_STACK_LOCATORS=$locators\nSIMD_STACK_DESCRIPTORS=$descriptors"

    @Test fun oldPayloadAndUnsupportedStatesStayUnevaluated() {
        assertEquals(ZygiskSimdStackState.NOT_COLLECTED, bridge.parse("AVAILABLE=1").simdStack.state)
        val unsupported = bridge.parse("AVAILABLE=1\nSIMD_STACK_STATE=UNSUPPORTED").simdStack
        assertEquals(ZygiskSimdStackState.UNSUPPORTED, unsupported.state)
        assertFalse(unsupported.hasEvidence)
    }

    @Test fun validCountsSeparateLocatorFromDescriptorEvidence() {
        assertFalse(bridge.parse(payload()).simdStack.hasEvidence)
        assertTrue(bridge.parse(payload(descriptors = "1")).simdStack.hasEvidence)
    }

    @Test fun missingMalformedAndContradictoryCountsAreRejected() {
        listOf(payload("0"), payload("1", "2"), payload("-1"), payload("bad"),
            payload("99999999999999999999"), payload().replace("SIMD_STACK_LOCATORS=1", ""),
            payload().replace("COLLECTED", "UNSUPPORTED"),
        ).forEach { raw -> assertThrows(IllegalArgumentException::class.java) { bridge.parse(raw) } }
    }
}
