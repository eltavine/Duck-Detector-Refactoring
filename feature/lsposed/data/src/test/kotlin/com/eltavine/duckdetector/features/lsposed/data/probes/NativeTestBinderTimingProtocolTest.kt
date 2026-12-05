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

import com.eltavine.duckdetector.capability.bindertiming.data.LegacyBinderTarget
import org.junit.Assert.assertEquals
import org.junit.Test

class NativeTestBinderTimingProtocolTest {
    @Test fun `original SR and Pumpcin positive ratios create detector danger signals`() {
        val verdicts = mapOf(
            LegacyBinderTarget.SR to true,
            LegacyBinderTarget.PUMPCIN to true,
            LegacyBinderTarget.SUI to true,
        )
        val ratios = mapOf(
            LegacyBinderTarget.SR to 1.51,
            LegacyBinderTarget.PUMPCIN to 1.72,
            LegacyBinderTarget.SUI to 2.0,
        )
        val signals = NativeTestBinderTransactionProbe.classifyRatios(ratios, verdicts)
        assertEquals(2, signals.size)
        assertEquals(
            setOf("nativetest_transaction_sr", "nativetest_transaction_pumpcin"),
            signals.map { it.id }.toSet(),
        )
        assertEquals(
            setOf(com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity.DANGER),
            signals.map { it.severity }.toSet(),
        )
    }


}
