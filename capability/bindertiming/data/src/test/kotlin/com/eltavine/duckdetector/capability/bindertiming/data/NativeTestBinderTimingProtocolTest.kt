/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.eltavine.duckdetector.capability.bindertiming.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NativeTestBinderTimingProtocolTest {
    private val profile = NativeTestBinderTimingProtocol

    @Test fun exactOriginalTransactionCodesAndTokens() {
        assertEquals(20, profile.ROUNDS)
        assertEquals(100, profile.CALLS_PER_ROUND)
        assertEquals(2, profile.ACTION)
        assertEquals("hello world", profile.STRING_PAYLOAD)
        assertEquals(-1, profile.control.transaction)
        assertEquals("Default", profile.control.token)
        assertEquals(0x5f4c5350, profile.targets.getValue(LegacyBinderTarget.LSPOSED).transaction)
        assertEquals(0x5f535549, profile.targets.getValue(LegacyBinderTarget.SUI).transaction)
        assertEquals(0x5f5f5352, profile.targets.getValue(LegacyBinderTarget.SR).transaction)
        assertEquals("Default", profile.targets.getValue(LegacyBinderTarget.SR).token)
        assertEquals(1857388951, profile.targets.getValue(LegacyBinderTarget.PUMPCIN).transaction)
        assertEquals("LSBridge", profile.targets.getValue(LegacyBinderTarget.PUMPCIN).token)
    }

    @Test fun originalSumRatioAndStrictBoundary() {
        val controls = List(20) { NativeTestBinderTimingProtocol.Batch(100_000) }
        val ratio = mapOf(
            LegacyBinderTarget.LSPOSED to List(20) { NativeTestBinderTimingProtocol.Batch(140_000) },
            LegacyBinderTarget.SUI to List(20) { NativeTestBinderTimingProtocol.Batch(170_000) },
            LegacyBinderTarget.SR to List(20) { NativeTestBinderTimingProtocol.Batch(140_001) },
            LegacyBinderTarget.PUMPCIN to List(20) { NativeTestBinderTimingProtocol.Batch(140_001) },
        )
        val result = profile.evaluate(controls, ratio)
        assertEquals(false, result[LegacyBinderTarget.LSPOSED])
        assertEquals(false, result[LegacyBinderTarget.SUI])
        assertEquals(true, result[LegacyBinderTarget.SR])
        assertEquals(true, result[LegacyBinderTarget.PUMPCIN])
    }

    @Test fun incompleteOrWrongSizeBatchDoesNotCountAsNegative() {
        val controls = List(20) { NativeTestBinderTimingProtocol.Batch(100_000) }
        val result = profile.evaluate(controls, mapOf(
            LegacyBinderTarget.LSPOSED to List(19) { NativeTestBinderTimingProtocol.Batch(200_000) },
            LegacyBinderTarget.SR to List(20) { NativeTestBinderTimingProtocol.Batch(200_000, calls = 1) },
            LegacyBinderTarget.PUMPCIN to List(20) { NativeTestBinderTimingProtocol.Batch(200_000) },
        ))
        assertNull(result[LegacyBinderTarget.LSPOSED])
        assertNull(result[LegacyBinderTarget.SR])
        assertNull(result[LegacyBinderTarget.SUI])
        assertEquals(true, result[LegacyBinderTarget.PUMPCIN])
        val absentBaseline = profile.evaluate(emptyList(), mapOf(
            LegacyBinderTarget.PUMPCIN to List(20) { NativeTestBinderTimingProtocol.Batch(200_000) },
        ))
        assertNull(absentBaseline[LegacyBinderTarget.PUMPCIN])
    }

    @Test fun detectorTargetOrdersAreIndependent() {
        assertEquals(listOf("control", "Sui"),
            profile.orderFor(setOf(LegacyBinderTarget.SUI)).map { it.name })
        assertEquals(listOf("control", "LSPosed", "SR", "Pumpcin"),
            profile.orderFor(setOf(LegacyBinderTarget.LSPOSED, LegacyBinderTarget.SR, LegacyBinderTarget.PUMPCIN))
                .map { it.name })
    }


    @Test fun detectorSnapshotsUseIndependentControlsAndNeverClassifyOtherTargets() {
        val sui = setOf(LegacyBinderTarget.SUI)
        val lsp = setOf(LegacyBinderTarget.LSPOSED, LegacyBinderTarget.SR, LegacyBinderTarget.PUMPCIN)
        val suiSamples = LongArray(40) { if (it % 2 == 0) 100 else 171 }
        val lspSamples = LongArray(80) { if (it % 4 == 0) 200 else 280 }
        val s = profile.snapshotFor(sui, suiSamples)
        val l = profile.snapshotFor(lsp, lspSamples)
        assertEquals(sui, s.verdicts.keys)
        assertEquals(lsp, l.verdicts.keys)
        assertEquals(true, s.verdicts[LegacyBinderTarget.SUI])
        assertEquals(false, l.verdicts[LegacyBinderTarget.LSPOSED])
        assertEquals(false, l.coverageLimited)
        val broken = profile.snapshotFor(sui, longArrayOf(100, 0))
        assertEquals(true, broken.coverageLimited)
        assertEquals(false, l.coverageLimited)
        assertEquals(true, profile.snapshotFor(lsp, lspSamples.copyOf(76)).coverageLimited)
        assertNull(profile.snapshotFor(lsp, lspSamples.copyOf(76)).verdicts[LegacyBinderTarget.SR])
        assertEquals(true, s.detailFor(sui).contains("raw round ns (control/Sui)"))
        assertEquals(false, l.detailFor(lsp).contains("Sui"))
    }

}
