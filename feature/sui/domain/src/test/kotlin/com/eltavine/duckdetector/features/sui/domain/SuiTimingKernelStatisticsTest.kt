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

package com.eltavine.duckdetector.features.sui.domain

import org.junit.Assert.*
import org.junit.Test

class SuiTimingKernelStatisticsTest {
    private fun blocks(target: Long = 1000, control: Long = 1000): List<List<SuiTimingKernelStatistics.PairSample>> =
        List(12) {
            buildList {
                for (cmp in 0..2) repeat(80) { index ->
                    val first = if (cmp == 2) control else target
                    val second = control
                    add(SuiTimingKernelStatistics.PairSample(cmp,index % 2 == 1,first,second))
                }
            }
        }

    @Test fun `no device fingerprint means no calibration`() {
        assertNull(SuiTimingKernelStatistics.calibrationFor("unknown", "unknown"))
        assertNull(SuiTimingKernelStatistics.calibrationFor("unknown-profile", "different build"))
    }

    @Test fun `complete blocks produce all nine signed statistics`() {
        val result = SuiTimingKernelStatistics.analyze(blocks(),null)
        assertEquals(12,result.blockEstimates.size)
        assertTrue(result.blockEstimates.all { it.size == 9 && it.all(Double::isFinite) })
        assertEquals(6,result.features.size)
        assertNull(result.marginalScore)
        assertFalse(result.candidateExceeded)
    }

    @Test fun `strict calibrated threshold and joint is diagnostic`() {
        val raw = blocks()
        val first = SuiTimingKernelStatistics.analyze(raw,null)
        val zeroCalibration = SuiTimingKernelStatistics.Calibration("test","test",
            first.features, List(6) { 1.0 },0.0,52)
        val same = SuiTimingKernelStatistics.analyze(raw,zeroCalibration)
        assertEquals(0.0,same.marginalScore!!,1e-10)
        assertFalse(same.candidateExceeded)
        val permissive = zeroCalibration.copy(marginalCutoff=-0.0001)
        assertTrue(SuiTimingKernelStatistics.analyze(raw,permissive).candidateExceeded)
        val strict = zeroCalibration.copy(marginalCutoff=0.0001)
        assertFalse(SuiTimingKernelStatistics.analyze(raw,strict).candidateExceeded)
    }

    @Test fun `Python research U-statistic parity on deterministic paired trace`() {
        // Reference values independently calculated using a Python U-statistic
        // evaluator on the same deterministic synthetic paired trace.
        val synthetic = List(12) { block ->
            buildList {
                for (cmp in 0..2) repeat(80) { i ->
                    val reversed = i % 2 == 1
                    val first = 8000L + block * 31 + cmp * 37 + (i * 17) % 89 +
                        if (reversed) 13 else 0
                    val second = 8100L + block * 23 + cmp * 19 + (i * 23) % 131 +
                        if (reversed) 0 else 11
                    add(SuiTimingKernelStatistics.PairSample(cmp, reversed, first, second))
                }
            }
        }
        val analysis = SuiTimingKernelStatistics.analyze(synthetic, null)
        val firstBlock = listOf(0.08546881961230418, 0.10880101544786058,
            0.07063800261694997, 0.03265406365702461, 0.04498910430921765,
            0.03008662327129441, 0.21195930891294087, 0.3085815313853792,
            0.17903427418813056)
        val expectedFeatures = listOf(5.141376426948033, 5.382689265895122,
            4.950700001988678, 6.049595279053003,
            6.425123853193613, 5.880657640815768)
        for (i in 0..8) assertEquals("block kernel $i", firstBlock[i], analysis.blockEstimates[0][i], 1e-9)
        for (i in 0..5) assertEquals("feature $i", expectedFeatures[i], analysis.features[i], 1e-9)
        // Synthetic (non-device-specific) calibration exercises both family
        // LogSumExp scores independently of any private reference profile.
        val calibration = SuiTimingKernelStatistics.Calibration("synthetic", "test",
            List(6) { 0.0 }, List(6) { 1.0 }, 2.0, 1)
        val calibrated = SuiTimingKernelStatistics.analyze(synthetic, calibration)
        fun lse(values: List<Double>): Double {
            val maximum = values.maxOrNull()!!
            return maximum + kotlin.math.ln(values.sumOf { kotlin.math.exp(it - maximum) } / values.size)
        }
        assertEquals(lse(analysis.features.take(3)), calibrated.marginalScore!!, 1e-9)
        assertEquals(lse(analysis.features.drop(3)), calibrated.jointScore!!, 1e-9)
        assertTrue(calibrated.candidateExceeded)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `incomplete samples cannot be classified`() {
        SuiTimingKernelStatistics.analyze(blocks().dropLast(1),null)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid sampling comparisons cannot be classified`() {
        val bad = blocks().map { it.toMutableList() }
        bad[0][0] = SuiTimingKernelStatistics.PairSample(9,false,100,100)
        SuiTimingKernelStatistics.analyze(bad,null)
    }
}
