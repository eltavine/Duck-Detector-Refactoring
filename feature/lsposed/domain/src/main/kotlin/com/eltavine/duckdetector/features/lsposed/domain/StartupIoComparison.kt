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

package com.eltavine.duckdetector.features.lsposed.domain

/** Descriptive ranks against projected controls, not independent trials. Each tie adds half a win. */
data class StartupIoComparison(
    val state: StartupIoState,
    val firstQuartile: Double,
    val median: Double,
    val thirdQuartile: Double,
    val upperFence: Double,
    val projectedMaximum: Long,
    val wins: Int,
    val ties: Int,
    val comparisons: Int,
) {
    val reviewBoundary: Double get() = maxOf(upperFence, projectedMaximum.toDouble())
    val superiority: Double get() = (wins + 0.5 * ties) / comparisons
}

/**
 * Calibration supplies only the normal difference between roles.
 * The isolated side of the current scan supplies the local level and spread.
 */
class StartupIoReference(val name: String, writeDeltas: List<Long>) {
    private val offsets = writeDeltas.sorted()
    private val observedRange = if (offsets.isEmpty()) LongRange.EMPTY else offsets.first()..offsets.last()
    val size: Int get() = offsets.size

    internal fun compare(pairs: List<StartupIoPair>): StartupIoComparison? {
        if (size !in 3..MAX_OFFSETS || pairs.size != LSPosedStartupIo.PAIR_COUNT) return null
        val projected = ArrayList<Long>(size * pairs.size)
        for (pair in pairs) for (offset in offsets) {
            val value = try {
                Math.addExact(pair.isolated.syscw, offset)
            } catch (_: ArithmeticException) {
                return null
            }
            // Preserve exact quarter-count interpolation and fence arithmetic in Double.
            if (value !in 1..MAX_EXACT_WRITES || pair.ordinary.syscw > MAX_EXACT_WRITES) return null
            projected += value
        }
        projected.sort()
        val q1 = projected.quartile(1)
        val q3 = projected.quartile(3)
        val upperFence = q3 + 1.5 * (q3 - q1)
        var wins = 0
        var ties = 0
        for (pair in pairs) for (normal in projected) {
            when {
                pair.ordinary.syscw > normal -> wins++
                pair.ordinary.syscw == normal -> ties++
            }
        }
        val comparisons = pairs.size * projected.size
        val state = when {
            // Require full rank separation and an outlier on every cold start. A shift in the
            // isolated controls can widen the fence even when all three paired gaps are equal.
            q1 == q3 -> StartupIoState.INCONCLUSIVE
            wins == comparisons && pairs.all { it.ordinary.syscw > upperFence } -> StartupIoState.REVIEW
            pairs.all { it.writeDelta in observedRange } -> StartupIoState.NO_MATCH
            else -> StartupIoState.INCONCLUSIVE
        }
        return StartupIoComparison(
            state = state,
            firstQuartile = q1,
            median = projected.quartile(2),
            thirdQuartile = q3,
            upperFence = upperFence,
            projectedMaximum = projected.last(),
            wins = wins,
            ties = ties,
            comparisons = comparisons,
        )
    }

    // Linear interpolation on the inclusive sample grid, index (n - 1) * p.
    private fun List<Long>.quartile(k: Int): Double {
        val scaled = (size - 1) * k
        val i = scaled / 4
        return this[i] + (this[i + 1] - this[i]) * (scaled % 4 / 4.0)
    }

    private companion object {
        // Bound the projected array and keep all pairwise comparison counts representable.
        const val MAX_OFFSETS = 4096
        const val MAX_EXACT_WRITES = 1L shl 49
    }
}
