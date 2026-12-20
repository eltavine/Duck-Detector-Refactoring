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

package com.eltavine.duckdetector.features.zygisk.domain

import kotlin.math.abs

enum class StartupIoState {
    UNSUPPORTED, UNAVAILABLE, UNCALIBRATED, INCONCLUSIVE, NO_MATCH, NAME_RESPONSE, SHORT_WRITES,
}

data class StartupReading(
    val reads: Long,
    val writes: Long,
    val writtenBytes: Long?,
    val nameBytes: Int,
) {
    // Preserve exact differences and boundaries even on malformed input.
    internal val valid: Boolean
        get() = reads in 1..MAX_EXACT && writes in 1..MAX_EXACT &&
            writtenBytes != null && writtenBytes in 1..MAX_EXACT && nameBytes > 0

    // Android 15 Looper::wake writes a uint64_t. This projection cancels any
    // extra eight-byte writes without assuming how many came from Looper.
    val residual: Long? get() = if (valid) requireNotNull(writtenBytes) - Long.SIZE_BYTES * writes else null

    private companion object {
        const val MAX_EXACT = 1L shl 48
    }
}

data class StartupPair(val ordinary: StartupReading, val isolated: StartupReading)

data class WriteControl(val writes: Long, val bytes: Long) {
    internal val residual: Long get() = bytes - Long.SIZE_BYTES * writes
}

data class StartupReference(
    val name: String,
    val ordinary: List<WriteControl>,
    val isolated: List<WriteControl>,
)

data class WriteComparison(
    val range: LongRange,
    val residuals: List<Long>,
    val oppositeMad: Long,
    val wins: Int,
    val ties: Int,
    val comparisons: Int,
    val minimum: Long,
    val withinControls: Boolean,
) {
    val boundary: Long get() = range.last + oppositeMad
    val elevated: Boolean get() = wins == comparisons && minimum > boundary
    val rank: Double get() = (wins + 0.5 * ties) / comparisons
}

data class StartupStep(val extraNameBytes: Int, val extraResidual: Long)

class ZygiskStartupIo(
    val pairs: List<StartupPair>,
    val error: String? = null,
    supported: Boolean = true,
    reference: StartupReference? = null,
) {
    private val ordinary = pairs.map { it.ordinary }
    private val isolated = pairs.map { it.isolated }.sortedBy { it.nameBytes }
    private val complete = supported && error == null && pairs.size == 3 &&
        pairs.all { it.ordinary.valid && it.isolated.valid }
    val referenceName: String? = reference?.name
    val steps: List<StartupStep> = if (complete) isolated.zipWithNext { a, b ->
        StartupStep(b.nameBytes - a.nameBytes, requireNotNull(b.residual) - requireNotNull(a.residual))
    } else emptyList()
    val ordinaryComparison: WriteComparison? = if (complete) reference?.ordinary?.compare(ordinary, isolated) else null
    val isolatedComparison: WriteComparison? = if (complete) reference?.isolated?.compare(isolated, ordinary) else null
    val state: StartupIoState = when {
        !supported -> StartupIoState.UNSUPPORTED
        !complete -> StartupIoState.UNAVAILABLE
        reference == null -> StartupIoState.UNCALIBRATED
        ordinaryComparison == null || isolatedComparison == null -> StartupIoState.UNAVAILABLE
        else -> classify(ordinaryComparison, isolatedComparison)
    }
    val hasEvidence: Boolean get() = state == StartupIoState.NAME_RESPONSE || state == StartupIoState.SHORT_WRITES
    val limited: Boolean get() = !hasEvidence && state != StartupIoState.NO_MATCH && state != StartupIoState.UNSUPPORTED

    private fun classify(normal: WriteComparison, sandbox: WriteComparison): StartupIoState {
        val control = ordinary.first()
        if (steps.any { it.extraNameBytes <= 0 } ||
            ordinary.any { it.nameBytes != control.nameBytes || it.residual != control.residual }
        ) return StartupIoState.INCONCLUSIVE

        val flat = steps.all { it.extraResidual == 0L }
        if (normal.elevated && sandbox.elevated) {
            if (steps.all { it.extraResidual == it.extraNameBytes.toLong() }) return StartupIoState.NAME_RESPONSE
            // Repeated full scans also change the ordinary byte level on stock.
            // Only the isolated residual has a stable absolute reference.
            if (flat && requireNotNull(isolated.first().residual) < sandbox.residuals.first()) {
                return StartupIoState.SHORT_WRITES
            }
        }
        return if (flat && normal.withinControls && sandbox.withinControls) {
            StartupIoState.NO_MATCH
        } else StartupIoState.INCONCLUSIVE
    }
}

private fun List<WriteControl>.compare(
    current: List<StartupReading>,
    opposite: List<StartupReading>,
): WriteComparison? {
    if (size !in 4..4096 || any { it.writes !in 1..Int.MAX_VALUE.toLong() || it.bytes !in 1..Int.MAX_VALUE.toLong() }) {
        return null
    }
    val baseline = map { it.writes }.sorted()
    if (baseline.first() == baseline.last()) return null
    // A common shift affects both roles. Only use the other role's dispersion
    // to widen the baseline, since its level can contain the very same signal.
    val median = opposite.map { it.writes }.sorted()[1]
    val mad = opposite.map { abs(it.writes - median) }.sorted()[1]
    // The ordinary role has distinct startup modes. Combining one mode's
    // residual with another mode's count range would invent a normal pair.
    val ranges = groupBy { it.residual }.mapValues { (_, group) ->
        group.minOf { it.writes }..group.maxOf { it.writes }
    }
    return WriteComparison(
        range = baseline.first()..baseline.last(),
        residuals = ranges.keys.sorted(),
        oppositeMad = mad,
        wins = current.sumOf { reading -> baseline.count { it < reading.writes } },
        ties = current.sumOf { reading -> baseline.count { it == reading.writes } },
        comparisons = size * current.size,
        minimum = current.minOf { it.writes },
        withinControls = current.all { reading ->
            ranges[reading.residual]?.contains(reading.writes) == true
        },
    )
}
