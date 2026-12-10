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
package com.eltavine.duckdetector.capability.bindertiming.data

/**
 * Exact NativeTest checker.cpp TestTransaction/InitTransactions parcel shapes.
 *
 * The actual transactions are issued by the detector-owned native timing sampler.
 * SR/Pumpcin may be handled by third-party system_server hooks; a bounded
 * single-worker deadline and incomplete-coverage status protect the scanner.
 * The ratios are heuristic, not definitive identities of those frameworks.
 */
internal object NativeTestBinderTimingProtocol {
    const val ROUNDS = 20
    const val CALLS_PER_ROUND = 100
    const val ACTION = 2
    const val STRING_PAYLOAD = "hello world"

    data class Target(val name: String, val transaction: Int, val token: String,
                      val threshold: Double?)

    val control = Target("control", -1, "Default", null)
    val targets = mapOf(
        LegacyBinderTarget.LSPOSED to Target("LSPosed", 0x5f4c5350, "LSPosed", 1.4),
        LegacyBinderTarget.SUI to Target("Sui", 0x5f535549, "Default", 1.7),
        LegacyBinderTarget.SR to Target("SR", 0x5f5f5352, "Default", 1.4),
        LegacyBinderTarget.PUMPCIN to Target("Pumpcin", 1857388951, "LSBridge", 1.4),
    )

    fun orderFor(selected: Set<LegacyBinderTarget>): List<Target> {
        require(selected.isNotEmpty())
        return listOf(control) + LegacyBinderTarget.entries.filter { it in selected }.map(targets::getValue)
    }

    fun snapshotFor(selected: Set<LegacyBinderTarget>, samples: LongArray): BinderTimingSnapshot {
        val order = orderFor(selected)
        if (samples.size % order.size != 0 || samples.size > ROUNDS * order.size ||
            samples.any { it <= 0 }
        ) return BinderTimingSnapshot.unavailable("Invalid native Binder sample")
        val completed = samples.size / order.size
        val observed = order.mapIndexed { index, target ->
            target.name to List(completed) { round -> Batch(samples[round * order.size + index]) }
        }.toMap()
        val controls = observed.getValue(control.name)
        val totals = targets.filterKeys { it in selected }.mapValues { (_, target) -> observed.getValue(target.name) }
        val verdicts = evaluate(controls, totals).filterKeys { it in selected }
        val ratios = totals.mapValues { (_, batches) ->
            if (completed != ROUNDS) null else batches.sumOf { it.nanoseconds.toDouble() } /
                controls.sumOf { it.nanoseconds.toDouble() }
        }
        val raw = "JNI batches; frame-paced; raw round ns (" + order.joinToString("/") { it.name } +
            "): " + (0 until completed).joinToString("; ") { round ->
                order.joinToString("/") { observed.getValue(it.name)[round].nanoseconds.toString() }
            }
        return BinderTimingSnapshot(completed, completed, ratios, verdicts, rawDetail = raw)
    }

    data class Batch(val nanoseconds: Long, val calls: Int = CALLS_PER_ROUND)

    /**
     * Each 100-transaction batch contributes its total elapsed duration;
     * NativeTest divides the 20-batch sums, it does not use a median or
     * interleaved single transactions. Strict > thresholds only.
     *
     * Null = incomplete/uncomparable, never "below threshold".
     */
    fun evaluate(
        controls: List<Batch>,
        candidates: Map<LegacyBinderTarget, List<Batch>>,
    ): Map<LegacyBinderTarget, Boolean?> {
        fun sum(batches: List<Batch>?): Double? {
            if (batches?.size != ROUNDS || batches.any {
                it.calls != CALLS_PER_ROUND || it.nanoseconds <= 0L
            }) return null
            return batches.sumOf { it.nanoseconds.toDouble() }.takeIf {
                it.isFinite() && it > 0.0
            }
        }
        val baseline = sum(controls)
        return LegacyBinderTarget.entries.associateWith { target ->
            val total = sum(candidates[target])
            if (baseline == null || total == null) null
            else target.exceeds(total / baseline)
        }
    }
}
