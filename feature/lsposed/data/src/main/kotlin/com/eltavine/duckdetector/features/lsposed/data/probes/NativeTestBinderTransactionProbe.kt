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

import android.os.IBinder
import android.os.Parcel
import android.os.SystemClock
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity

/**
 * NativeTest InitTransactions: real Binder transactions for all four targets
 * and a shared control, each with the exact original payload, 100 calls per
 * batch and 20 rounds. A slow Binder may take multiple foreground scans to
 * finish. An incomplete round is never added or classified clean.
 */
internal object NativeTestBinderTransactionProbe {
    private val profile = NativeTestBinderTimingProtocol
    private val order = listOf(profile.control) + listOf(
        LegacyBinderTarget.LSPOSED, LegacyBinderTarget.SUI,
        LegacyBinderTarget.SR, LegacyBinderTarget.PUMPCIN,
    ).map(profile.targets::getValue)
    // Original protocol sends 10,000 synchronous Binder calls. Use a
    // per-probe 5s budget without relaxing the 1.5s default of other probes.
    private val worker = BoundedBinderCall<LegacyBinderObservation>(
        unavailable = { reason -> LegacyBinderObservation("Unavailable", reason, coverageLimited = true) },
        timeoutMillis = 5_000L,
    )
    private var service: IBinder? = null
    private val observed = linkedMapOf<String, MutableList<NativeTestBinderTimingProtocol.Batch>>()
    private var completed = 0

    fun run(): LegacyBinderObservation = worker.run { expired ->
        val binder = HiddenServiceManager.getService("activity").getOrNull()
            ?: return@run LegacyBinderObservation("Unavailable", "Activity service unavailable", coverageLimited = true)
        synchronized(observed) {
            // BinderProxy Java identities are not guaranteed to remain the
            // same on every lookup. Pin the live remote Binder across scans;
            // reset only when the previous remote has died.
            val activeBinder = service?.takeIf { it.isBinderAlive } ?: binder.also {
                observed.clear()
                order.forEach { target -> observed[target.name] = mutableListOf() }
                service = it
                completed = 0
            }
            val completedBeforeScan = completed
            while (completed < profile.ROUNDS && !expired()) {
                val round = mutableMapOf<String, NativeTestBinderTimingProtocol.Batch>()
                for (target in order) {
                    if (expired()) break
                    val batch = try {
                        measure(activeBinder, target, expired)
                    } catch (exception: Exception) {
                        return@run LegacyBinderObservation(
                            "Unavailable",
                            "Original " + target.name + " transaction failed at " +
                                completed + "/" + profile.ROUNDS + " rounds: " +
                                PlatformFailureName.of(exception) + "; no negative result inferred",
                            coverageLimited = true,
                        )
                    }
                    if (batch == null) break
                    round[target.name] = batch
                }
                if (round.size != order.size) break
                order.forEach { observed.getValue(it.name).add(round.getValue(it.name)) }
                completed++
            }

            val controls = observed.getValue(profile.control.name)
            val totals = profile.targets.mapValues { (_, target) -> observed.getValue(target.name) }
            val verdicts = profile.evaluate(controls, totals)
            val ratios = profile.targets.mapValues { (_, target) ->
                val samples = observed.getValue(target.name)
                if (controls.size != profile.ROUNDS || samples.size != profile.ROUNDS) null
                else samples.sumOf { it.nanoseconds.toDouble() } /
                    controls.sumOf { it.nanoseconds.toDouble() }
            }
            val detail = "NativeTest original activity Binder: " +
                completed + "/" + profile.ROUNDS + " complete rounds; " +
                profile.CALLS_PER_ROUND + " transacts/batch; action=" + profile.ACTION + "; " +
                "new rounds this scan=" + (completed - completedBeforeScan) + "; " +
                (if (completedBeforeScan == profile.ROUNDS) "Reused completed lifetime sample; " else "") +
                profile.targets.entries.joinToString { (target, config) ->
                    config.name + "=" + (ratios[target]?.toString() ?: "pending") +
                        " (>" + config.threshold + ")"
                }
            val signals = classifyRatios(ratios, verdicts)
            LegacyBinderObservation(
                summary = when {
                    signals.isNotEmpty() -> "NativeTest Binder timing anomaly (" + signals.size + ")"
                    completed == profile.ROUNDS -> "Original Binder timing thresholds not exceeded"
                    else -> "Original Binder timing " + completed + "/" + profile.ROUNDS + " rounds"
                },
                detail = detail,
                outcome = when {
                    signals.isNotEmpty() -> LSPosedMethodOutcome.DETECTED
                    completed == profile.ROUNDS -> LSPosedMethodOutcome.CLEAN
                    else -> LSPosedMethodOutcome.SUPPORT
                },
                signals = signals,
                coverageLimited = completed != profile.ROUNDS,
            )
        }
    }

    internal fun classifyRatios(
        ratios: Map<LegacyBinderTarget, Double?>,
        verdicts: Map<LegacyBinderTarget, Boolean?>,
    ): List<LSPosedSignal> = profile.targets.mapNotNull { (target, config) ->
        if (verdicts[target] != true || ratios[target] == null) null
        else LSPosedSignal(
            id = "nativetest_transaction_" + target.name.lowercase(),
            probe = LSPosedProbe.BINDER,
            label = config.name + " original Binder timing",
            value = "ratio=" + ratios.getValue(target) + " > " + config.threshold,
            group = LSPosedSignalGroup.BINDER,
            severity = LSPosedSignalSeverity.DANGER,
            detail = "NativeTest FindTransactions: actual 20x100 activity Binder calls, " +
                "including control, action=2, original token, string and strong Binder; " +
                "threshold exceeded for " + config.name + ". Timing remains heuristic evidence.",
        )
    }

    private fun measure(
        binder: IBinder,
        target: NativeTestBinderTimingProtocol.Target,
        expired: () -> Boolean,
    ): NativeTestBinderTimingProtocol.Batch? {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInterfaceToken(target.token)
            data.writeInt(profile.ACTION)
            data.writeString(profile.STRING_PAYLOAD)
            data.writeStrongBinder(binder)
            val start = SystemClock.elapsedRealtimeNanos()
            repeat(profile.CALLS_PER_ROUND) {
                if (expired()) return null
                // Like NativeTest, time handled and unhandled transactions.
                binder.transact(target.transaction, data, reply, 0)
            }
            val elapsed = SystemClock.elapsedRealtimeNanos() - start
            return if (elapsed > 0) NativeTestBinderTimingProtocol.Batch(elapsed) else null
        } finally {
            reply.recycle()
            data.recycle()
        }
    }
}
