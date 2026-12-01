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

import android.os.Handler
import android.os.Looper
import android.view.Choreographer
import androidx.annotation.Keep
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity

/**
 * NativeTest InitTransactions: real Binder transactions for all four targets
 * and a shared control, each with the exact original payload, 100 calls per
 * batch and 20 rounds. Every invocation is a fresh sample; incomplete
 * rounds are never reused or classified clean.
 */
internal object NativeTestBinderTransactionProbe {
    private val profile = NativeTestBinderTimingProtocol
    private val order = listOf(profile.control) + listOf(
        LegacyBinderTarget.LSPOSED, LegacyBinderTarget.SUI,
        LegacyBinderTarget.SR, LegacyBinderTarget.PUMPCIN,
    ).map(profile.targets::getValue)
    // Original protocol sends 10,000 synchronous Binder calls. Use a
    // per-probe 5s budget without relaxing the 1.5s default of other probes.
    private const val TIMEOUT_MS = 5_000L
    private val worker = BoundedBinderCall<LegacyBinderObservation>(
        unavailable = { reason -> LegacyBinderObservation("Unavailable", reason, coverageLimited = true) },
        timeoutMillis = TIMEOUT_MS,
    )
    fun run(): LegacyBinderObservation {
        // Android System.nanoTime uses CLOCK_MONOTONIC (libcore System.c).
        // Start the native deadline before worker admission, never later than
        // the bounded caller's deadline.
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS)
        return worker.run { expired ->
            if (!DuckDetectorNativeLibrary.isLoaded) return@run LegacyBinderObservation(
                "Unavailable", DuckDetectorNativeLibrary.loadFailureDetail, coverageLimited = true,
            )
            val samples = try {
                nativeCollect(
                    order.map { it.transaction }.toIntArray(),
                    order.map { it.token }.toTypedArray(),
                    FrameGate(expired),
                    deadlineNanos,
                )
            } catch (failure: LinkageError) {
                return@run LegacyBinderObservation(
                    "Unavailable", PlatformFailureName.of(failure), coverageLimited = true,
                )
            } ?: return@run LegacyBinderObservation(
                "Unavailable", "Original JNI transaction setup unavailable", coverageLimited = true,
            )
            if (samples.size % order.size != 0 || samples.size > profile.ROUNDS * order.size ||
                samples.any { it <= 0 }
            ) return@run LegacyBinderObservation(
                "Unavailable", "Invalid native Binder sample", coverageLimited = true,
            )
            val completed = samples.size / order.size
            val observed = order.mapIndexed { index, target ->
                target.name to List(completed) { round ->
                    NativeTestBinderTimingProtocol.Batch(samples[round * order.size + index])
                }
            }.toMap()
            val controls = observed.getValue(profile.control.name)
            val totals = profile.targets.mapValues { (_, target) -> observed.getValue(target.name) }
            val verdicts = profile.evaluate(controls, totals)
            val ratios = profile.targets.mapValues { (_, target) ->
                val batches = observed.getValue(target.name)
                if (completed != profile.ROUNDS) null
                else batches.sumOf { it.nanoseconds.toDouble() } /
                    controls.sumOf { it.nanoseconds.toDouble() }
            }
            val detail = "NativeTest original activity Binder: " +
                completed + "/" + profile.ROUNDS + " complete rounds; " +
                profile.CALLS_PER_ROUND + " transacts/batch; action=" + profile.ACTION + "; " +
                "new rounds this scan=" + completed + "; " +
                profile.targets.entries.joinToString { (target, config) ->
                    config.name + "=" + (ratios[target]?.toString() ?: "pending") +
                        " (>" + config.threshold + ")"
                } + "; JNI batches; frame-paced; raw round ns (" +
                order.joinToString("/") { it.name } + "): " +
                (0 until completed).joinToString("; ") { round ->
                    order.joinToString("/") { observed.getValue(it.name)[round].nanoseconds.toString() }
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

    // NativeTest performs one complete round per render-loop invocation.
    // The dashboard is not a NativeActivity; wait for actual frame events
    // rather than a fixed sleep, without executing Binder calls on the UI thread.
    @Keep
    private class FrameGate(private val expired: () -> Boolean) {
        @Keep
        fun allowBatch(): Boolean = !expired()

        @Keep
        fun nextFrame(): Boolean {
            if (expired()) return false
            val handler = Handler(Looper.getMainLooper())
            val latch = CountDownLatch(1)
            val callback = Choreographer.FrameCallback { latch.countDown() }
            if (!handler.post {
                    if (!expired()) Choreographer.getInstance().postFrameCallback(callback)
                }
            ) return false
            try {
                while (!expired()) {
                    if (latch.await(50, TimeUnit.MILLISECONDS)) return !expired()
                }
                return false
            } finally {
                handler.post { Choreographer.getInstance().removeFrameCallback(callback) }
            }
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

    private external fun nativeCollect(
        transactions: IntArray,
        tokens: Array<String>,
        gate: FrameGate,
        deadlineNanos: Long,
    ): LongArray?
}
