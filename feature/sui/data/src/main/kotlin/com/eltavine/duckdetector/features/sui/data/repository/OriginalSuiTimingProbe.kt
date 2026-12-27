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

package com.eltavine.duckdetector.features.sui.data.repository

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import java.util.Random
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.TimingWorkerGate
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiTimingKernelStatistics
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState

/**
 * An App-UID-only, read-only timing experiment against the ActivityManager Binder.
 *
 * All requests use the same Parcel payload. _SUI uses GET_BINDER (no privilege
 * escalation), and both controls are intentionally unimplemented transaction
 * codes adjacent to _SUI. The paired statistic is experimental evidence, not a confirmed endpoint.
 */
internal object OriginalSuiTimingProbe {
    const val LABEL = "Sui paired AB/BA kernel timing (experimental)"
    const val SUI = 1599296841 // 0x5f535549: '_SUI'
    const val INVALID_BEFORE = SUI - 1
    const val INVALID_AFTER = SUI + 1
    private const val DESCRIPTOR = "android.app.IActivityManager"
    private const val ACTION_GET_BINDER = 2
    private val LABEL_SEMANTICS = fixedLabel(SuiFixedLabel.PAIRED_KERNEL_TIMING)

    data class TransactionOutcome(val code: Int, val transacted: Boolean?, val binderReturned: Boolean?,
                                  val error: String?) {
        override fun toString(): String =
            "code=0x${Integer.toHexString(code)} transact=$transacted binder=$binderReturned " +
                "error=${error ?: "none"}"
    }

    data class TimingResult(val summary: String,
                            val kernel: SuiTimingKernelStatistics.Analysis, val calibrated: Boolean)

    private fun activityBinder(): IBinder =
        HiddenServiceManager.getService("activity").getOrThrow() ?: error("ActivityManager Binder unavailable")

    private val worker = BoundedBinderCall<SuiSignal>(
        unavailable = { reason -> typedSignal(LABEL_SEMANTICS, rawDetail(reason), SuiSignalState.DIAGNOSTIC_UNAVAILABLE) },
        timeoutMillis = 8000,
    )

    fun collect(): SuiSignal {
        val start = System.nanoTime()
        val row = worker.run { expired ->
            TimingWorkerGate.Default.run(
                onBusy = {
                    typedSignal(
                        LABEL_SEMANTICS,
                        messageDetail(SuiDetailKind.PREVIOUS_TIMING_WORKER_RUNNING),
                        SuiSignalState.DIAGNOSTIC_UNAVAILABLE,
                    )
                },
            ) {
                if (expired()) typedSignal(
                    LABEL_SEMANTICS,
                    messageDetail(SuiDetailKind.TIMING_DEADLINE_EXCEEDED),
                    SuiSignalState.DIAGNOSTIC_UNAVAILABLE,
                )
                else {
                    val timing = run(expired)
                    // Not Sui-specific proof. An exact-build candidate can at most
                    // produce an EXPERIMENTAL warning, never a Danger verdict.
                    val state = if (timing.calibrated && timing.kernel.candidateExceeded)
                        SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY else SuiSignalState.CONTEXT
                    typedSignal(LABEL_SEMANTICS, rawDetail(timing.summary), state)
                }
            }
        }
        val elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
        val base = row.detailSemantics ?: rawDetail(row.detail)
        val combined = SuiSignalDetail.AppendElapsed(base, elapsedMs)
        return row.copy(detail = combined.canonical(), detailSemantics = combined)
    }

    private class Prepared(val code: Int) {
        val data: Parcel = Parcel.obtain().apply {
            writeInterfaceToken(DESCRIPTOR)
            writeInt(ACTION_GET_BINDER)
            setDataPosition(0)
        }
        val reply: Parcel = Parcel.obtain()

        fun call(service: IBinder): Boolean {
            data.setDataPosition(0)
            reply.setDataSize(0)
            reply.setDataPosition(0)
            return service.transact(code, data, reply, 0)
        }

        fun close() {
            reply.recycle()
            data.recycle()
        }
    }

    fun observe(code: Int): TransactionOutcome {
        val prepared = Prepared(code)
        try {
            val service = activityBinder()
            val ok = prepared.call(service)
            if (!ok) return TransactionOutcome(code, false, false, null)
            return try {
                prepared.reply.setDataPosition(0)
                prepared.reply.readException()
                val returned = if (code == SUI) prepared.reply.readStrongBinder() != null else null
                TransactionOutcome(code, true, returned, null)
            } catch (t: Throwable) {
                TransactionOutcome(code, true, null, "${PlatformFailureName.of(t)}: ${t.message?.take(140)}")
            }
        } catch (t: Throwable) {
            return TransactionOutcome(code, null, null, "${PlatformFailureName.of(t)}: ${t.message?.take(140)}")
        } finally {
            prepared.close()
        }
    }

    private fun quantile(values: List<Long>, percentile: Double): Long {
        if (values.isEmpty()) return 0
        val sorted = values.sorted()
        return sorted[((sorted.size - 1) * percentile).toInt().coerceIn(0, sorted.lastIndex)]
    }

    private fun stats(values: List<Long>): String =
        "n=${values.size} p10=${quantile(values, 0.1)} median=${quantile(values, 0.5)} " +
            "p90=${quantile(values, 0.9)} ns"

    /**
     * Balanced paired AB/BA comparisons: (SUI vs before), (SUI vs after),
     * (before vs after). 12 blocks, 80 pairs of each comparison per block.
     * A same-device A/A noise control is obtained from the two invalid codes.
     */
    private fun run(expired: () -> Boolean, pairsPerComparison: Int = 960): TimingResult {
        val phase = "runtime"
        // The frozen kernel model was validated at exactly 80 pairs per
        // comparison per block; other sample counts cannot reuse its cutoff.
        require(pairsPerComparison == SuiTimingKernelStatistics.BLOCK_COUNT *
            SuiTimingKernelStatistics.PAIRS_PER_COMPARISON_PER_BLOCK)
        val service = activityBinder()
        val codes = listOf(SUI, INVALID_BEFORE, INVALID_AFTER)
        val outcomesBefore = codes.map(::observe)
        check(outcomesBefore.all { it.transacted != null && it.error == null } &&
            outcomesBefore.drop(1).all { it.transacted == false }) {
            "Invalid control unexpectedly handled: $outcomesBefore"
        }
        val (target, controlA, controlB) = codes
        val comparisons = listOf(target to controlA, target to controlB,
            controlA to controlB)
        val byCode = codes.associateWith { mutableListOf<Long>() }
        // Independent order randomization instead of repeating a fixed sequence
        // on every scan; retain the seed for investigation and repeatability.
        val seed = Random().nextLong()
        val random = Random(seed)
        val kernelSamples = ArrayList<List<SuiTimingKernelStatistics.PairSample>>(
            SuiTimingKernelStatistics.BLOCK_COUNT)
        val clockOverhead = (0 until 1000).map {
            val start = System.nanoTime()
            System.nanoTime() - start
        }
        val prepared = codes.associateWith(::Prepared)
        try {
            // Warm both invalid codes and the Sui bridge without changing any Sui state.
            repeat(96) { for (code in codes) { check(!expired()) { "Timing deadline" }; prepared.getValue(code).call(service) } }
            repeat(SuiTimingKernelStatistics.BLOCK_COUNT) {
                val rawBlock = ArrayList<SuiTimingKernelStatistics.PairSample>(3 * SuiTimingKernelStatistics.PAIRS_PER_COMPARISON_PER_BLOCK)
                val count = pairsPerComparison / SuiTimingKernelStatistics.BLOCK_COUNT
                val orders = comparisons.associateWith {
                    MutableList(count) { it < count / 2 }.apply { java.util.Collections.shuffle(this, random) }
                }
                repeat(count) { index ->
                    for (pair in comparisons.shuffled(random)) {
                        val (first, second) = pair
                        val reversed = orders.getValue(pair)[index]
                        val a = if (reversed) second else first
                        val b = if (reversed) first else second
                        check(!expired()) { "Timing deadline" }
                        val probeA = prepared.getValue(a)
                        val probeB = prepared.getValue(b)
                        val startA = System.nanoTime()
                        val okA = probeA.call(service)
                        val nsA = System.nanoTime() - startA
                        val startB = System.nanoTime()
                        val okB = probeB.call(service)
                        val nsB = System.nanoTime() - startB
                        check(okA == outcomesBefore[codes.indexOf(a)].transacted &&
                            okB == outcomesBefore[codes.indexOf(b)].transacted) {
                            "Transaction outcome changed during paired sampling"
                        }
                        // Raw paired observations must survive block aggregation;
                        // the U-style kernel estimator cannot use only medians.
                        rawBlock.add(SuiTimingKernelStatistics.PairSample(
                            comparison = comparisons.indexOf(pair), reversed = reversed,
                            firstNs = nsA, secondNs = nsB))
                        byCode.getValue(a).add(nsA)
                        byCode.getValue(b).add(nsB)
                    }
                }
                kernelSamples.add(rawBlock)
            }
        } finally {
            prepared.values.forEach { it.close() }
        }
        val outcomesAfter = codes.map(::observe)
        check(outcomesAfter == outcomesBefore) {
            "Transaction outcomes changed after sampling: $outcomesAfter"
        }
        check(!expired()) { "Timing deadline exceeded before kernel analysis" }
        val calibration = SuiTimingKernelStatistics.calibrationFor(Build.DEVICE, Build.FINGERPRINT)
        val kernel = SuiTimingKernelStatistics.analyze(kernelSamples, calibration)
        check(!expired()) { "Timing deadline exceeded during kernel analysis" }
        val summary = buildString {
            appendLine("phase=$phase uid=${Process.myUid()} sdk=${Build.VERSION.SDK_INT} " +
                "clock=System.nanoTime (monotonic) pairsPerComparison=$pairsPerComparison " +
                "blocks=12 clockOverheadMedianNs=${quantile(clockOverhead, 0.5)} seed=$seed")
            appendLine("before: ${outcomesBefore.joinToString(" | ")}")
            appendLine("after:  ${outcomesAfter.joinToString(" | ")}")
            for (code in codes) appendLine("code=0x${Integer.toHexString(code)} " +
                stats(byCode.getValue(code)))
            appendLine("U-style kernel: h=[0.5,1,2], blocks=12, signed estimates retained; " +
                "normalizationFloorCount=${kernel.normalizationFloorCount}")
            appendLine("U-style feature vector=${kernel.features.joinToString(",")}")
            appendLine("U-style per-block kernel estimates: " +
                kernel.blockEstimates.joinToString(";") { it.joinToString(",") })
            if (calibration != null) {
                appendLine("Research calibration for exact fingerprint only: ${calibration.device}, " +
                    "proxyNegatives=${calibration.calibrationCount}")
                appendLine("Marginal LSE3=${kernel.marginalScore} cutoff=${kernel.marginalCutoff} " +
                    "candidateExceeded=${kernel.candidateExceeded}; joint LSE3=${kernel.jointScore} (diagnostic only)")
            } else {
                appendLine("No frozen calibration for this ROM fingerprint: statistical score unavailable, no warning")
            }
            appendLine("Proxy controls are SUJ/SUK on Sui-installed devices, NOT stock-system negatives. " +
                "A timing candidate is experimental, not proof of Sui; non-hit does not prove absence.")
        }
        return TimingResult(summary, kernel, calibration != null)
    }
}
