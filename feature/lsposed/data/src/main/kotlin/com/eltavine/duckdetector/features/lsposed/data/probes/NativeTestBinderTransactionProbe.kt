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

import com.eltavine.duckdetector.capability.bindertiming.data.BinderTimingSnapshot
import com.eltavine.duckdetector.capability.bindertiming.data.LegacyBinderTarget
import com.eltavine.duckdetector.capability.bindertiming.data.NativeTestBinderTimingSampler
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

/** Only the LSPosed-family timing verdicts belong in this detector. */
internal object NativeTestBinderTransactionProbe {
    private val targets = setOf(LegacyBinderTarget.LSPOSED, LegacyBinderTarget.SR, LegacyBinderTarget.PUMPCIN)
    private val sampler = NativeTestBinderTimingSampler(targets)

    private fun displayName(target: LegacyBinderTarget): String = when (target) {
        LegacyBinderTarget.LSPOSED -> "LSPosed"
        LegacyBinderTarget.SR -> "SR"
        LegacyBinderTarget.PUMPCIN -> "Pumpcin"
        LegacyBinderTarget.SUI -> error("Sui belongs to its own detector")
    }

    fun run(): LegacyBinderObservation = describe(sampler.run())

    fun describe(snapshot: BinderTimingSnapshot): LegacyBinderObservation {
        val signals = classifyRatios(snapshot.ratios, snapshot.verdicts)
        val limited = snapshot.coverageLimited || targets.any { snapshot.verdicts[it] == null }
        val detail = snapshot.detailFor(targets)
        val detailCopy = snapshot.error?.let { lsposedLiteral(it) } ?: run {
            val targetTexts = targets.map { target ->
                lsposedText(
                    LSPosedRuntimeCopyKey.RT_TIMING_TARGET,
                    lsposedLiteral(displayName(target)),
                    snapshot.ratios[target]?.let { lsposedLiteral(it.toString()) }
                        ?: lsposedText(LSPosedRuntimeCopyKey.RT_TIMING_PENDING),
                    lsposedLiteral(target.cutoff.toString()),
                )
            }
            lsposedText(
                LSPosedRuntimeCopyKey.RT_TIMING_DETAIL,
                lsposedLiteral(snapshot.completedRounds.toString()),
                lsposedLiteral(snapshot.newRounds.toString()),
                if (snapshot.completedRounds == 20 && snapshot.newRounds == 0) {
                    lsposedText(LSPosedRuntimeCopyKey.RT_TIMING_REUSED)
                } else {
                    lsposedLiteral("")
                },
                lsposedText(LSPosedRuntimeCopyKey.RT_TIMING_TARGETS, targetTexts[0], targetTexts[1], targetTexts[2]),
                lsposedLiteral(snapshot.rawDetail?.let { "; $it" } ?: ""),
            )
        }
        val summaryCopy = when {
            snapshot.error != null -> lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
            signals.isNotEmpty() -> lsposedText(
                LSPosedCopyKey.MS_TIMING_ANOMALY,
                lsposedLiteral(signals.size.toString()),
            )
            !limited -> lsposedText(LSPosedCopyKey.SM_TIMING_THRESHOLDS_NOT_EXCEEDED)
            else -> lsposedText(
                LSPosedCopyKey.MS_TIMING_ROUNDS,
                lsposedLiteral(snapshot.completedRounds.toString()),
            )
        }
        return LegacyBinderObservation(
            summary = when {
                snapshot.error != null -> "Unavailable"
                signals.isNotEmpty() -> "NativeTest Binder timing anomaly (" + signals.size + ")"
                !limited -> "Original Binder timing thresholds not exceeded"
                else -> "Original Binder timing " + snapshot.completedRounds + "/20 rounds"
            },
            detail = detail,
            summaryCopy = summaryCopy,
            detailCopy = detailCopy,
            outcome = when {
                signals.isNotEmpty() -> LSPosedMethodOutcome.DETECTED
                !limited -> LSPosedMethodOutcome.CLEAN
                else -> LSPosedMethodOutcome.SUPPORT
            },
            signals = signals,
            coverageLimited = limited,
        )
    }

    internal fun classifyRatios(
        ratios: Map<LegacyBinderTarget, Double?>,
        verdicts: Map<LegacyBinderTarget, Boolean?>,
    ): List<LSPosedSignal> = targets.mapNotNull { target ->
        if (verdicts[target] != true || ratios[target] == null) null
        else LSPosedSignal(
            id = "nativetest_transaction_" + target.name.lowercase(),
            probe = LSPosedProbe.BINDER,
            label = displayName(target) + " original Binder timing",
            value = "ratio=" + ratios.getValue(target) + " > " + target.cutoff,
            group = LSPosedSignalGroup.BINDER,
            severity = LSPosedSignalSeverity.DANGER,
            detail = "NativeTest FindTransactions: actual 20x100 activity Binder calls, " +
                "including control, action=2, original token, string and strong Binder; " +
                "threshold exceeded for " + displayName(target) + ". Timing remains heuristic evidence.",
        ).localized(
            label = lsposedText(LSPosedCopyKey.SL_BINDER_TIMING, lsposedLiteral(displayName(target))),
            detail = lsposedText(
                LSPosedCopyKey.SD_BINDER_TIMING,
                lsposedLiteral(displayName(target)),
            ),
        )
    }

}
