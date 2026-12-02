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
        return LegacyBinderObservation(
            summary = when {
                snapshot.error != null -> "Unavailable"
                signals.isNotEmpty() -> "NativeTest Binder timing anomaly (" + signals.size + ")"
                !limited -> "Original Binder timing thresholds not exceeded"
                else -> "Original Binder timing " + snapshot.completedRounds + "/20 rounds"
            },
            detail = snapshot.detailFor(targets),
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
        )
    }

}
