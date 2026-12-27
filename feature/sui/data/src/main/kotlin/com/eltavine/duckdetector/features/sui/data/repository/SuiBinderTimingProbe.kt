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

import com.eltavine.duckdetector.capability.bindertiming.data.BinderTimingSnapshot
import com.eltavine.duckdetector.capability.bindertiming.data.NativeTestBinderTimingSampler
import com.eltavine.duckdetector.capability.bindertiming.data.LegacyBinderTarget
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState

/** Preserve the original strict timing predicate separately from direct endpoint evidence. */
internal object SuiBinderTimingProbe {
    private val sampler = NativeTestBinderTimingSampler(setOf(LegacyBinderTarget.SUI))

    fun run(): SuiSignal = describe(sampler.run())

    fun describe(snapshot: BinderTimingSnapshot): SuiSignal {
        val target = LegacyBinderTarget.SUI
        val verdict = snapshot.verdicts[target]
        val state = when {
            snapshot.coverageLimited || verdict == null -> SuiSignalState.UNAVAILABLE
            verdict -> SuiSignalState.TIMING_ANOMALY
            else -> SuiSignalState.NOT_OBSERVED
        }
        return typedSignal(
            label = fixedLabel(SuiFixedLabel.ORIGINAL_BINDER_TIMING),
            detail = rawDetail(snapshot.detailFor(setOf(target))),
            state = state,
        )
    }
}
