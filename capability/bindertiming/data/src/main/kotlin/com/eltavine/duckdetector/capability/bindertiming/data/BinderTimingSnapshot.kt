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

public data class BinderTimingSnapshot(
    val completedRounds: Int,
    val newRounds: Int,
    val ratios: Map<LegacyBinderTarget, Double?>,
    val verdicts: Map<LegacyBinderTarget, Boolean?>,
    val error: String? = null,
    val rawDetail: String? = null,
) {
    public val coverageLimited: Boolean
        get() = error != null || completedRounds != 20

    public fun detailFor(targets: Set<LegacyBinderTarget>): String =
        error ?: ("NativeTest original activity Binder: " +
            "$completedRounds/20 complete rounds; 100 transacts/batch; action=2; " +
            "new rounds this scan=$newRounds; " +
            (if (completedRounds == 20 && newRounds == 0) "Reused completed lifetime sample; " else "") +
            targets.joinToString { target ->
                NativeTestBinderTimingProtocol.targets.getValue(target).name + "=" + (ratios[target]?.toString() ?: "pending") + " (>" + target.cutoff + ")"
            } + (rawDetail?.let { "; $it" } ?: ""))

    internal companion object {
        fun unavailable(reason: String) = BinderTimingSnapshot(0, 0, emptyMap(), emptyMap(), reason)
    }
}
