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

package com.eltavine.duckdetector.features.dangerousapps.domain

sealed interface HmaBroadcastDetail : HmaBehaviorDetail

data class HmaBroadcastInitialFailureDetail(val controlDetail: String) : HmaBroadcastDetail {
    override fun english(): String =
        "Initial caller-package callback control failed ($controlDetail); target calls were skipped."
}

data class HmaBroadcastCompletionDetail(
    val observed: Int,
    val expected: Int,
    val controlled: Int,
    val timeouts: Int,
    val denials: Int,
    val failures: Int,
    val budgetExpired: Boolean,
    val failedControls: List<String>,
    val timedOutTargets: Int,
) : HmaBroadcastDetail {
    override fun english(): String = broadcastBase(
        observed, expected, controlled, timeouts, denials, failures, budgetExpired, failedControls,
    ) + " ${timedOutTargets} target(s) repeatedly missed the callback deadline with passing interleaved controls. " +
        "This is a lower-confidence timing observation, not proof of a hook or permanent callback loss."
}

data class HmaBroadcastMismatchDetail(
    val observed: Int,
    val expected: Int,
    val controlled: Int,
    val timeouts: Int,
    val denials: Int,
    val failures: Int,
    val budgetExpired: Boolean,
    val failedControls: List<String>,
    val mismatchCount: Int,
) : HmaBroadcastDetail {
    override fun english(): String = broadcastBase(
        observed, expected, controlled, timeouts, denials, failures, budgetExpired, failedControls,
    ) + " $mismatchCount repeated flag, result-payload or callback-intent mismatch(es). " +
        "Missing callbacks cannot establish a semantic mismatch."
}

private fun broadcastBase(
    observed: Int,
    expected: Int,
    controlled: Int,
    timeouts: Int,
    denials: Int,
    failures: Int,
    budgetExpired: Boolean,
    failedControls: List<String>,
): String =
    "$observed/$expected target(s) completed paired calls; " +
        "$controlled passed caller controls before, between and after. " +
        "Target outcomes: $timeouts timeout(s), $denials denial(s), $failures failure(s). " +
        "Batch deadline reached=$budgetExpired. Failed controls: " +
        failedControls.joinToString().ifEmpty { "none" } + "."
