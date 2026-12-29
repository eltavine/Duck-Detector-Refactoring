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

data class HmaUidVisibilityDetail(
    val checked: Int,
    val taskUidCount: Int,
    val unassociatedCount: Int,
    val firstUid: Int,
    val callerWasQueried: Boolean,
    val controlsPassed: Boolean,
    val verificationFailed: Boolean,
    val verificationLimitReached: Boolean,
    val queryFailureState: HmaCheckState?,
    val queryFailureDetail: String,
) : HmaBehaviorDetail {
    override fun english(): String =
        "$checked/10000 ordinary app UIDs queried for this Android user; $taskUidCount task UID(s), " +
            "$unassociatedCount repeatedly lacked a visible package association. " +
            "First UID=$firstUid; caller queried=$callerWasQueried; controls passed=$controlsPassed; " +
            "recheck failure=$verificationFailed; recheck limit=$verificationLimitReached. " +
            "Fresh query failure=${queryFailureState?.label ?: "none"}; $queryFailureDetail. " +
            "Instant-app visibility and OEM policy can also hide associations. This does not identify a hidden package or HMA."
}

data class HmaUidPermissionDetail(
    val checked: Int,
    val firstUid: Int,
    val controlsPassed: Boolean,
    val findings: List<HmaUidPermissionEvidence>,
    val permissions: List<String>,
    val unstableCandidates: Int,
    val candidateLimitReached: Boolean,
    val failureState: HmaCheckState?,
    val failureDetail: String,
) : HmaBehaviorDetail {
    override fun english(): String =
        "$checked/10000 ordinary app UIDs queried for this Android user; first UID=$firstUid; " +
            "controls passed=$controlsPassed; ${findings.size} fresh permission/association discrepancy(s); " +
            "unstable candidates=$unstableCandidates; candidate limit reached=$candidateLimitReached. " +
            "Non-instant permissions: ${permissions.joinToString()}. " +
            findings.joinToString { "UID ${it.uid}: ${it.permissions.joinToString()}" } +
            " Experimental evidence only; this does not identify HMA or a package. " +
            "A negative result does not exclude packages without these permissions. " +
            "Failure=${failureState?.label ?: "none"}; $failureDetail"
}

data class HmaUidCorrelationDetail(val sharedUids: List<Int>) : HmaBehaviorDetail {
    override fun english(): String =
        "Shared task/permission UID(s): ${sharedUids.joinToString()}. " +
            "Both comparisons use package associations; correlation adds no independent HMA confidence."
}
