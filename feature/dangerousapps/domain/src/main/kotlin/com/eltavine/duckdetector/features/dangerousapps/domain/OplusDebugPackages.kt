// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.domain

enum class OplusSettingState {
    NOT_COLLECTED, UNSUPPORTED, EMPTY, PERMISSION_DENIED, UNAVAILABLE, INVALID, TOO_LARGE, UNSTABLE, AVAILABLE,
}

enum class OplusQueryScope { NONE, DECLARED, FULL }

enum class OplusComparisonLimit {
    MALFORMED_ENTRY, QUERY_LIMIT, INVENTORY_INVALID, CALLER_MISSING, PERMISSION_DENIED,
    QUERY_FAILED, PM_DISAGREEMENT, SETTING_CHANGED, PROFILE_AMBIGUOUS,
}

/** Only catalog identities may leave the probe. The OEM list is neither complete nor authenticated. */
data class OplusDebugPackages(
    val state: OplusSettingState = OplusSettingState.NOT_COLLECTED,
    val matchedPackages: List<String> = emptyList(),
    val scope: OplusQueryScope = OplusQueryScope.NONE,
    val comparedCount: Int = 0,
    val missingCount: Int = 0,
    val missingTargets: List<String> = emptyList(),
    val limits: Set<OplusComparisonLimit> = emptySet(),
) {
    val visibilityMismatch: Boolean
        get() = missingCount > 0 && OplusComparisonLimit.PROFILE_AMBIGUOUS !in limits

    val needsReview: Boolean
        get() = matchedPackages.isNotEmpty() || visibilityMismatch

    val incomplete: Boolean
        get() = when (state) {
            OplusSettingState.NOT_COLLECTED, OplusSettingState.UNSUPPORTED -> false
            OplusSettingState.AVAILABLE -> limits.isNotEmpty() || scope != OplusQueryScope.FULL
            else -> true
        }
}
