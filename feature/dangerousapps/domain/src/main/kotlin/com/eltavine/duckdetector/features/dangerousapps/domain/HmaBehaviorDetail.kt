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

/**
 * Typed, locale-independent description of a behavior-check explanation.
 *
 * [english] renders the canonical report text verbatim; presentation maps the same structure to
 * localized copy without changing the raw diagnostic retained in [HmaBehaviorCheck.detail].
 * Exception messages and platform failure details are arguments, never translation targets.
 */
sealed interface HmaBehaviorDetail {
    fun english(): String
}

data class HmaUnsupportedApiDetail(val api: Int) : HmaBehaviorDetail {
    override fun english(): String = "Platform semantics have not been verified for API $api."
}

data class HmaTargetScopeDetail(val api: Int, val evaluated: Int, val total: Int) : HmaBehaviorDetail {
    override fun english(): String = "Target scope: $evaluated/$total; API $api."
}

data class HmaAppendedDetail(
    val first: HmaBehaviorDetail,
    val second: HmaBehaviorDetail,
) : HmaBehaviorDetail {
    override fun english(): String = "${first.english()} ${second.english()}"
}

/** Fixed probe-level outcomes that do not depend on a policy interpretation. */
sealed interface HmaProbeDetail : HmaBehaviorDetail

data object HmaCallerOutsideRangeDetail : HmaProbeDetail {
    override fun english(): String = "Caller is outside the ordinary application UID range."
}

data class HmaNativeSeccompUnavailableDetail(val failure: String) : HmaProbeDetail {
    override fun english(): String = "Native seccomp listener probe unavailable: $failure"
}

data object HmaUidTaskVisibilityPermissionDetail : HmaProbeDetail {
    override fun english(): String =
        "Full package visibility is required to compare UID tasks with package associations."
}

data class HmaUidTaskNativeStatusDetail(
    val status: Int,
    val error: Int,
    val failure: String,
) : HmaProbeDetail {
    override fun english(): String = "Native child status=$status, errno/signal=$error. $failure"
}

data object HmaUidPermissionVisibilityDetail : HmaProbeDetail {
    override fun english(): String =
        "Full package visibility is required for the experimental UID permission comparison."
}

data class HmaAndroid17PermissionDisabledDetail(val sdkFull: Int) : HmaProbeDetail {
    override fun english(): String =
        "UID permission comparison is disabled on Android 17 QPR2 and later (SDK_INT_FULL=$sdkFull)."
}

data object HmaPermissionSemanticsRequiredDetail : HmaProbeDetail {
    override fun english(): String =
        "Requires reviewed Android 15–17 permission semantics, an ordinary caller UID and non-instant permission definitions."
}

data class HmaUidPermissionUnavailableDetail(val detail: String) : HmaProbeDetail {
    override fun english(): String = "Experimental UID permission comparison unavailable: $detail"
}

/** The bounded worker refused a second concurrent package-control query. */
data object HmaPackageControlBusyDetail : HmaProbeDetail {
    override fun english(): String = "Previous Binder call is still running"
}

/** The package-control worker exceeded its caller deadline; no replacement was started. */
data object HmaPackageControlDeadlineDetail : HmaProbeDetail {
    override fun english(): String = "Binder deadline exceeded; no replacement worker started"
}

/** Raw platform exception identifier retained verbatim as technical evidence. */
data class HmaPlatformFailureDetail(val name: String) : HmaProbeDetail {
    override fun english(): String = name
}
