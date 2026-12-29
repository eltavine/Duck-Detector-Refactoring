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

package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import android.os.Process
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallerOutsideRangeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaNativeSeccompUnavailableDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompChildEndedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallRefusedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallReturnedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompPhaseDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryIncompleteDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidObservation
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidPolicy
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext

/**
 * Probes whether a seccomp filter already answers getpriority(PRIO_USER, *) for the caller.
 *
 * A disposable child installs a SECCOMP_RET_USER_NOTIF filter for getpriority(PRIO_USER, *), then
 * forks a query child that asks for every UID in the caller's app range. EBUSY means an existing
 * filter in this task already owns a listener. When the
 * listener installs, every query whose notification arrives was not answered by another filter;
 * missing notifications after a completed range indicate higher-priority suppression. The
 * filter never leaves the disposable child, so the app process keeps its original seccomp stack.
 */
internal class HmaSeccompUidProbe(
    private val bridge: HmaSeccompUidBridge = HmaSeccompUidBridge(),
) {
    suspend fun run(): HmaBehaviorCheck {
        coroutineContext.ensureActive()
        val self = Process.myUid()
        val base = self / HmaPlatformCalls.PER_USER_RANGE * HmaPlatformCalls.PER_USER_RANGE
        if (self - base !in 10000..19999) {
            val explanation = HmaCallerOutsideRangeDetail
            return HmaBehaviorCheck(
                HmaCheckKind.SECCOMP_UID_FILTER,
                HmaCheckState.UNSUPPORTED,
                explanation.english(),
                explanation = explanation,
            )
        }
        val snapshot = bridge.probe(base + 10000, base + 19999)
        coroutineContext.ensureActive()
        if (snapshot.failure.isNotEmpty()) {
            val explanation = HmaNativeSeccompUnavailableDetail(snapshot.failure)
            return HmaBehaviorCheck(
                HmaCheckKind.SECCOMP_UID_FILTER,
                HmaCheckState.UNAVAILABLE,
                explanation.english(),
                explanation = explanation,
            )
        }
        return HmaSeccompUidPolicy.evaluate(snapshot.toObservation())
    }
}

internal fun UidSeccompSnapshot.toObservation(): HmaSeccompUidObservation {
    val evidence = when {
        installStatus == HmaSeccompUidBridge.FOREIGN_LISTENER -> HmaSeccompUidEvidence.FOREIGN_LISTENER
        installStatus == HmaSeccompUidBridge.INSTALL_TRAPPED -> HmaSeccompUidEvidence.TRAPPED_INSTALL
        installStatus == HmaSeccompUidBridge.UNSUPPORTED -> HmaSeccompUidEvidence.UNSUPPORTED
        installStatus == HmaSeccompUidBridge.RESTRICTED -> HmaSeccompUidEvidence.RESTRICTED
        installStatus != HmaSeccompUidBridge.INSTALLED ->
            if (installError == 110) HmaSeccompUidEvidence.INCOMPLETE else HmaSeccompUidEvidence.FAILED
        queryOutcome == HmaSeccompUidBridge.QUERY_TRAPPED -> HmaSeccompUidEvidence.TRAPPED_QUERY
        queryOutcome != HmaSeccompUidBridge.QUERY_COMPLETE -> HmaSeccompUidEvidence.INCOMPLETE
        notified < queried -> HmaSeccompUidEvidence.SUPPRESSED_QUERIES
        else -> HmaSeccompUidEvidence.NONE
    }
    val phaseDetail: HmaSeccompPhaseDetail? = when (evidence) {
        HmaSeccompUidEvidence.UNSUPPORTED ->
            HmaSeccompInstallReturnedDetail(installError, errnoName(installError))
        HmaSeccompUidEvidence.RESTRICTED ->
            HmaSeccompInstallRefusedDetail(installError, errnoName(installError))
        HmaSeccompUidEvidence.FAILED -> HmaSeccompChildEndedDetail(installError)
        HmaSeccompUidEvidence.INCOMPLETE -> HmaSeccompQueryIncompleteDetail(
            outcome(queryOutcome), queryError, notified, installError)
        else -> null
    }
    return HmaSeccompUidObservation(
        evidence = evidence,
        kernelMajor = kernelMajor,
        kernelMinor = kernelMinor,
        queried = queried,
        notified = notified,
        firstSuppressed = firstSuppressed,
        lastSuppressed = lastSuppressed,
        selfNotified = selfNotified,
        detail = phaseDetail?.english().orEmpty(),
        phaseDetail = phaseDetail,
    )
}

private fun errnoName(value: Int): String = when (value) {
    1 -> "EPERM"
    13 -> "EACCES"
    16 -> "EBUSY"
    22 -> "EINVAL"
    38 -> "ENOSYS"
    110 -> "ETIMEDOUT"
    else -> "errno"
}

private fun outcome(value: Int): HmaSeccompQueryOutcome = when (value) {
    HmaSeccompUidBridge.QUERY_COMPLETE -> HmaSeccompQueryOutcome.COMPLETED
    HmaSeccompUidBridge.QUERY_TRAPPED -> HmaSeccompQueryOutcome.TRAPPED
    HmaSeccompUidBridge.QUERY_SIGNALED -> HmaSeccompQueryOutcome.SIGNALED
    HmaSeccompUidBridge.QUERY_TIMEOUT -> HmaSeccompQueryOutcome.TIMEOUT
    HmaSeccompUidBridge.QUERY_FAILURE -> HmaSeccompQueryOutcome.FAILURE
    HmaSeccompUidBridge.QUERY_NOT_RUN -> HmaSeccompQueryOutcome.NOT_RUN
    else -> HmaSeccompQueryOutcome.UNKNOWN
}
