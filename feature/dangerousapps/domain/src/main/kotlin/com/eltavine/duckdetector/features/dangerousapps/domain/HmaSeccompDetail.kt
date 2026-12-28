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

enum class HmaSeccompQueryOutcome {
    COMPLETED,
    TRAPPED,
    SIGNALED,
    TIMEOUT,
    FAILURE,
    NOT_RUN,
    UNKNOWN;

    fun english(): String = when (this) {
        COMPLETED -> "completed"
        TRAPPED -> "trapped"
        SIGNALED -> "signaled"
        TIMEOUT -> "timeout"
        FAILURE -> "failure"
        NOT_RUN -> "not run"
        UNKNOWN -> "unknown"
    }
}

/** Fixed probe narration kept typed so canonical and localized prose share one structure. */
sealed interface HmaSeccompPhaseDetail {
    fun english(): String
}

data class HmaSeccompInstallReturnedDetail(
    val errno: Int,
    val errnoName: String,
) : HmaSeccompPhaseDetail {
    override fun english(): String = "the listener install returned errno $errno ($errnoName)."
}

data class HmaSeccompInstallRefusedDetail(
    val errno: Int,
    val errnoName: String,
) : HmaSeccompPhaseDetail {
    override fun english(): String = "the listener install was refused with errno $errno ($errnoName)."
}

data class HmaSeccompChildEndedDetail(val error: Int) : HmaSeccompPhaseDetail {
    override fun english(): String = "the native child ended without a listener result (errno/signal $error)."
}

data class HmaSeccompQueryIncompleteDetail(
    val outcome: HmaSeccompQueryOutcome,
    val error: Int,
    val notified: Int,
    val coordinatorError: Int,
) : HmaSeccompPhaseDetail {
    override fun english(): String =
        "query outcome=${outcome.english()}, error=$error, notifications=$notified, " +
            "coordinator error=$coordinatorError."
}

data class HmaSeccompDetail(
    val evidence: HmaSeccompUidEvidence,
    val kernelMajor: Int,
    val kernelMinor: Int,
    val queried: Int,
    val notified: Int,
    val firstSuppressed: Int,
    val lastSuppressed: Int,
    val selfNotified: Boolean,
    val detail: String,
    val phaseDetail: HmaSeccompPhaseDetail? = null,
) : HmaBehaviorDetail {
    val consistentClaim: Boolean
        get() = queried > 0 && notified == queried && selfNotified

    override fun english(): String {
        val kernel = "Kernel $kernelMajor.$kernelMinor."
        return when (evidence) {
            HmaSeccompUidEvidence.NONE -> if (!consistentClaim) {
                "The completed notification claim lacks matching counts or a caller control " +
                    "(queried=$queried, notified=$notified, self=$selfNotified). $kernel"
            } else {
                "A NEW_LISTENER filter was installed and all $queried " +
                    "getpriority(PRIO_USER) queries for the caller's app UID range produced notifications; " +
                    "no higher-priority suppression was observed. $kernel " +
                    "The probe covers seccomp filters in this process."
            }

            HmaSeccompUidEvidence.FOREIGN_LISTENER -> if (kernelMajor >= 5) {
                "seccomp(SECCOMP_SET_MODE_FILTER, NEW_LISTENER) returned EBUSY. " +
                    "The ACK duplicate-listener path returns EBUSY when an existing filter " +
                    "already carries a listener; an inherited policy can also synthesize errno. $kernel " +
                    "This is seccomp interference evidence; it does not identify the module."
            } else {
                "seccomp(SECCOMP_SET_MODE_FILTER, NEW_LISTENER) returned EBUSY, but $kernel " +
                    "predates the documented Linux 5.0 user-notification semantics, so the errno " +
                    "is not interpreted as listener evidence."
            }

            HmaSeccompUidEvidence.SUPPRESSED_QUERIES -> {
                val suppressed = (queried - notified).coerceAtLeast(0)
                "A NEW_LISTENER filter was installed, but $suppressed of " +
                    "$queried getpriority(PRIO_USER) queries produced no notification " +
                    "(first suppressed UID=$firstSuppressed, " +
                    "last=$lastSuppressed). A foreign filter answered them with a lower " +
                    "action than USER_NOTIF. $kernel " +
                    "This is seccomp interference evidence; it does not identify the module."
            }

            HmaSeccompUidEvidence.TRAPPED_QUERY ->
                "A getpriority(PRIO_USER) query was terminated by a seccomp trap after the " +
                    "NEW_LISTENER filter was installed; a non-platform filter or an OEM policy refused " +
                    "the call. $kernel This is seccomp interference evidence; it does not identify the module."

            HmaSeccompUidEvidence.TRAPPED_INSTALL ->
                "The disposable probe was refused by SIGSYS before reporting its result. The faulting " +
                    "syscall is unknown, so this is permission-limited coverage. $kernel"

            HmaSeccompUidEvidence.UNSUPPORTED ->
                "The listener probe did not install: ${phaseDetail?.english() ?: detail} $kernel " +
                    "The running kernel does not expose the documented NEW_LISTENER behavior " +
                    "(Linux < 5.0) or rejected the probe program."

            HmaSeccompUidEvidence.RESTRICTED ->
                "The listener probe was permission limited: ${phaseDetail?.english() ?: detail} $kernel"

            HmaSeccompUidEvidence.FAILED ->
                "The listener probe failed: ${phaseDetail?.english() ?: detail} $kernel"

            HmaSeccompUidEvidence.INCOMPLETE ->
                "The listener filter was installed, but the query phase did not complete " +
                    "(${phaseDetail?.english() ?: detail}); query suppression cannot be established. $kernel"
        }
    }
}
