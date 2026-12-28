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

package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundarySnapshot
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundaryState
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K

/**
 * AOSP policy neverallows TIOCSTI on devpts for every domain (private/domain.te and te_macros),
 * so a stock enforcing app receives EACCES from the SELinux ioctl xperm check.
 */
internal object SelinuxTiocstiBoundaryProbe {

    private const val EACCES = 13

    fun interpret(
        snapshot: SelinuxTiocstiBoundarySnapshot?,
        mode: SelinuxMode,
        expectUntrustedApp: Boolean = true,
    ): SelinuxCheckResult {
        if (snapshot == null) {
            return unavailable()
        }
        val detail = buildDetail(snapshot, mode)
        val evidence = tiocstiBoundaryEvidence(snapshot, mode)
        if (snapshot.state != SelinuxTiocstiBoundaryState.COMPLETE) {
            return when (snapshot.state) {
                SelinuxTiocstiBoundaryState.TRACED -> result(
                    SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE,
                    "Inconclusive",
                    isSecure = null,
                    detail = detail,
                    snapshot = snapshot,
                    statusCopy = tiocstiStatusCopy(SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE),
                    detailCopy = boundaryDetailCopy(evidence, snapshot.reason),
                )

                else -> result(
                    SelinuxTiocstiBoundaryVerdict.UNAVAILABLE,
                    "Unavailable",
                    isSecure = null,
                    detail = detail,
                    snapshot = snapshot,
                    statusCopy = tiocstiStatusCopy(SelinuxTiocstiBoundaryVerdict.UNAVAILABLE),
                    detailCopy = boundaryDetailCopy(evidence, snapshot.reason),
                )
            }
        }
        if (!isOrdinaryAppContext(snapshot.context)) {
            return result(
                SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE,
                "Inconclusive",
                isSecure = null,
                detail = "$detail | Context is not an ordinary untrusted_app domain; strong classification requires it.",
                snapshot = snapshot,
                statusCopy = tiocstiStatusCopy(SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE),
                detailCopy = boundaryDetailCopy(
                    evidence,
                    snapshot.reason,
                    uiMsg(K.DETAIL_TIOCSTI_CONTEXT_NOT_ORDINARY),
                ),
            )
        }
        val denied = snapshot.tiocstiRet == -1 && snapshot.tiocstiErrno == EACCES
        if (denied) {
            return result(
                SelinuxTiocstiBoundaryVerdict.DENIED_EACCES,
                SelinuxTiocstiBoundaryVerdict.DENIED_EACCES.label,
                isSecure = true,
                detail = "$detail | EACCES is the stock enforcing denial; it does not prove an unmodified policy.",
                snapshot = snapshot,
                statusCopy = tiocstiStatusCopy(SelinuxTiocstiBoundaryVerdict.DENIED_EACCES),
                detailCopy = boundaryDetailCopy(
                    evidence,
                    snapshot.reason,
                    uiMsg(K.DETAIL_TIOCSTI_DENIED_EACCES),
                ),
            )
        }
        val verdict = if (snapshot.tiocstiRet >= 0) {
            SelinuxTiocstiBoundaryVerdict.ALLOWED
        } else {
            SelinuxTiocstiBoundaryVerdict.NOT_DENIED
        }
        val strong = mode != SelinuxMode.PERMISSIVE && mode != SelinuxMode.DISABLED
        val statusCopy = tiocstiStatusCopy(verdict, if (strong) null else mode)
        val detailCopy = boundaryDetailCopy(
            evidence,
            snapshot.reason,
            uiMsg(
                if (strong) K.DETAIL_TIOCSTI_NOT_DENIED_STRONG else K.DETAIL_TIOCSTI_NOT_DENIED_MODE,
                argRaw(mode.name),
            ),
        )
        return result(
            verdict,
            if (strong) verdict.label else "${verdict.label} (${mode.name.lowercase()})",
            isSecure = if (strong) false else null,
            detail = buildString {
                append(detail)
                append(" | ")
                if (strong) {
                    append("The ioctl was not denied by SELinux while the report mode is $mode; ")
                    append("this supports modified policy or an unexpected kernel path, not root-tool identification.")
                } else {
                    append("SELinux mode is $mode, so the outcome is attributed to the mode rather than a boundary bypass.")
                }
            },
            snapshot = snapshot,
            statusCopy = statusCopy,
            detailCopy = detailCopy,
        )
    }

    private fun isOrdinaryAppContext(context: String): Boolean =
        context.startsWith("u:r:untrusted_app")

    private fun buildDetail(snapshot: SelinuxTiocstiBoundarySnapshot, mode: SelinuxMode): String =
        "Mode=$mode UID=${snapshot.uid} context=${snapshot.context.ifEmpty { "<unreadable>" }} " +
            "tracer=${snapshot.tracerPid} ptmx_errno=${snapshot.ptmxOpenErrno} ptn=${snapshot.ptn} " +
            "tiocgptn_errno=${snapshot.tiocgptnErrno} tiocsptlck_errno=${snapshot.tiocsptlckErrno} " +
            "pts_errno=${snapshot.ptsOpenErrno} tiocsti_ret=${snapshot.tiocstiRet} " +
            "tiocsti_errno=${snapshot.tiocstiErrno}" +
            (snapshot.reason?.let { " reason=$it" } ?: "")

    private fun unavailable(): SelinuxCheckResult = SelinuxCheckResult(
        method = SelinuxOracle.TIOCSTI_BOUNDARY.label,
        status = "Unavailable",
        statusCopy = tiocstiStatusCopy(SelinuxTiocstiBoundaryVerdict.UNAVAILABLE),
        isSecure = null,
        permissionDenied = false,
        details = "No TIOCSTI boundary observation.",
        detailCopy = listOf(uiMsg(K.DETAIL_TIOCSTI_NO_OBSERVATION)),
        oracle = SelinuxOracle.TIOCSTI_BOUNDARY,
        tiocstiBoundary = SelinuxTiocstiBoundaryReading(
            verdict = SelinuxTiocstiBoundaryVerdict.UNAVAILABLE,
        ),
    )

    private fun result(
        verdict: SelinuxTiocstiBoundaryVerdict,
        status: String,
        isSecure: Boolean?,
        detail: String,
        snapshot: SelinuxTiocstiBoundarySnapshot,
        statusCopy: SelinuxText,
        detailCopy: List<SelinuxText>,
    ): SelinuxCheckResult = SelinuxCheckResult(
        method = SelinuxOracle.TIOCSTI_BOUNDARY.label,
        status = status,
        statusCopy = statusCopy,
        isSecure = isSecure,
        permissionDenied = false,
        details = detail,
        detailCopy = detailCopy,
        oracle = SelinuxOracle.TIOCSTI_BOUNDARY,
        tiocstiBoundary = SelinuxTiocstiBoundaryReading(
            verdict = verdict,
            tracerPid = snapshot.tracerPid,
            tiocstiErrno = snapshot.tiocstiErrno,
        ),
    )
}
