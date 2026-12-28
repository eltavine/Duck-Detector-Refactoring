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

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedEnforceState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeSnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeState
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K

/**
 * AOSP private/app.te grants app_data_file directory access only to appdomain minus
 * isolated_app_all, so an isolated_app process normally receives EACCES on this stat.
 */
internal object SelinuxIsolatedBoundaryProbe {

    private const val EACCES = 13
    private const val ENOENT = 2
    private const val ENOTDIR = 20

    fun interpret(
        snapshot: SelinuxIsolatedProbeSnapshot?,
        mode: SelinuxMode,
    ): SelinuxCheckResult {
        if (snapshot == null) {
            return unavailable()
        }
        val detail = buildDetail(snapshot, mode)
        val evidence = isolatedBoundaryEvidence(snapshot, mode)
        if (snapshot.state != SelinuxIsolatedProbeState.COMPLETE || !snapshot.available) {
            return when (snapshot.state) {
                SelinuxIsolatedProbeState.UNSUPPORTED -> result(
                    SelinuxIsolatedBoundaryVerdict.UNSUPPORTED,
                    SelinuxIsolatedBoundaryVerdict.UNSUPPORTED.label,
                    isSecure = null,
                    detail = detail,
                    snapshot = snapshot,
                    statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.UNSUPPORTED),
                    detailCopy = boundaryDetailCopy(evidence, snapshot.reason),
                )

                SelinuxIsolatedProbeState.TRACED -> result(
                    SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE,
                    "Inconclusive",
                    isSecure = null,
                    detail = detail,
                    snapshot = snapshot,
                    statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE),
                    detailCopy = boundaryDetailCopy(evidence, snapshot.reason),
                )

                else -> result(
                    SelinuxIsolatedBoundaryVerdict.UNAVAILABLE,
                    "Unavailable",
                    isSecure = null,
                    detail = detail,
                    snapshot = snapshot,
                    statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.UNAVAILABLE),
                    detailCopy = boundaryDetailCopy(evidence, snapshot.reason),
                )
            }
        }
        val remainder = snapshot.uid % 100000
        if (snapshot.uid < 0 || remainder < 90000 || remainder >= 100000) {
            return result(
                SelinuxIsolatedBoundaryVerdict.UNSUPPORTED,
                SelinuxIsolatedBoundaryVerdict.UNSUPPORTED.label,
                isSecure = null,
                detail = "$detail | UID is outside the isolated range.",
                snapshot = snapshot,
                statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.UNSUPPORTED),
                detailCopy = boundaryDetailCopy(
                    evidence,
                    snapshot.reason,
                    uiMsg(K.DETAIL_ISOLATED_UID_RANGE),
                ),
            )
        }
        if (!isIsolatedAppContext(snapshot.context)) {
            return result(
                SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE,
                "Inconclusive",
                isSecure = null,
                detail = "$detail | Context is not an isolated_app domain.",
                snapshot = snapshot,
                statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE),
                detailCopy = boundaryDetailCopy(
                    evidence,
                    snapshot.reason,
                    uiMsg(K.DETAIL_ISOLATED_CONTEXT_MISMATCH),
                ),
            )
        }
        if (snapshot.statRet != 0) {
            return when (snapshot.statErrno) {
                EACCES -> result(
                    SelinuxIsolatedBoundaryVerdict.DENIED_EACCES,
                    SelinuxIsolatedBoundaryVerdict.DENIED_EACCES.label,
                    isSecure = true,
                    detail = "$detail | EACCES is the expected stock denial; it does not prove an unmodified policy.",
                    snapshot = snapshot,
                    statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.DENIED_EACCES),
                    detailCopy = boundaryDetailCopy(
                        evidence,
                        snapshot.reason,
                        uiMsg(K.DETAIL_ISOLATED_DENIED_EACCES),
                    ),
                )

                ENOENT, ENOTDIR -> result(
                    SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE,
                    "Inconclusive",
                    isSecure = null,
                    detail = "$detail | Data directory path did not resolve, so denial and absence cannot be separated.",
                    snapshot = snapshot,
                    statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE),
                    detailCopy = boundaryDetailCopy(
                        evidence,
                        snapshot.reason,
                        uiMsg(K.DETAIL_ISOLATED_PATH_UNRESOLVED),
                    ),
                )

                else -> result(
                    SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE,
                    "Inconclusive",
                    isSecure = null,
                    detail = detail,
                    snapshot = snapshot,
                    statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE),
                    detailCopy = boundaryDetailCopy(evidence, snapshot.reason),
                )
            }
        }
        val verdict = when (snapshot.enforceState) {
            SelinuxIsolatedEnforceState.ZERO -> SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE
            SelinuxIsolatedEnforceState.NONZERO -> SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING
            SelinuxIsolatedEnforceState.UNREADABLE,
            SelinuxIsolatedEnforceState.UNPARSEABLE -> if (mode == SelinuxMode.ENFORCING) {
                SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING
            } else {
                SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE
            }

            SelinuxIsolatedEnforceState.NOT_READ -> SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE
        }
        val isSecure = when (verdict) {
            SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING -> false
            else -> null
        }
        val suffix = when (verdict) {
            SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING ->
                " | Access succeeded while SELinux was enforcing; AOSP policy does not grant isolated_app this access. " +
                    "This is a policy observation, not identification of a root tool."

            SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE ->
                " | Access succeeded with enforce=0; this is attributed to permissive mode."

            else -> " | Enforce state could not be resolved; no integrity conclusion."
        }
        val noteKey = when (verdict) {
            SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING -> K.DETAIL_ISOLATED_ALLOWED_ENFORCING
            SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE -> K.DETAIL_ISOLATED_ALLOWED_PERMISSIVE
            else -> K.DETAIL_ISOLATED_ENFORCE_UNRESOLVED
        }
        return result(
            verdict = verdict,
            status = verdict.label,
            isSecure = isSecure,
            detail = detail + suffix,
            snapshot = snapshot,
            statusCopy = isolatedStatusCopy(verdict),
            detailCopy = boundaryDetailCopy(evidence, snapshot.reason, uiMsg(noteKey)),
        )
    }

    private fun isIsolatedAppContext(context: String): Boolean =
        context.startsWith("u:r:isolated_app") || context.startsWith("u:r:isolated_compute_app")

    private fun buildDetail(snapshot: SelinuxIsolatedProbeSnapshot, mode: SelinuxMode): String =
        "Mode=$mode UID=${snapshot.uid} context=${snapshot.context.ifEmpty { "<unreadable>" }} " +
            "tracer=${snapshot.tracerPid} data_dir=${snapshot.dataDir.ifEmpty { "<unavailable>" }} " +
            "stat_ret=${snapshot.statRet} stat_errno=${snapshot.statErrno} " +
            "enforce_state=${snapshot.enforceState.name} enforce_value=${snapshot.enforceValue ?: "n/a"}" +
            (snapshot.reason?.let { " reason=$it" } ?: "")

    private fun unavailable(): SelinuxCheckResult = SelinuxCheckResult(
        method = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY.label,
        status = "Unavailable",
        statusCopy = isolatedStatusCopy(SelinuxIsolatedBoundaryVerdict.UNAVAILABLE),
        isSecure = null,
        permissionDenied = false,
        details = "No isolated app-data boundary observation.",
        detailCopy = listOf(uiMsg(K.DETAIL_ISOLATED_NO_OBSERVATION)),
        oracle = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY,
        isolatedBoundary = SelinuxIsolatedBoundaryReading(
            verdict = SelinuxIsolatedBoundaryVerdict.UNAVAILABLE,
        ),
    )

    private fun result(
        verdict: SelinuxIsolatedBoundaryVerdict,
        status: String,
        isSecure: Boolean?,
        detail: String,
        snapshot: SelinuxIsolatedProbeSnapshot,
        statusCopy: SelinuxText,
        detailCopy: List<SelinuxText>,
    ): SelinuxCheckResult = SelinuxCheckResult(
        method = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY.label,
        status = status,
        statusCopy = statusCopy,
        isSecure = isSecure,
        permissionDenied = false,
        details = detail,
        detailCopy = detailCopy,
        oracle = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY,
        isolatedBoundary = SelinuxIsolatedBoundaryReading(
            verdict = verdict,
            statErrno = snapshot.statErrno,
            enforceValue = snapshot.enforceValue,
        ),
    )
}
