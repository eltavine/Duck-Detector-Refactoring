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

package com.eltavine.duckdetector.features.selinux.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.AppZygoteCarrierSupportState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabVerdict
import com.eltavine.duckdetector.features.selinux.domain.sidtabReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.isRootSocketFinding
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import com.eltavine.duckdetector.features.selinux.domain.contextValidityResult
import com.eltavine.duckdetector.features.selinux.domain.contextValiditySupportState
import com.eltavine.duckdetector.features.selinux.domain.firstTrustedPolicyRuleHit
import com.eltavine.duckdetector.features.selinux.domain.ksuContextTimingDetected
import com.eltavine.duckdetector.features.selinux.domain.policyloadSeqnoResult
import com.eltavine.duckdetector.features.selinux.domain.procAttrCurrentResult
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxHeaderFact
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxHeaderFactModel

internal fun buildSubtitle(report: SelinuxReport): String {
    return when (report.stage) {
        SelinuxStage.LOADING -> "sysfs + getenforce + proc attr + app_zygote zygotePreload seqno + context oracle + policy + audit"
        SelinuxStage.FAILED -> "local status probe failed"
        SelinuxStage.READY -> buildString {
            append("7 local checks")
            if (report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING }) {
                append(" + attr/current timing")
            }
            if (report.methods.any { it.oracle == SelinuxOracle.APP_ZYGOTE_AVC_LOOKUPS }) {
                append(" + app_zygote AVC counters")
            }
            if (report.policyAnalysis != null) {
                append(" + policy")
            }
            if (report.auditIntegrity != null) {
                append(" + audit integrity + side-channel")
            }
        }
    }
}

internal fun buildVerdict(report: SelinuxReport): String {
    val contextValidity = contextValidityResult(report)
    val procAttrCurrent = procAttrCurrentResult(report)
    val policyloadSeqno = policyloadSeqnoResult(report)
    val dirtyPolicyHit = firstTrustedPolicyRuleHit(report)
    val dirtySepolicyCompatibility = report.methods.firstOrNull {
        it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.isSecure == false
    }
    val repeatabilityFailed = contextValidity?.contextValidity?.repeatabilityFailed == true
    val appZygoteCarrierState = contextValiditySupportState(contextValidity)
    return when (report.stage) {
        SelinuxStage.LOADING -> "Scanning SELinux state"
        SelinuxStage.FAILED -> "SELinux scan failed"
        SelinuxStage.READY -> when (report.mode) {
            SelinuxMode.ENFORCING -> when {
                report.auditIntegrity?.state == SelinuxAuditIntegrityState.TAMPERED -> "Enforcing with audit rewrite"
                report.methods.any { it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false } ->
                    "Enforcing with TIOCSTI boundary not enforced"
                report.methods.any {
                    it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                } -> "Enforcing with isolated app data access"
                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.KSU_PRESENT ->
                    "Enforcing with KSU context materialized"
                report.methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false } ->
                    "Enforcing with xxksu SELinuxFS transaction-state anomaly"
                report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false } ->
                    "Enforcing with SELinuxFS /access ignored-tail anomaly"
                report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false } ->
                    "Enforcing with SELinuxFS /context NUL-tail anomaly"
                policyloadSeqno?.isSecure == false -> "Enforcing with app_zygote seqno split"
                report.methods.any { it.isRootSocketFinding() } ->
                    "Enforcing with root-framework policy recognized through a socket"
                report.methods.any { it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false } ->
                    "Enforcing with privileged contexts recognized through a socket"
                procAttrCurrent?.isSecure == false -> "Enforcing with recognized privileged contexts"
                report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING && it.isSecure == false } ->
                    "Enforcing with SELinux attr/current timing anomaly"
                report.methods.any { it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.dirtySepolicyDanger } ->
                    "Enforcing with DirtySepolicy anomaly"
                report.ksuContextTimingDetected() -> "Enforcing with KSU context timing anomaly"
                dirtyPolicyHit != null -> trustedPolicyRuleVerdict()
                dirtySepolicyCompatibility != null -> "Enforcing with DirtySepolicy anomaly"
                appZygoteCarrierState == AppZygoteCarrierSupportState.UNTRUSTED ->
                    "Enforcing with untrusted app_zygote carrier"
                sidtabReading(report)?.verdict == SelinuxSidtabVerdict.DISCREPANCY_OBSERVED ->
                    "Enforcing with SID-table query discrepancy"
                appZygoteCarrierState == AppZygoteCarrierSupportState.FAILED ->
                    "Enforcing with app_zygote carrier startup failure"

                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.SELF_TEST_FAILED ->
                    if (repeatabilityFailed) {
                        "Enforcing with unstable context oracle"
                    } else {
                        "Enforcing with untrusted context oracle"
                    }

                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.AMBIGUOUS ->
                    "Enforcing with context split"

                report.auditIntegrity?.state == SelinuxAuditIntegrityState.EXPOSED -> "Enforcing with audit exposure"
                report.policyAnalysis?.weakness == SelinuxPolicyWeakness.SEVERE -> "Enforcing with weak policy"
                report.auditIntegrity?.state == SelinuxAuditIntegrityState.RESIDUE -> "Enforcing with audit risk"
                report.policyAnalysis?.weakness == SelinuxPolicyWeakness.MODERATE -> "Enforcing with policy drift"
                report.policyAnalysis?.weakness == SelinuxPolicyWeakness.MINOR -> "Enforcing with minor drift"
                else -> "Enforcing"
            }

            SelinuxMode.PERMISSIVE -> "Permissive"
            SelinuxMode.DISABLED -> "Disabled"
            SelinuxMode.UNKNOWN -> when {
                report.methods.any { it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false } ->
                    "SELinux mode unknown with TIOCSTI boundary anomaly"
                report.methods.any {
                    it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                } -> "SELinux mode unknown with isolated app data access anomaly"
                report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false } ->
                    "SELinux mode unknown with SELinuxFS /access ignored-tail anomaly"
                report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false } ->
                    "SELinux mode unknown with SELinuxFS /context NUL-tail anomaly"
                report.methods.any { it.isRootSocketFinding() } ->
                    "Root-framework socket contexts recognized; SELinux mode unknown"
                report.methods.any { it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false } ->
                    "Privileged socket contexts recognized; SELinux mode unknown"
                dirtySepolicyCompatibility != null -> "SELinux mode unknown with DirtySepolicy anomaly"
                report.ksuContextTimingDetected() -> "SELinux mode unknown with KSU context timing anomaly"
                appZygoteCarrierState == AppZygoteCarrierSupportState.FAILED ->
                    "App Zygote carrier startup failure; SELinux mode unknown"
                else -> "Unknown"
            }
        }
    }
}

internal fun buildSummary(report: SelinuxReport): String {
    val contextValidity = contextValidityResult(report)
    val procAttrCurrent = procAttrCurrentResult(report)
    val policyloadSeqno = policyloadSeqnoResult(report)
    val dirtyPolicyHit = firstTrustedPolicyRuleHit(report)
    val dirtySepolicyCompatibility = report.methods.firstOrNull {
        it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.isSecure == false
    }
    val socketContext = report.methods.firstOrNull {
        it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false
    }
    // Coverage states stay in the method row; only a finding belongs in the summary.
    val sidtabDiscrepancy = sidtabReading(report)?.takeIf { it.verdict == SelinuxSidtabVerdict.DISCREPANCY_OBSERVED }
    val repeatabilityFailed = contextValidity?.contextValidity?.repeatabilityFailed == true
    val appZygoteCarrierState = contextValiditySupportState(contextValidity)
    return when (report.stage) {
        SelinuxStage.LOADING ->
            "Checking sysfs, getenforce, /proc/self/attr/current, and app_zygote attr writes before deriving final mode with paradox logic."

        SelinuxStage.FAILED ->
            report.errorMessage
                ?: "SELinux scan failed before the detector could assemble local evidence."

        SelinuxStage.READY -> when (report.mode) {
            SelinuxMode.ENFORCING -> {
                val base = when (report.policyAnalysis?.weakness) {
                    SelinuxPolicyWeakness.SEVERE ->
                        "SELinux is enforcing, but the policy looks severely weakened or modified."

                    SelinuxPolicyWeakness.MODERATE ->
                        "SELinux is enforcing, but policy analysis found noticeable drift."

                    SelinuxPolicyWeakness.MINOR ->
                        "SELinux is enforcing and only minor policy drift surfaced."

                    SelinuxPolicyWeakness.NONE, null ->
                        if (socketContext != null) {
                            if (socketContext.isRootSocketFinding())
                                "SELinux is enforcing, but controlled Netlink socket relabels recognized root-framework policy."
                            else "SELinux is enforcing, but controlled Netlink socket relabels recognized non-stock framework policy."
                        } else if (report.methods.any {
                                it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false
                            }) {
                            "SELinux is enforcing, but a SELinuxFS /access ignored-tail anomaly was observed."
                        } else if (report.methods.any {
                                it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false
                            }) {
                            "SELinux is enforcing, but a SELinuxFS /context NUL-tail anomaly was observed."
                        } else if (sidtabDiscrepancy != null) {
                            "SELinux is enforcing, but the SID-table experiment did not match stock registration behavior."
                        } else {
                            "SELinux is enforcing."
                        }
                }
                val extra = buildList {
                    socketContext?.socketContextDetections?.takeIf { it.isNotEmpty() }?.let {
                        add("Netlink socket context recognition: ${it.joinToString()}.")
                    }
                    if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false }) {
                        add("The app_zygote carrier observed a same-FD early-return anomaly for a ksu/ksu_file candidate context, matching the behavior reproduced on the tested backslashxx fork.")
                    }
                    if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false }) {
                        add("The app_zygote carrier observed EINVAL for :ksu: and :ksu_file: in a SELinuxFS /access field ignored by the stock parser, while equivalent benign tails returned the same access decision. This is an implementation-specific anomaly, not universal proof of root.")
                    }
                    if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false }) {
                        add("The app_zygote carrier observed EINVAL only when hidden-type tokens appeared after the first NUL in a valid SELinuxFS /context request. Equivalent benign tails returned the same canonical context. This shares the scanner mechanism of the /access signal, not an independent root proof.")
                    }
                    if (report.ksuContextTimingDetected()) {
                        add("KSU and invalid SELinux contexts had different query timings.")
                    }
                    if (report.methods.any { it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false }) {
                        add("The ordinary app process observed TIOCSTI on a pty without the expected SELinux EACCES denial.")
                    }
                    if (report.methods.any {
                            it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                        }) {
                        add("The isolated app process accessed the app data directory while SELinux was enforcing.")
                    }
                    if (report.paradoxDetected) {
                        add("Permission-denied probes also reinforced the enforcing verdict.")
                    }
                    if (procAttrCurrent?.isSecure == false) {
                        add(
                            "Controlled app_zygote writes repeatedly recognized privileged contexts: ${
                                procAttrCurrent.attrCurrentDetections.joinToString()
                            }. This is supporting policy evidence with limited version coverage.",
                        )
                    }
                    if (policyloadSeqno?.isSecure == false) {
                        add("The zygotePreload app_zygote carrier observed a policyload/access seqno split; treat this as KernelSU-specific evidence bounded to the preload carrier.")
                    }
                    if (report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING && it.isSecure == false }) {
                        add("A strong, repeatable ordinary-app attr/current timing asymmetry was observed; attribution remains device-dependent.")
                    }
                    if (dirtyPolicyHit != null) {
                        add(trustedPolicyRuleSummary(dirtyPolicyHit))
                    }
                    if (dirtySepolicyCompatibility != null) {
                        add("DirtySepolicy 2.2 compatibility: ${dirtySepolicyCompatibility.status}. Check its Raw protocol details for the original failure or warning reasons; this is not automatically root attribution.")
                    }
                    sidtabDiscrepancy?.let { add(sidtabExplanation(it)) }
                    when (report.auditIntegrity?.state) {
                        SelinuxAuditIntegrityState.TAMPERED ->
                            add("Recent audit or log markers suggest logd output is being rewritten before apps inspect it.")

                        SelinuxAuditIntegrityState.EXPOSED ->
                            add("Recent audit evidence exposed readable SELinux AVC denial lines, which indicates audit side-channel leakage rather than direct root-process proof.")

                        SelinuxAuditIntegrityState.RESIDUE ->
                            add("Readable auditpatch residue suggests the audit surface may be rewritten.")

                        SelinuxAuditIntegrityState.INCONCLUSIVE ->
                            add("Audit rewrite checks remained non-proving from the current app context.")

                        SelinuxAuditIntegrityState.CLEAR, null -> Unit
                    }
                }
                val contextNote = when (contextValidity?.contextValidity?.verdict) {
                    SelinuxContextValidityVerdict.KSU_PRESENT ->
                        "The context validity oracle accepted both KSU-specific contexts from the current carrier."

                    SelinuxContextValidityVerdict.CLEAN ->
                        "The context validity oracle rejected both KSU-specific contexts in live policy."

                    SelinuxContextValidityVerdict.SELF_TEST_FAILED ->
                        if (repeatabilityFailed) {
                            "The context validity oracle repeated inconsistently, so its KSU verdict was not trusted."
                        } else {
                            "The context validity oracle failed its self-test, so its KSU verdict was not trusted."
                        }

                    SelinuxContextValidityVerdict.AMBIGUOUS ->
                        "The context validity oracle split across the two KSU-specific contexts."

                    SelinuxContextValidityVerdict.UNSUPPORTED ->
                        when (appZygoteCarrierState) {
                            AppZygoteCarrierSupportState.UNTRUSTED ->
                                buildString {
                                    append("The dedicated app_zygote carrier did not land in the expected app_zygote context, so app_zygote-only SELinux evidence was not trusted.")
                                    contextValidity.details?.let {
                                        append(' ')
                                        append(it)
                                    }
                                }
                            AppZygoteCarrierSupportState.FAILED ->
                                buildString {
                                    append("WARNING: The dedicated app_zygote carrier failed to start or connect, so its SELinux preload checks did not complete. This is a detection-environment failure, not proof of policy tampering.")
                                    contextValidity.details?.let {
                                        append(' ')
                                        append(it)
                                    }
                                }
                            AppZygoteCarrierSupportState.AVAILABLE ->
                                contextValidity.details ?: "The context validity oracle stayed unavailable."
                        }

                    else -> null
                }
                listOf(base)
                    .plus(extra)
                    .plus(contextNote?.let { listOf(it) }.orEmpty())
                    .joinToString(" ")
            }

            SelinuxMode.PERMISSIVE ->
                "SELinux still labels activity, but violations are logged instead of blocked."

            SelinuxMode.DISABLED ->
                "Mandatory access control is off, so SELinux no longer constrains process behavior."

            SelinuxMode.UNKNOWN ->
                if (report.methods.any { it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false }) {
                    "Local probes did not resolve a stable SELinux mode, but the ordinary app process reached TIOCSTI without SELinux EACCES."
                } else if (report.methods.any {
                        it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                    }) {
                    "Local probes did not resolve a stable SELinux mode, but the isolated app process accessed the app data directory."
                } else if (socketContext != null) {
                    "SELinux mode is unresolved, but controlled Netlink socket relabels recognized: ${socketContext.socketContextDetections.joinToString()}."
                } else if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false }) {
                    "Local probes did not resolve a stable SELinux mode, but the app_zygote carrier observed a SELinuxFS /access ignored-tail anomaly."
                } else if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false }) {
                    "Local probes did not resolve a stable SELinux mode, but the app_zygote carrier observed a SELinuxFS /context NUL-tail anomaly."
                } else {
                    "Local probes did not resolve a stable SELinux mode."
                }
        }
    }
}

internal fun buildHeaderFacts(report: SelinuxReport): List<SelinuxHeaderFactModel> {
    val policy = report.policyAnalysis
    return listOf(
        SelinuxHeaderFactModel(
            fact = SelinuxHeaderFact.MODE,
            value = report.resolvedStatusLabel,
            status = modeStatus(report.mode),
        ),
        SelinuxHeaderFactModel(
            fact = SelinuxHeaderFact.POLICY,
            value = policyWeaknessLabel(policy?.weakness),
            status = policyWeaknessStatus(policy?.weakness),
        ),
        SelinuxHeaderFactModel(
            fact = SelinuxHeaderFact.AUDIT,
            value = auditIntegrityLabel(report.auditIntegrity),
            status = auditIntegrityStatus(report.auditIntegrity),
        ),
        SelinuxHeaderFactModel(
            fact = SelinuxHeaderFact.CONTEXT,
            value = report.contextType ?: "Unknown",
            status = when {
                policy?.dangerousTypesFound?.isNotEmpty() == true -> DetectorStatus.danger()
                report.contextType != null -> DetectorStatus.allClear()
                else -> DetectorStatus.info(InfoKind.SUPPORT)
            },
        ),
    )
}

internal fun modeStatus(mode: SelinuxMode): DetectorStatus {
    return when (mode) {
        SelinuxMode.ENFORCING -> DetectorStatus.allClear()
        SelinuxMode.PERMISSIVE, SelinuxMode.DISABLED -> DetectorStatus.danger()
        SelinuxMode.UNKNOWN -> DetectorStatus.info(InfoKind.ERROR)
    }
}
