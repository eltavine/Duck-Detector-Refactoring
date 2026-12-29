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


package com.eltavine.duckdetector.features.selinux.presentation.typed

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.AppZygoteCarrierSupportState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAppZygoteTimingVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import com.eltavine.duckdetector.features.selinux.domain.SelinuxProcAttrCurrentVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import com.eltavine.duckdetector.features.selinux.domain.avcLookupReading
import com.eltavine.duckdetector.features.selinux.domain.contextValidityResult
import com.eltavine.duckdetector.features.selinux.domain.contextValiditySupportState
import com.eltavine.duckdetector.features.selinux.domain.firstTrustedPolicyRuleHit
import com.eltavine.duckdetector.features.selinux.domain.isRootSocketFinding
import com.eltavine.duckdetector.features.selinux.domain.policyloadSeqnoResult
import com.eltavine.duckdetector.features.selinux.domain.procAttrCurrentResult
import com.eltavine.duckdetector.features.selinux.domain.sidtabReading
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.methodStatus
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxImpactCopy

internal fun buildImpactItemsCopy(report: SelinuxReport): List<SelinuxImpactCopy> {
    val contextValidity = contextValidityResult(report)
    val procAttrCurrent = procAttrCurrentResult(report)
    val policyloadSeqno = policyloadSeqnoResult(report)
    val dirtyPolicyHit = firstTrustedPolicyRuleHit(report)
    val repeatabilityFailed = contextValidity?.contextValidity?.repeatabilityFailed == true
    val appZygoteCarrierState = contextValiditySupportState(contextValidity)
    if (report.stage != SelinuxStage.READY) {
        return when (report.stage) {
            SelinuxStage.LOADING -> listOf(SelinuxImpactCopy(
                selMsg(SelinuxImpactCopyKey.LOADING_GATHERING),
                DetectorStatus.info(InfoKind.SUPPORT),
            ))
            SelinuxStage.FAILED -> listOf(SelinuxImpactCopy(
                report.errorMessage?.let(::selRaw) ?: selMsg(SelinuxImpactCopyKey.FAILED_FALLBACK),
                DetectorStatus.info(InfoKind.ERROR),
            ))
            SelinuxStage.READY -> emptyList()
        }
    }
    val items = mutableListOf<SelinuxImpactCopy>()
    fun add(key: SelinuxImpactCopyKey, status: DetectorStatus, vararg args: com.eltavine.duckdetector.core.copy.TextArg) {
        items += SelinuxImpactCopy(selMsg(key, *args), status)
    }
    when (report.mode) {
        SelinuxMode.ENFORCING -> {
            add(SelinuxImpactCopyKey.ENFORCING_MAC_ACTIVE, DetectorStatus.allClear())
            add(SelinuxImpactCopyKey.ENFORCING_VIOLATIONS_BLOCKED, DetectorStatus.allClear())
            if (report.paradoxDetected) add(SelinuxImpactCopyKey.ENFORCING_PARADOX_POSITIVE, DetectorStatus.allClear())
            when (report.auditIntegrity?.state) {
                SelinuxAuditIntegrityState.TAMPERED -> add(SelinuxImpactCopyKey.AUDIT_TAMPERED, DetectorStatus.danger())
                SelinuxAuditIntegrityState.EXPOSED -> add(SelinuxImpactCopyKey.AUDIT_EXPOSED, DetectorStatus.warning())
                SelinuxAuditIntegrityState.RESIDUE -> add(SelinuxImpactCopyKey.AUDIT_RESIDUE, DetectorStatus.warning())
                SelinuxAuditIntegrityState.INCONCLUSIVE -> add(
                    SelinuxImpactCopyKey.AUDIT_INCONCLUSIVE, DetectorStatus.info(InfoKind.SUPPORT))
                SelinuxAuditIntegrityState.CLEAR, null -> Unit
            }
            when (report.policyAnalysis?.weakness) {
                SelinuxPolicyWeakness.MODERATE -> add(SelinuxImpactCopyKey.POLICY_DRIFT, DetectorStatus.warning())
                SelinuxPolicyWeakness.SEVERE -> add(SelinuxImpactCopyKey.POLICY_WEAKENED, DetectorStatus.danger())
                else -> Unit
            }
        }
        SelinuxMode.PERMISSIVE -> {
            add(SelinuxImpactCopyKey.PERMISSIVE_LOGGED, DetectorStatus.danger())
            add(SelinuxImpactCopyKey.PERMISSIVE_APPS_FAIL, DetectorStatus.danger())
        }
        SelinuxMode.DISABLED -> {
            add(SelinuxImpactCopyKey.DISABLED_MAC, DetectorStatus.danger())
            add(SelinuxImpactCopyKey.DISABLED_CDD, DetectorStatus.danger())
        }
        SelinuxMode.UNKNOWN -> add(SelinuxImpactCopyKey.UNKNOWN_INCONCLUSIVE, DetectorStatus.info(InfoKind.ERROR))
    }
    report.methods.firstOrNull { it.oracle == SelinuxOracle.SOCKET_CONTEXT }?.let { socket ->
        val copy = when {
            socket.isRootSocketFinding() -> SelinuxImpactCopy(
                selMsg(SelinuxImpactCopyKey.SOCKET_ROOT, rawArg(socket.socketContextDetections.joinToString())),
                methodStatus(socket),
            )
            socket.isSecure == false -> SelinuxImpactCopy(
                selMsg(SelinuxImpactCopyKey.SOCKET_PRIVILEGED), methodStatus(socket))
            else -> SelinuxImpactCopy(
                selMsg(SelinuxImpactCopyKey.SOCKET_CLEAN, nestedArg(socket.typedStatus())), methodStatus(socket))
        }
        items += copy
    }
    when (contextValidity?.contextValidity?.verdict) {
        SelinuxContextValidityVerdict.KSU_PRESENT -> add(SelinuxImpactCopyKey.CONTEXT_KSU_PRESENT, DetectorStatus.danger())
        SelinuxContextValidityVerdict.CLEAN -> add(SelinuxImpactCopyKey.CONTEXT_CLEAN, DetectorStatus.allClear())
        SelinuxContextValidityVerdict.SELF_TEST_FAILED -> add(
            if (repeatabilityFailed) SelinuxImpactCopyKey.CONTEXT_UNSTABLE
            else SelinuxImpactCopyKey.CONTEXT_UNTRUSTED_ORACLE,
            DetectorStatus.warning(),
        )
        SelinuxContextValidityVerdict.AMBIGUOUS -> add(SelinuxImpactCopyKey.CONTEXT_SPLIT, DetectorStatus.warning())
        SelinuxContextValidityVerdict.UNSUPPORTED -> {
            val status = when (appZygoteCarrierState) {
                AppZygoteCarrierSupportState.UNTRUSTED, AppZygoteCarrierSupportState.FAILED -> DetectorStatus.warning()
                AppZygoteCarrierSupportState.AVAILABLE -> DetectorStatus.info(InfoKind.SUPPORT)
            }
            val text = contextValidity.typedDetails().firstOrNull()
                ?: selMsg(SelinuxImpactCopyKey.CONTEXT_UNAVAILABLE)
            items += SelinuxImpactCopy(text, status)
        }
        else -> Unit
    }
    when {
        policyloadSeqno?.isSecure == false -> add(SelinuxImpactCopyKey.SEQNO_SPLIT, DetectorStatus.danger())
        policyloadSeqno?.isSecure == true -> add(SelinuxImpactCopyKey.SEQNO_COHERENT, DetectorStatus.allClear())
        policyloadSeqno != null -> items += SelinuxImpactCopy(
            policyloadSeqno.typedDetails().firstOrNull() ?: selMsg(SelinuxImpactCopyKey.SEQNO_UNAVAILABLE),
            DetectorStatus.info(InfoKind.SUPPORT),
        )
    }
    when {
        procAttrCurrent?.isSecure == false -> add(
            SelinuxImpactCopyKey.ATTR_CURRENT_RECOGNIZED, DetectorStatus.warning(),
            rawArg(procAttrCurrent.attrCurrentDetections.joinToString()))
        procAttrCurrent?.attrCurrentVerdict == SelinuxProcAttrCurrentVerdict.NOT_RECOGNIZED -> add(
            SelinuxImpactCopyKey.ATTR_CURRENT_NOT_RECOGNIZED, DetectorStatus.info(InfoKind.SUPPORT))
        procAttrCurrent != null -> add(
            SelinuxImpactCopyKey.ATTR_CURRENT_COVERAGE, DetectorStatus.info(InfoKind.SUPPORT),
            nestedArg(procAttrCurrent.typedStatus()))
    }
    if (report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING && it.isSecure == false }) {
        add(SelinuxImpactCopyKey.ATTR_TIMING_ANOMALY, DetectorStatus.danger())
    }
    if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false }) {
        add(SelinuxImpactCopyKey.XXKSU_FD_REUSE, DetectorStatus.danger())
    }
    if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false }) {
        add(SelinuxImpactCopyKey.ACCESS_TAIL, DetectorStatus.danger())
    }
    if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false }) {
        add(SelinuxImpactCopyKey.CONTEXT_NUL, DetectorStatus.danger())
    }
    if (report.methods.any {
            it.oracle == SelinuxOracle.APP_ZYGOTE_ATTR_TIMING &&
                it.avcLookup?.timingVerdict == SelinuxAppZygoteTimingVerdict.POSITIVE
        }) {
        add(SelinuxImpactCopyKey.APP_ZYGOTE_TIMING, DetectorStatus.danger())
    }
    if (avcLookupReading(report)?.extraLookupObserved == true) {
        add(SelinuxImpactCopyKey.AVC_EXTRA_LOOKUP, DetectorStatus.info(InfoKind.SUPPORT))
    }
    if (dirtyPolicyHit != null) {
        add(SelinuxImpactCopyKey.TRUSTED_RULE_ALLOWED, DetectorStatus.warning(),
            nestedArg(dirtyPolicyHit.typedRuleDisplay()))
    }
    if (sidtabReading(report)?.verdict == SelinuxSidtabVerdict.DISCREPANCY_OBSERVED) {
        add(SelinuxImpactCopyKey.SIDTAB_DISCREPANCY, DetectorStatus.warning())
    }
    if (report.methods.any {
            it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false
        }) {
        add(SelinuxImpactCopyKey.TIOCSTI_BOUNDARY, DetectorStatus.danger())
    }
    if (report.methods.any {
            it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
        }) {
        add(SelinuxImpactCopyKey.ISOLATED_BOUNDARY, DetectorStatus.danger())
    }
    return items
}
