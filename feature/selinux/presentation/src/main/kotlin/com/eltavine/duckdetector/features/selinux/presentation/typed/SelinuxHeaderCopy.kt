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
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import com.eltavine.duckdetector.features.selinux.domain.contextValidityResult
import com.eltavine.duckdetector.features.selinux.domain.contextValiditySupportState
import com.eltavine.duckdetector.features.selinux.domain.firstTrustedPolicyRuleHit
import com.eltavine.duckdetector.features.selinux.domain.isRootSocketFinding
import com.eltavine.duckdetector.features.selinux.domain.ksuContextTimingDetected
import com.eltavine.duckdetector.features.selinux.domain.policyloadSeqnoResult
import com.eltavine.duckdetector.features.selinux.domain.procAttrCurrentResult
import com.eltavine.duckdetector.features.selinux.domain.sidtabReading
import com.eltavine.duckdetector.features.selinux.presentation.auditIntegrityStatus
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.modeStatus
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxHeaderFact
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxHeaderFactCopy
import com.eltavine.duckdetector.features.selinux.presentation.policyWeaknessStatus

internal fun buildSubtitleCopy(report: SelinuxReport): List<UiText> = when (report.stage) {
    SelinuxStage.LOADING -> listOf(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_LOADING))
    SelinuxStage.FAILED -> listOf(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_FAILED))
    SelinuxStage.READY -> buildList {
        add(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_BASE, countArg(7)))
        if (report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING }) {
            add(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_ATTR_TIMING))
        }
        if (report.methods.any { it.oracle == SelinuxOracle.APP_ZYGOTE_AVC_LOOKUPS }) {
            add(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_AVC_COUNTERS))
        }
        if (report.policyAnalysis != null) add(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_POLICY))
        if (report.auditIntegrity != null) add(selMsg(SelinuxHeadlineCopyKey.SUBTITLE_AUDIT))
    }
}

internal fun trustedPolicyRuleVerdictCopy(): UiText =
    selMsg(SelinuxHeadlineCopyKey.TRUSTED_RULE_VERDICT)

internal fun buildVerdictCopy(report: SelinuxReport): UiText {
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
        SelinuxStage.LOADING -> selMsg(SelinuxHeadlineCopyKey.VERDICT_LOADING)
        SelinuxStage.FAILED -> selMsg(SelinuxHeadlineCopyKey.VERDICT_FAILED)
        SelinuxStage.READY -> when (report.mode) {
            SelinuxMode.ENFORCING -> when {
                report.auditIntegrity?.state == SelinuxAuditIntegrityState.TAMPERED ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_AUDIT_REWRITE)

                report.methods.any {
                    it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false
                } -> selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_TIOCSTI_BOUNDARY)

                report.methods.any {
                    it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                } -> selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ISOLATED_BOUNDARY)

                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.KSU_PRESENT ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_KSU_CONTEXT)

                report.methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_XXKSU_FD_REUSE)

                report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ACCESS_TAIL)

                report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_CONTEXT_NUL)

                policyloadSeqno?.isSecure == false ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_SEQNO_SPLIT)

                report.methods.any { it.isRootSocketFinding() } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ROOT_SOCKET)

                report.methods.any { it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_PRIVILEGED_SOCKET)

                procAttrCurrent?.isSecure == false ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_PRIVILEGED_CONTEXTS)

                report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ATTR_TIMING)

                report.methods.any { it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.dirtySepolicyDanger } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_DIRTY_SEPOLICY)

                report.ksuContextTimingDetected() ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_KSU_TIMING)

                dirtyPolicyHit != null ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_DIRTY_RULE)

                dirtySepolicyCompatibility != null ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_DIRTY_SEPOLICY)

                appZygoteCarrierState == AppZygoteCarrierSupportState.UNTRUSTED ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_UNTRUSTED_CARRIER)

                sidtabReading(report)?.verdict == SelinuxSidtabVerdict.DISCREPANCY_OBSERVED ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_SIDTAB)

                appZygoteCarrierState == AppZygoteCarrierSupportState.FAILED ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_CARRIER_FAILURE)

                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.SELF_TEST_FAILED ->
                    selMsg(
                        if (repeatabilityFailed) SelinuxHeadlineCopyKey.VERDICT_ENFORCING_UNSTABLE_ORACLE
                        else SelinuxHeadlineCopyKey.VERDICT_ENFORCING_UNTRUSTED_ORACLE,
                    )

                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.AMBIGUOUS ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_CONTEXT_SPLIT)

                report.auditIntegrity?.state == SelinuxAuditIntegrityState.EXPOSED ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_AUDIT_EXPOSURE)

                report.policyAnalysis?.weakness == SelinuxPolicyWeakness.SEVERE ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_WEAK_POLICY)

                report.auditIntegrity?.state == SelinuxAuditIntegrityState.RESIDUE ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_AUDIT_RISK)

                report.policyAnalysis?.weakness == SelinuxPolicyWeakness.MODERATE ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_POLICY_DRIFT)

                report.policyAnalysis?.weakness == SelinuxPolicyWeakness.MINOR ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_MINOR_DRIFT)

                else -> selMsg(SelinuxHeadlineCopyKey.VERDICT_ENFORCING)
            }

            SelinuxMode.PERMISSIVE -> selMsg(SelinuxHeadlineCopyKey.VERDICT_PERMISSIVE)
            SelinuxMode.DISABLED -> selMsg(SelinuxHeadlineCopyKey.VERDICT_DISABLED)
            SelinuxMode.UNKNOWN -> when {
                report.methods.any {
                    it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false
                } -> selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_TIOCSTI_BOUNDARY)

                report.methods.any {
                    it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                } -> selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ISOLATED_BOUNDARY)

                report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ACCESS_TAIL)

                report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_CONTEXT_NUL)

                report.methods.any { it.isRootSocketFinding() } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ROOT_SOCKET)

                report.methods.any { it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false } ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_PRIVILEGED_SOCKET)

                dirtySepolicyCompatibility != null ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_DIRTY_SEPOLICY)

                report.ksuContextTimingDetected() ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_KSU_TIMING)

                appZygoteCarrierState == AppZygoteCarrierSupportState.FAILED ->
                    selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_CARRIER_FAILURE)

                else -> selMsg(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN)
            }
        }
    }
}

internal fun buildHeaderFactsCopy(report: SelinuxReport): List<SelinuxHeaderFactCopy> {
    val policy = report.policyAnalysis
    return listOf(
        SelinuxHeaderFactCopy(
            fact = SelinuxHeaderFact.MODE,
            label = selMsg(SelinuxHeadlineCopyKey.FACT_MODE),
            value = modeFactCopy(report),
            status = modeStatus(report.mode),
        ),
        SelinuxHeaderFactCopy(
            fact = SelinuxHeaderFact.POLICY,
            label = selMsg(SelinuxHeadlineCopyKey.FACT_POLICY),
            value = policyWeaknessCopy(policy?.weakness),
            status = policyWeaknessStatus(policy?.weakness),
        ),
        SelinuxHeaderFactCopy(
            fact = SelinuxHeaderFact.AUDIT,
            label = selMsg(SelinuxHeadlineCopyKey.FACT_AUDIT),
            value = auditIntegrityCopy(report.auditIntegrity),
            status = auditIntegrityStatus(report.auditIntegrity),
        ),
        SelinuxHeaderFactCopy(
            fact = SelinuxHeaderFact.CONTEXT,
            label = selMsg(SelinuxHeadlineCopyKey.FACT_CONTEXT),
            value = report.contextType?.let(::selRaw) ?: selMsg(SelinuxCommonCopyKey.VALUE_UNKNOWN),
            status = when {
                policy?.dangerousTypesFound?.isNotEmpty() == true -> DetectorStatus.danger()
                report.contextType != null -> DetectorStatus.allClear()
                else -> DetectorStatus.info(InfoKind.SUPPORT)
            },
        ),
    )
}
