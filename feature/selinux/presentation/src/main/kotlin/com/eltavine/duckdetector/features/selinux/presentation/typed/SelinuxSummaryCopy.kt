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
import com.eltavine.duckdetector.features.selinux.domain.AppZygoteCarrierSupportState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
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
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey

internal fun buildSummaryCopy(report: SelinuxReport): List<UiText> {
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
    val sidtabDiscrepancy = sidtabReading(report)?.takeIf {
        it.verdict == SelinuxSidtabVerdict.DISCREPANCY_OBSERVED
    }
    val repeatabilityFailed = contextValidity?.contextValidity?.repeatabilityFailed == true
    val appZygoteCarrierState = contextValiditySupportState(contextValidity)
    return when (report.stage) {
        SelinuxStage.LOADING -> listOf(selMsg(SelinuxHeadlineCopyKey.SUMMARY_LOADING))
        SelinuxStage.FAILED -> listOf(
            report.errorMessage?.let(::selRaw)
                ?: selMsg(SelinuxHeadlineCopyKey.SUMMARY_FAILED_FALLBACK),
        )

        SelinuxStage.READY -> when (report.mode) {
            SelinuxMode.ENFORCING -> buildList {
                add(
                    selMsg(
                        when (report.policyAnalysis?.weakness) {
                            SelinuxPolicyWeakness.SEVERE ->
                                SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_WEAK_POLICY

                            SelinuxPolicyWeakness.MODERATE ->
                                SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_POLICY_DRIFT

                            SelinuxPolicyWeakness.MINOR ->
                                SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_MINOR_DRIFT

                            SelinuxPolicyWeakness.NONE, null -> when {
                                socketContext != null -> if (socketContext.isRootSocketFinding()) {
                                    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_SOCKET_ROOT
                                } else {
                                    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_SOCKET_PRIVILEGED
                                }

                                report.methods.any {
                                    it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false
                                } -> SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_ACCESS_TAIL

                                report.methods.any {
                                    it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false
                                } -> SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_CONTEXT_NUL

                                sidtabDiscrepancy != null ->
                                    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_SIDTAB

                                else -> SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_CLEAN
                            }
                        },
                    ),
                )
                socketContext?.socketContextDetections?.takeIf { it.isNotEmpty() }?.let {
                    add(
                        selMsg(
                            SelinuxHeadlineCopyKey.SUMMARY_EXTRA_SOCKET,
                            rawArg(it.joinToString()),
                        ),
                    )
                }
                if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false }) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_XXKSU_FD_REUSE))
                }
                if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false }) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ACCESS_TAIL))
                }
                if (report.methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false }) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_CONTEXT_NUL))
                }
                if (report.ksuContextTimingDetected()) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_KSU_TIMING))
                }
                if (report.methods.any {
                        it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false
                    }) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_TIOCSTI_BOUNDARY))
                }
                if (report.methods.any {
                        it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                    }) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ISOLATED_BOUNDARY))
                }
                if (report.paradoxDetected) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_PARADOX))
                }
                if (procAttrCurrent?.isSecure == false) {
                    add(
                        selMsg(
                            SelinuxHeadlineCopyKey.SUMMARY_EXTRA_PROC_ATTR,
                            rawArg(procAttrCurrent.attrCurrentDetections.joinToString()),
                        ),
                    )
                }
                if (policyloadSeqno?.isSecure == false) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_SEQNO_SPLIT))
                }
                if (report.methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING && it.isSecure == false }) {
                    add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ATTR_TIMING))
                }
                if (dirtyPolicyHit != null) {
                    add(
                        selMsg(
                            SelinuxHeadlineCopyKey.TRUSTED_RULE_SUMMARY,
                            nestedArg(dirtyPolicyHit.typedRuleDisplay()),
                        ),
                    )
                }
                if (dirtySepolicyCompatibility != null) {
                    add(
                        selMsg(
                            SelinuxHeadlineCopyKey.SUMMARY_EXTRA_DIRTY_COMPAT,
                            nestedArg(dirtySepolicyCompatibility.typedStatus()),
                        ),
                    )
                }
                if (sidtabDiscrepancy != null) add(buildSidtabExplanationCopy(sidtabDiscrepancy))
                when (report.auditIntegrity?.state) {
                    SelinuxAuditIntegrityState.TAMPERED ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_TAMPERED))

                    SelinuxAuditIntegrityState.EXPOSED ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_EXPOSED))

                    SelinuxAuditIntegrityState.RESIDUE ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_RESIDUE))

                    SelinuxAuditIntegrityState.INCONCLUSIVE ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_INCONCLUSIVE))

                    SelinuxAuditIntegrityState.CLEAR, null -> Unit
                }
                when (contextValidity?.contextValidity?.verdict) {
                    SelinuxContextValidityVerdict.KSU_PRESENT ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_CTX_KSU_PRESENT))

                    SelinuxContextValidityVerdict.CLEAN ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_CTX_CLEAN))

                    SelinuxContextValidityVerdict.SELF_TEST_FAILED -> add(
                        selMsg(
                            if (repeatabilityFailed) SelinuxHeadlineCopyKey.SUMMARY_CTX_UNSTABLE
                            else SelinuxHeadlineCopyKey.SUMMARY_CTX_UNTRUSTED_ORACLE,
                        ),
                    )

                    SelinuxContextValidityVerdict.AMBIGUOUS ->
                        add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_CTX_SPLIT))

                    SelinuxContextValidityVerdict.UNSUPPORTED -> when (appZygoteCarrierState) {
                        AppZygoteCarrierSupportState.UNTRUSTED -> {
                            add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_CTX_UNTRUSTED_CARRIER))
                            addAll(contextValidity.typedDetailsCopy())
                        }

                        AppZygoteCarrierSupportState.FAILED -> {
                            add(selMsg(SelinuxHeadlineCopyKey.SUMMARY_CTX_CARRIER_FAILURE))
                            addAll(contextValidity.typedDetailsCopy())
                        }

                        AppZygoteCarrierSupportState.AVAILABLE -> addAll(
                            contextValidity.typedDetailsCopy().ifEmpty {
                                listOf(selMsg(SelinuxHeadlineCopyKey.SUMMARY_CTX_UNAVAILABLE))
                            },
                        )
                    }

                    else -> Unit
                }
            }

            SelinuxMode.PERMISSIVE -> listOf(selMsg(SelinuxHeadlineCopyKey.SUMMARY_PERMISSIVE))
            SelinuxMode.DISABLED -> listOf(selMsg(SelinuxHeadlineCopyKey.SUMMARY_DISABLED))
            SelinuxMode.UNKNOWN -> listOf(
                when {
                    report.methods.any {
                        it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false
                    } -> selMsg(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_TIOCSTI_BOUNDARY)

                    report.methods.any {
                        it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false
                    } -> selMsg(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ISOLATED_BOUNDARY)

                    socketContext != null -> selMsg(
                        SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_SOCKET,
                        rawArg(socketContext.socketContextDetections.joinToString()),
                    )

                    report.methods.any {
                        it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false
                    } -> selMsg(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ACCESS_TAIL)

                    report.methods.any {
                        it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false
                    } -> selMsg(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_CONTEXT_NUL)

                    else -> selMsg(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_BASE)
                },
            )
        }
    }
}

private fun SelinuxCheckResult?.typedDetailsCopy(): List<UiText> = this?.typedDetails().orEmpty()
