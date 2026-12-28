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

package com.eltavine.duckdetector.features.selinux.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun SelinuxReport.toPackedDomainVerdict(): Int {
    val unexpectedProcessContext = methods.any { it.method == "proc/self/attr" && it.isSecure == false }
    val contextValidity = contextValidityResult(this)
    val procAttrCurrent = procAttrCurrentResult(this)
    val policyloadSeqno = policyloadSeqnoResult(this)
    val dirtyPolicyHit = firstTrustedPolicyRuleHit(this)
    val appZygoteCarrierState = contextValiditySupportState(contextValidity)
    return when (stage) {
        SelinuxStage.LOADING -> DomainVerdict.SUPPORT
        SelinuxStage.FAILED -> DomainVerdict.ERROR
        SelinuxStage.READY -> when (mode) {
            SelinuxMode.ENFORCING -> when {
                unexpectedProcessContext -> DomainVerdict.DANGER
                auditIntegrity?.state == SelinuxAuditIntegrityState.TAMPERED -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false } ->
                    DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false } ->
                    DomainVerdict.DANGER
                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.KSU_PRESENT -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false } -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false } -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false } -> DomainVerdict.DANGER
                policyloadSeqno?.isSecure == false -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.STATUS_MMAP_ABI && it.isSecure == false } -> DomainVerdict.DANGER
                // EN: Please fucking do NOT downgrade this to WARNING. I reproduced the
                // ordinary-app A/B timing gap (~1 us) with Hide ON/OFF/ON controls and
                // verified the extra pre-denial parsing path. DANGER means strong evidence
                // of this observable anomaly, NOT universal proof of KernelSU or root.
                // 中文：他妈的请不要把它改回 WARNING！我用 Hide 开/关/开对照稳定复现了
                // 约 1 微秒的 A/B 时序差异，并验证了拒绝前的额外解析路径。
                // DANGER 表示强异常证据，不代表仅凭侧信道就能在所有设备上确认 KernelSU 或 Root。
                methods.any { it.oracle == SelinuxOracle.ATTR_CURRENT_TIMING && it.isSecure == false } -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.APP_ZYGOTE_ATTR_TIMING &&
                    it.avcLookup?.timingVerdict == SelinuxAppZygoteTimingVerdict.POSITIVE } -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.dirtySepolicyDanger } -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.APP_ZYGOTE_MOUNT && it.isSecure == false } -> DomainVerdict.DANGER
                ksuContextTimingDetected() -> DomainVerdict.DANGER
                methods.any { it.isRootSocketFinding() } -> DomainVerdict.DANGER
                methods.any { it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false } -> DomainVerdict.WARNING
                procAttrCurrent?.isSecure == false -> DomainVerdict.WARNING
                dirtyPolicyHit != null -> DomainVerdict.WARNING
                methods.any { it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.isSecure == false } -> DomainVerdict.WARNING
                appZygoteCarrierState == AppZygoteCarrierSupportState.UNTRUSTED -> DomainVerdict.WARNING
                // After the trusted oracle and carrier checks; before the info-level coverage state, which would mask it.
                sidtabReading(this)?.verdict == SelinuxSidtabVerdict.DISCREPANCY_OBSERVED -> DomainVerdict.WARNING
                // DirtySepolicy treats an App Zygote service that cannot start or connect as a
                // warning. This is a failed detection environment, not proof of SELinux tampering.
                appZygoteCarrierState == AppZygoteCarrierSupportState.FAILED -> DomainVerdict.WARNING
                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.SELF_TEST_FAILED -> DomainVerdict.WARNING
                contextValidity?.contextValidity?.verdict == SelinuxContextValidityVerdict.AMBIGUOUS -> DomainVerdict.WARNING
                policyAnalysis?.weakness == SelinuxPolicyWeakness.SEVERE ||
                    policyAnalysis?.weakness == SelinuxPolicyWeakness.MODERATE ||
                    auditIntegrity?.state == SelinuxAuditIntegrityState.EXPOSED ||
                    auditIntegrity?.state == SelinuxAuditIntegrityState.RESIDUE -> DomainVerdict.WARNING
                methods.any { it.oracle == SelinuxOracle.APP_ZYGOTE_MOUNT && it.isSecure == null } -> DomainVerdict.SUPPORT
                else -> DomainVerdict.ALL_CLEAR
            }

            SelinuxMode.PERMISSIVE, SelinuxMode.DISABLED -> DomainVerdict.DANGER
            SelinuxMode.UNKNOWN -> if (unexpectedProcessContext || ksuContextTimingDetected() ||
                methods.any { it.oracle == SelinuxOracle.TIOCSTI_BOUNDARY && it.isSecure == false } ||
                methods.any { it.oracle == SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY && it.isSecure == false } ||
                methods.any { it.isRootSocketFinding() } ||
                methods.any { it.oracle == SelinuxOracle.APP_ZYGOTE_MOUNT && it.isSecure == false } ||
                methods.any { it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.dirtySepolicyDanger } ||
                methods.any { it.oracle == SelinuxOracle.XXKSU_FD_REUSE && it.isSecure == false } ||
                methods.any { it.oracle == SelinuxOracle.XXKSU_ACCESS_TAIL && it.isSecure == false } ||
                methods.any { it.oracle == SelinuxOracle.XXKSU_CONTEXT_NUL && it.isSecure == false }
            ) {
                DomainVerdict.DANGER
            } else if (methods.any { it.oracle == SelinuxOracle.SOCKET_CONTEXT && it.isSecure == false } ||
                appZygoteCarrierState == AppZygoteCarrierSupportState.FAILED ||
                methods.any { it.oracle == SelinuxOracle.DIRTY_SEPOLICY_RAW && it.isSecure == false }
            ) {
                DomainVerdict.WARNING
            } else {
                DomainVerdict.ERROR
            }
        }
    }
}

fun SelinuxReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())

fun SelinuxReport.ksuContextTimingDetected(): Boolean =
    methods.any {
        (it.oracle == SelinuxOracle.KSU_CONTEXT_TIMING || it.oracle == SelinuxOracle.KSU_PROC_ATTR_TIMING) &&
            it.isSecure == false
    }

fun contextValidityResult(report: SelinuxReport): SelinuxCheckResult? {
    return report.methods.firstOrNull { it.oracle == SelinuxOracle.CONTEXT_VALIDITY }
}

fun procAttrCurrentResult(report: SelinuxReport): SelinuxCheckResult? {
    return report.methods.firstOrNull { it.oracle == SelinuxOracle.PROC_ATTR_CURRENT_WRITE }
}

fun policyloadSeqnoResult(report: SelinuxReport): SelinuxCheckResult? {
    return report.methods.firstOrNull { it.oracle == SelinuxOracle.POLICYLOAD_SEQNO }
}

fun firstTrustedPolicyRuleHit(report: SelinuxReport): SelinuxCheckResult? {
    return report.methods.firstOrNull {
        val rule = it.policyRule
        rule != null &&
            rule.set != SelinuxPolicyRuleSet.POLICY_OBSERVATION &&
            rule.verdict == SelinuxRuleVerdict.ALLOWED &&
            it.isSecure == false &&
            it.dirtyPolicyTrusted
    }
}

fun contextValiditySupportState(result: SelinuxCheckResult?): AppZygoteCarrierSupportState {
    val reading = result?.contextValidity
    return if (reading?.verdict == SelinuxContextValidityVerdict.UNSUPPORTED) {
        reading.carrier
    } else {
        AppZygoteCarrierSupportState.AVAILABLE
    }
}

enum class AppZygoteCarrierSupportState {
    AVAILABLE,
    FAILED,
    UNTRUSTED,
}

/** Root-tool labels are stronger evidence than standalone instrumentation/container labels. */
fun SelinuxCheckResult.isRootSocketFinding(): Boolean =
    oracle == SelinuxOracle.SOCKET_CONTEXT && isSecure == false && socketContextDetections.any {
        when (it) {
            "u:r:ksu:s0", "u:object_r:ksu_file:s0", "u:r:magisk:s0",
            "u:object_r:magisk_file:s0", "u:r:kp:s0" -> true
            else -> false
        }
    }
