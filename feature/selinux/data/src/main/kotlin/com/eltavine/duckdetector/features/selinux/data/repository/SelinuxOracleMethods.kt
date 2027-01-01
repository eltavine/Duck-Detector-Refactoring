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

package com.eltavine.duckdetector.features.selinux.data.repository

import com.eltavine.duckdetector.capability.selinuxpolicy.data.DedicatedCarrierState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxPolicyloadSeqnoState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxProcAttrCurrentResult
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.data.text.argNested
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.data.text.uiRaw
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxContextValidityProbeResult
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxContextValidityState
import com.eltavine.duckdetector.features.selinux.domain.AppZygoteCarrierSupportState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyloadSeqnoLabels
import com.eltavine.duckdetector.features.selinux.domain.SelinuxProcAttrCurrentVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K
import java.io.File

internal fun buildContextValidityMethod(
    result: SelinuxContextValidityProbeResult,
): SelinuxCheckResult {
    val verdict = when (result.state) {
        SelinuxContextValidityState.UNAVAILABLE -> SelinuxContextValidityVerdict.UNSUPPORTED
        SelinuxContextValidityState.CLEAN -> SelinuxContextValidityVerdict.CLEAN
        SelinuxContextValidityState.KSU_PRESENT -> SelinuxContextValidityVerdict.KSU_PRESENT
        SelinuxContextValidityState.AMBIGUOUS -> SelinuxContextValidityVerdict.AMBIGUOUS
        SelinuxContextValidityState.INCONSISTENT -> SelinuxContextValidityVerdict.SELF_TEST_FAILED
    }
    val carrier = when (result.carrierState) {
        DedicatedCarrierState.OK -> AppZygoteCarrierSupportState.AVAILABLE
        DedicatedCarrierState.FAILED -> AppZygoteCarrierSupportState.FAILED
        DedicatedCarrierState.UNTRUSTED -> AppZygoteCarrierSupportState.UNTRUSTED
    }

    val detail = buildList {
        add("Carrier=${result.carrierContext ?: "<unreadable>"}\n")
        add("Carrier state=${result.carrierState.label}\n")
        add("Carrier match=${if (result.carrierMatchesExpected) "yes" else "no"}\n")
        add("Carrier control=${when (result.carrierControlValid) {
            true -> "accepted"
            false -> "rejected"
            null -> "unavailable"
        }}\n")
        add("Negative control=${when (result.negativeControlRejected) {
            true -> "rejected"
            false -> "accepted"
            null -> "unavailable"
        }}\n")
        add("File control=${when (result.fileControlValid) {
            true -> "accepted"
            false -> "rejected"
            null -> "unavailable"
        }}\n")
        add("File negative control=${when (result.fileNegativeControlRejected) {
            true -> "rejected"
            false -> "accepted"
            null -> "unavailable"
        }}\n")
        add("Oracle trusted=${if (result.oracleControlsPassed) "yes" else "no"}\n")
        add("Repeatability=${if (result.ksuResultsStable) "stable" else "unstable"}\n")
        add("Evidence source=${EvidenceSource.DEDICATED_CARRIER.label}\n")
        add(
            "Query=${
                when (result.state) {
                    SelinuxContextValidityState.UNAVAILABLE -> "Unavailable"
                    else -> result.queryMethod.ifBlank { "raw selinuxfs write" }
                }
            }\n"
        )
        when (result.state) {
            SelinuxContextValidityState.UNAVAILABLE ->
                add(
                    when (result.carrierState) {
                        DedicatedCarrierState.FAILED ->
                            "The dedicated app_zygote carrier failed before the oracle could produce a trusted result.\n"
                        DedicatedCarrierState.UNTRUSTED ->
                            "The dedicated app_zygote carrier was reachable but did not land in the expected app_zygote context.\n"
                        DedicatedCarrierState.OK ->
                            "The app_zygote carrier snapshot stayed unavailable.\n"
                    },
                )

            SelinuxContextValidityState.CLEAN ->
                add("KSU-specific contexts were not found by live policy.\n")

            SelinuxContextValidityState.KSU_PRESENT ->
                add("Both KSU-specific contexts were found by live policy.\n")

            SelinuxContextValidityState.AMBIGUOUS ->
                add("The two KSU-specific contexts split across live policy checks.\n")

            SelinuxContextValidityState.INCONSISTENT ->
                add(
                    when {
                        !result.oracleControlsPassed && !result.ksuResultsStable ->
                            "Context validity oracle self-test and repeatability failed, so the KSU verdict was not trusted.\n"
                        !result.oracleControlsPassed ->
                            "Context validity oracle self-test failed, so the KSU verdict was not trusted.\n"
                        else ->
                            "Context validity oracle repeatability failed, so the KSU verdict was not trusted.\n"
                    },
                )
        }
        result.notes.forEach { note ->
            add(note)
        }
    }.joinToString(" | ")
    val typedDetail = buildList {
        add(uiMsg(K.DETAIL_CARRIER, argRaw(result.carrierContext ?: "<unreadable>")))
        add(uiMsg(K.DETAIL_CARRIER_STATE, argRaw(result.carrierState.label)))
        add(uiMsg(K.DETAIL_CARRIER_MATCH, argNested(uiMsg(if (result.carrierMatchesExpected) K.VALUE_YES else K.VALUE_NO))))
        add(uiMsg(K.DETAIL_CARRIER_CONTROL, argNested(controlValue(result.carrierControlValid))))
        add(uiMsg(K.DETAIL_NEGATIVE_CONTROL, argNested(negativeValue(result.negativeControlRejected))))
        add(uiMsg(K.DETAIL_FILE_CONTROL, argNested(controlValue(result.fileControlValid))))
        add(uiMsg(K.DETAIL_FILE_NEGATIVE_CONTROL, argNested(negativeValue(result.fileNegativeControlRejected))))
        add(uiMsg(K.DETAIL_ORACLE_TRUSTED, argNested(uiMsg(if (result.oracleControlsPassed) K.VALUE_YES else K.VALUE_NO))))
        add(uiMsg(K.DETAIL_REPEATABILITY, argNested(uiMsg(if (result.ksuResultsStable) K.VALUE_STABLE else K.VALUE_UNSTABLE))))
        add(uiMsg(K.DETAIL_EVIDENCE_SOURCE, argNested(uiMsg(K.VALUE_DEDICATED_CARRIER))))
        val query = if (result.state == SelinuxContextValidityState.UNAVAILABLE) uiMsg(K.VALUE_UNAVAILABLE)
        else if (result.queryMethod.isBlank()) uiMsg(K.VALUE_RAW_SELINUXFS_WRITE) else uiRaw(result.queryMethod)
        add(uiMsg(K.DETAIL_QUERY, argNested(query)))
        when (result.state) {
            SelinuxContextValidityState.UNAVAILABLE -> add(
                uiMsg(
                    when (result.carrierState) {
                        DedicatedCarrierState.FAILED -> K.DETAIL_CARRIER_FAILED_BEFORE_TRUSTED_RESULT
                        DedicatedCarrierState.UNTRUSTED -> K.DETAIL_CARRIER_REACHABLE_WRONG_CONTEXT
                        DedicatedCarrierState.OK -> K.DETAIL_CARRIER_SNAPSHOT_UNAVAILABLE
                    },
                ),
            )
            SelinuxContextValidityState.CLEAN -> add(uiMsg(K.DETAIL_KSU_CONTEXTS_NOT_FOUND))
            SelinuxContextValidityState.KSU_PRESENT -> add(uiMsg(K.DETAIL_BOTH_KSU_CONTEXTS_FOUND))
            SelinuxContextValidityState.AMBIGUOUS -> add(uiMsg(K.DETAIL_KSU_CONTEXTS_SPLIT))
            SelinuxContextValidityState.INCONSISTENT -> add(uiMsg(K.DETAIL_CONTEXT_VALIDITY_UNTRUSTED))
        }
        when (result.state) {
            SelinuxContextValidityState.KSU_PRESENT -> add(uiMsg(K.DETAIL_BOTH_KSU_CONTEXTS_ACCEPTED))
            SelinuxContextValidityState.AMBIGUOUS -> add(uiMsg(K.DETAIL_KSU_CONTEXTS_SPLIT_BITS))
            SelinuxContextValidityState.INCONSISTENT -> add(uiMsg(K.DETAIL_SELF_TEST_UNTRUSTED))
            else -> Unit
        }
    }

    return SelinuxCheckResult(
        method = SelinuxOracle.CONTEXT_VALIDITY.label,
        status = verdict.label,
        isSecure = when (result.state) {
            SelinuxContextValidityState.UNAVAILABLE -> null
            SelinuxContextValidityState.CLEAN -> true
            SelinuxContextValidityState.KSU_PRESENT -> false
            SelinuxContextValidityState.AMBIGUOUS -> null
            SelinuxContextValidityState.INCONSISTENT -> null
        },
        permissionDenied = false,
        details = detail,
        detailCopy = typedDetail,
        oracle = SelinuxOracle.CONTEXT_VALIDITY,
        contextValidity = SelinuxContextValidityReading(
            verdict = verdict,
            carrier = carrier,
            repeatabilityFailed = result.state == SelinuxContextValidityState.INCONSISTENT &&
                result.oracleControlsPassed &&
                !result.ksuResultsStable,
        ),
    )
}

internal fun buildPolicyloadSeqnoMethod(
    result: SelinuxContextValidityProbeResult,
): SelinuxCheckResult {
    val state = runCatching {
        SelinuxPolicyloadSeqnoState.valueOf(result.policyloadSeqnoState.orEmpty())
    }.getOrDefault(SelinuxPolicyloadSeqnoState.UNAVAILABLE)
    val status = when (state) {
        SelinuxPolicyloadSeqnoState.CLEAN -> SelinuxPolicyloadSeqnoLabels.STATUS_CLEAN
        SelinuxPolicyloadSeqnoState.SUSPICIOUS -> SelinuxPolicyloadSeqnoLabels.STATUS_SUSPICIOUS
        SelinuxPolicyloadSeqnoState.STATUS_PAGE_FAULTED -> SelinuxPolicyloadSeqnoLabels.STATUS_PAGE_FAULTED
        SelinuxPolicyloadSeqnoState.INCONCLUSIVE -> SelinuxPolicyloadSeqnoLabels.STATUS_INCONCLUSIVE
        SelinuxPolicyloadSeqnoState.UNAVAILABLE -> SelinuxPolicyloadSeqnoLabels.STATUS_UNAVAILABLE
    }
    val detail = buildList {
        add("Evidence source=${EvidenceSource.DEDICATED_CARRIER.label}")
        add("Carrier=${result.policyloadSeqnoCarrierContext ?: result.carrierContext ?: "<unreadable>"}")
        add("zygotePreloadName required=yes")
        add("Probe attempted=${if (result.policyloadSeqnoProbeAttempted) "yes" else "no"}")
        result.policyloadSeqnoStatusSequence?.let { add("status.sequence=$it") }
        result.policyloadSeqnoStatusPolicyload?.let { add("status.policyload=$it") }
        result.policyloadSeqnoAccessSeqno?.let { add("access.avd.seqno=$it") }
        result.policyloadSeqnoProcessClass?.let { add("process class=$it") }
        // A faulted status page is the finding itself, so an unrelated carrier failure is not shown as its cause.
        (result.policyloadSeqnoFailureReason
            ?: result.failureReason.takeUnless { state == SelinuxPolicyloadSeqnoState.STATUS_PAGE_FAULTED })
            ?.let { add("Failure=$it") }
        result.policyloadSeqnoNotes.forEach(::add)
    }.joinToString(" | ")
    val typedDetail = buildList {
        add(uiMsg(K.DETAIL_EVIDENCE_SOURCE, argNested(uiMsg(K.VALUE_DEDICATED_CARRIER))))
        add(
            uiMsg(
                K.DETAIL_CARRIER,
                argRaw(result.policyloadSeqnoCarrierContext ?: result.carrierContext ?: "<unreadable>"),
            ),
        )
        add(uiMsg(K.DETAIL_ZYGOTE_PRELOAD_REQUIRED))
        add(uiMsg(K.DETAIL_PROBE_ATTEMPTED, argNested(uiMsg(if (result.policyloadSeqnoProbeAttempted) K.VALUE_YES else K.VALUE_NO))))
        result.policyloadSeqnoStatusSequence?.let { add(uiMsg(K.DETAIL_STATUS_SEQUENCE, argRaw(it.toString()))) }
        result.policyloadSeqnoStatusPolicyload?.let { add(uiMsg(K.DETAIL_STATUS_POLICYLOAD, argRaw(it.toString()))) }
        result.policyloadSeqnoAccessSeqno?.let { add(uiMsg(K.DETAIL_ACCESS_AVD_SEQNO, argRaw(it.toString()))) }
        result.policyloadSeqnoProcessClass?.let { add(uiMsg(K.DETAIL_PROCESS_CLASS, argRaw(it.toString()))) }
        (result.policyloadSeqnoFailureReason
            ?: result.failureReason.takeUnless { state == SelinuxPolicyloadSeqnoState.STATUS_PAGE_FAULTED })
            ?.let { add(uiMsg(K.DETAIL_FAILURE, argRaw(it))) }
    }

    return SelinuxCheckResult(
        method = SelinuxOracle.POLICYLOAD_SEQNO.label,
        status = status,
        isSecure = when (state) {
            SelinuxPolicyloadSeqnoState.CLEAN -> true
            SelinuxPolicyloadSeqnoState.SUSPICIOUS,
            SelinuxPolicyloadSeqnoState.STATUS_PAGE_FAULTED -> false
            SelinuxPolicyloadSeqnoState.INCONCLUSIVE,
            SelinuxPolicyloadSeqnoState.UNAVAILABLE -> null
        },
        permissionDenied = false,
        details = detail,
        detailCopy = typedDetail,
        oracle = SelinuxOracle.POLICYLOAD_SEQNO,
    )
}

internal fun buildProcAttrCurrentMethod(
    result: SelinuxContextValidityProbeResult,
    source: EvidenceSource,
): SelinuxCheckResult {
    val outcomes = result.procAttrCurrentResults
    if (!result.procAttrCurrentProbeAttempted || outcomes.isEmpty()) {
        val reason = if (!result.procAttrCurrentProbeAttempted) "skipped" else "returned no results"
        val typedDetail = listOf(
            uiMsg(K.DETAIL_EVIDENCE_SOURCE, argNested(uiMsg(K.VALUE_DEDICATED_CARRIER))),
            result.procAttrCurrentFailureReason?.let(::uiRaw)
                ?: uiMsg(
                    if (!result.procAttrCurrentProbeAttempted) K.DETAIL_PROC_ATTR_PROBE_SKIPPED
                    else K.DETAIL_PROC_ATTR_PROBE_NO_RESULTS,
                ),
        )
        return SelinuxCheckResult(
            method = SelinuxOracle.PROC_ATTR_CURRENT_WRITE.label,
            oracle = SelinuxOracle.PROC_ATTR_CURRENT_WRITE,
            status = SelinuxProcAttrCurrentVerdict.UNSUPPORTED.label,
            isSecure = null,
            permissionDenied = false,
            details = listOfNotNull(
                "Evidence source=${source.label}",
                result.procAttrCurrentFailureReason ?: "Dedicated app_zygote attr/current write probe $reason.",
            ).joinToString(" | "),
            detailCopy = typedDetail,
            attrCurrentVerdict = SelinuxProcAttrCurrentVerdict.UNSUPPORTED,
        )
    }

    val controls = outcomes.filter { it.label == SelinuxProcAttrCurrentResult.CONTROL_LABEL }
    val targets = outcomes.filter { it.label != SelinuxProcAttrCurrentResult.CONTROL_LABEL }
    val controlState = controls.singleOrNull()?.outcomeClass
    val controlled = controlState == SelinuxProcAttrCurrentResult.OUTCOME_CONTROLS_PASSED &&
        targets.size == SelinuxProcAttrCurrentResult.TARGET_COUNT &&
        targets.distinctBy { it.label }.size == targets.size
    val detected = if (controlled) targets.filter(SelinuxProcAttrCurrentResult::detected) else emptyList()
    val verdict = when {
        detected.isNotEmpty() -> SelinuxProcAttrCurrentVerdict.CONTEXT_RECOGNIZED
        controlled && targets.all { it.outcomeClass == SelinuxProcAttrCurrentResult.OUTCOME_NORMAL_EINVAL } ->
            SelinuxProcAttrCurrentVerdict.NOT_RECOGNIZED
        controlState == SelinuxProcAttrCurrentResult.OUTCOME_PERMISSION_LIMITED -> SelinuxProcAttrCurrentVerdict.PERMISSION_LIMITED
        controlState == SelinuxProcAttrCurrentResult.OUTCOME_UNSUPPORTED -> SelinuxProcAttrCurrentVerdict.UNSUPPORTED
        controlState == SelinuxProcAttrCurrentResult.OUTCOME_UNAVAILABLE -> SelinuxProcAttrCurrentVerdict.UNAVAILABLE
        else -> SelinuxProcAttrCurrentVerdict.INCONCLUSIVE
    }
    val status = if (detected.isEmpty()) verdict.label else "${verdict.label}: ${detected.joinToString { it.label }}"
    val detail = listOf(
        "Evidence source=${source.label}",
        "Repeated writes with stock/malformed controls; context recognition is supporting policy evidence, not root-family identification. " +
            "EINVAL cannot exclude a hidden policy; SID-table and timing observations share SELinux mechanisms.",
        outcomes.joinToString(" | ") { outcome ->
            "${outcome.label}=${outcome.outcomeClass} target=${outcome.targetContext} raw=${outcome.rawMessage}"
        },
    ).joinToString(" | ")
    val typedDetail = buildList {
        add(uiMsg(K.DETAIL_EVIDENCE_SOURCE, argNested(uiMsg(K.VALUE_DEDICATED_CARRIER))))
        add(uiMsg(K.DETAIL_PROC_ATTR_CONTROLS_NOTE))
        outcomes.forEach { outcome ->
            add(
                uiMsg(
                    K.DETAIL_OUTCOME_LINE,
                    argRaw(outcome.label),
                    argRaw(outcome.outcomeClass),
                    argRaw(outcome.targetContext),
                    argRaw(outcome.rawMessage),
                ),
            )
        }
    }
    val typedStatus = if (detected.isEmpty()) null else uiMsg(
        K.STATUS_WITH_DETECTIONS,
        argNested(procAttrVerdictLabel(verdict)),
        argRaw(detected.joinToString { it.label }),
    )

    return SelinuxCheckResult(
        method = SelinuxOracle.PROC_ATTR_CURRENT_WRITE.label,
        oracle = SelinuxOracle.PROC_ATTR_CURRENT_WRITE,
        status = status,
        isSecure = if (verdict == SelinuxProcAttrCurrentVerdict.CONTEXT_RECOGNIZED) false else null,
        permissionDenied = verdict == SelinuxProcAttrCurrentVerdict.PERMISSION_LIMITED,
        details = detail,
        statusCopy = typedStatus,
        detailCopy = typedDetail,
        attrCurrentDetections = detected.map { it.label },
        attrCurrentVerdict = verdict,
    )
}

internal enum class EvidenceSource(
    val label: String,
) {
    DEDICATED_CARRIER("dedicated app_zygote carrier"),
}

private fun controlValue(value: Boolean?): SelinuxText = when (value) {
    true -> uiMsg(K.VALUE_ACCEPTED)
    false -> uiMsg(K.VALUE_REJECTED)
    null -> uiMsg(K.VALUE_UNAVAILABLE)
}

private fun negativeValue(value: Boolean?): SelinuxText = when (value) {
    true -> uiMsg(K.VALUE_REJECTED)
    false -> uiMsg(K.VALUE_ACCEPTED)
    null -> uiMsg(K.VALUE_UNAVAILABLE)
}

private fun procAttrVerdictLabel(verdict: SelinuxProcAttrCurrentVerdict): SelinuxText = uiMsg(
    when (verdict) {
        SelinuxProcAttrCurrentVerdict.CONTEXT_RECOGNIZED -> SelinuxCommonCopyKey.PROC_ATTR_VERDICT_CONTEXT_RECOGNIZED
        SelinuxProcAttrCurrentVerdict.NOT_RECOGNIZED -> SelinuxCommonCopyKey.PROC_ATTR_VERDICT_NOT_RECOGNIZED
        SelinuxProcAttrCurrentVerdict.PERMISSION_LIMITED -> SelinuxCommonCopyKey.PROC_ATTR_VERDICT_PERMISSION_LIMITED
        SelinuxProcAttrCurrentVerdict.UNSUPPORTED -> SelinuxCommonCopyKey.PROC_ATTR_VERDICT_UNSUPPORTED
        SelinuxProcAttrCurrentVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.PROC_ATTR_VERDICT_UNAVAILABLE
        SelinuxProcAttrCurrentVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.PROC_ATTR_VERDICT_INCONCLUSIVE
    },
)
