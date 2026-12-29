package com.eltavine.duckdetector.features.selinux.data.repository

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValiditySnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxDirtySepolicyRawState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxDirtySepolicyCompatibilityVerdict
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxRawContextCollectionState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.sameEpochDecisionSplits
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.argNested
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.data.text.uiRaw
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K

/** Raw response integrity supplements, but does not replace, the existing Native/Java rule tracks. */
internal fun buildDirtyPolicyAccessProtocolMethod(snapshot: SelinuxContextValiditySnapshot): SelinuxCheckResult =
    SelinuxCheckResult(
        method = com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle.DIRTY_SEPOLICY_RAW.label,
        status = with(snapshot.dirtySepolicyRaw) {
            when {
                compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.ERROR -> "DirtySepolicy ERROR"
                state == SelinuxDirtySepolicyRawState.INVALID_ACCESS_RESULT -> "Invalid access result"
                compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.WARNING -> "DirtySepolicy WARNING"
                statusWarnings.isNotEmpty() -> "Status header anomaly"
                recognizedContexts.isNotEmpty() -> "Root contexts observed"
                warningRules.isNotEmpty() -> "Allowed rules observed"
                controlsPassed && apiDisagreements.isNotEmpty() -> "Raw/API disagreement"
                sameEpochDecisionSplits().isNotEmpty() -> "Repeated access disagreement"
                state == SelinuxDirtySepolicyRawState.PARTIAL -> "Partially collected"
                state == SelinuxDirtySepolicyRawState.UNTRUSTED -> "Untrusted access controls"
                state == SelinuxDirtySepolicyRawState.UNAVAILABLE -> "Unavailable"
                state == SelinuxDirtySepolicyRawState.NOT_COLLECTED -> "Not collected"
                contextCollection == SelinuxRawContextCollectionState.PARTIAL -> "Context partially collected"
                allowedRules.isNotEmpty() -> "Policy observations"
                epochDeviation -> "Non-initial policy epoch"
                else -> "Response valid"
            }
        },
        statusCopy = with(snapshot.dirtySepolicyRaw) {
            uiMsg(
                when {
                    compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.ERROR -> K.STATUS_DIRTY_SEPOLICY_ERROR
                    state == SelinuxDirtySepolicyRawState.INVALID_ACCESS_RESULT -> K.STATUS_INVALID_ACCESS_RESULT
                    compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.WARNING -> K.STATUS_DIRTY_SEPOLICY_WARNING
                    statusWarnings.isNotEmpty() -> K.STATUS_STATUS_HEADER_ANOMALY
                    recognizedContexts.isNotEmpty() -> K.STATUS_ROOT_CONTEXTS_OBSERVED
                    warningRules.isNotEmpty() -> K.STATUS_ALLOWED_RULES_OBSERVED
                    controlsPassed && apiDisagreements.isNotEmpty() -> K.STATUS_RAW_API_DISAGREEMENT
                    sameEpochDecisionSplits().isNotEmpty() -> K.STATUS_REPEATED_ACCESS_DISAGREEMENT
                    state == SelinuxDirtySepolicyRawState.PARTIAL -> K.STATUS_PARTIALLY_COLLECTED
                    state == SelinuxDirtySepolicyRawState.UNTRUSTED -> K.STATUS_UNTRUSTED_ACCESS_CONTROLS
                    state == SelinuxDirtySepolicyRawState.UNAVAILABLE -> K.STATUS_UNAVAILABLE
                    state == SelinuxDirtySepolicyRawState.NOT_COLLECTED -> K.STATUS_NOT_COLLECTED
                    contextCollection == SelinuxRawContextCollectionState.PARTIAL -> K.STATUS_CONTEXT_PARTIALLY_COLLECTED
                    allowedRules.isNotEmpty() -> K.STATUS_POLICY_OBSERVATIONS
                    epochDeviation -> K.STATUS_NON_INITIAL_POLICY_EPOCH
                    else -> K.STATUS_RESPONSE_VALID
                },
            )
        },
        isSecure = with(snapshot.dirtySepolicyRaw) {
            if (state == SelinuxDirtySepolicyRawState.INVALID_ACCESS_RESULT ||
                compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.ERROR ||
                compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.WARNING ||
                (controlsPassed && warningRules.isNotEmpty()) ||
                recognizedContexts.isNotEmpty() || statusWarnings.isNotEmpty() ||
                (controlsPassed && apiDisagreements.isNotEmpty()) ||
                sameEpochDecisionSplits().isNotEmpty()) false else null
        },
        dirtySepolicyDanger = with(snapshot.dirtySepolicyRaw) {
            compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.WARNING ||
                compatibility.verdict == SelinuxDirtySepolicyCompatibilityVerdict.ERROR ||
                state == SelinuxDirtySepolicyRawState.INVALID_ACCESS_RESULT ||
                (controlsPassed && apiDisagreements.isNotEmpty()) ||
                sameEpochDecisionSplits().isNotEmpty()
        },
        permissionDenied = false,
        detailCopy = with(snapshot.dirtySepolicyRaw) {
            val raw = this
            val typed = mutableListOf<SelinuxText>()
            fun binary(flag: Boolean): SelinuxText = uiMsg(if (flag) K.VALUE_PASSED else K.VALUE_FAILED)
            typed += uiMsg(K.DETAIL_DIRTY_RAW_METHOD)
            typed += uiMsg(K.DETAIL_DIRTY_RAW_TRANSACTIONS, argRaw(raw.observations.size), argRaw(raw.observations.map { it.query }.distinct().size))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_SIX_FIELD, argRaw(raw.observations.count { it.response != null && it.outcome != "INVALID_ACCESS_RESULT" }))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_INVALID, argRaw(raw.observations.count { it.outcome == "INVALID_ACCESS_RESULT" }))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_UNAVAILABLE, argRaw(raw.observations.count { it.outcome == "UNAVAILABLE" }))
            typed += uiMsg(
                K.DETAIL_DIRTY_RAW_CONTROLS,
                argNested(binary(raw.controlsPassed)),
                argNested(uiMsg(if (raw.stable) K.VALUE_STABLE else K.VALUE_UNSTABLE)),
            )
            typed += uiMsg(K.DETAIL_DIRTY_RAW_ACCESS_COLLECTION, argRaw(raw.state.name), argRaw(raw.contextCollection.name))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_COMPATIBILITY, argRaw(raw.compatibility.verdict.name))
            if (raw.compatibility.reasons.isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_ORIGINAL_CHECKS, argRaw(raw.compatibility.reasons.joinToString()))
            if (raw.allowedRules.isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_TRUSTED_ALLOWS, argRaw(raw.allowedRules.joinToString()))
            if (raw.warningRules.isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_WARNING_RULES, argRaw(raw.warningRules.joinToString()))
            if (raw.apiDisagreements.isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_API_DISAGREEMENT, argRaw(raw.apiDisagreements.joinToString()))
            if (raw.sameEpochDecisionSplits().isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_SAME_EPOCH, argRaw(raw.sameEpochDecisionSplits().joinToString()))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_CONTEXT_CONTROLS, argNested(binary(raw.contextControlsPassed)))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_CLASS_ZERO_CONTROLS, argNested(binary(raw.classZeroControlsPassed)))
            if (raw.recognizedContexts.isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_CONTEXT_HITS, argRaw(raw.recognizedContexts.joinToString()))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_AVD_SEQNO, argRaw(raw.avdSeqno ?: "N/A"))
            if (raw.epochDeviation) typed += uiMsg(K.DETAIL_DIRTY_RAW_EPOCH_DEVIATION)
            if (raw.permissiveDecisionSeen) typed += uiMsg(K.DETAIL_DIRTY_RAW_PERMISSIVE)
            raw.statusEpoch?.let { typed += uiMsg(K.DETAIL_DIRTY_RAW_STATUS_BASELINE, argRaw(it)) }
            if (raw.statusWarnings.isNotEmpty()) typed += uiMsg(K.DETAIL_DIRTY_RAW_STATUS_DEVIATIONS, argRaw(raw.statusWarnings.joinToString()))
            typed += uiMsg(K.DETAIL_DIRTY_RAW_CONTEXT_FALLBACK, argRaw(raw.contextChecks.size))
            raw.contextChecks.forEach { context ->
                typed += uiMsg(K.DETAIL_DIRTY_RAW_CONTEXT_LINE, argRaw(context.context), argRaw(context.contextNode), argRaw(context.accessNode), argRaw(context.attrCurrent), argRaw(context.verdict))
            }
            raw.observations.groupBy { it.query }.forEach { (query, samples) ->
                typed += uiMsg(K.DETAIL_DIRTY_RAW_QUERY_LINE, argRaw(query), argRaw(samples.joinToString("/") { it.outcome }))
            }
            raw.failedQuery?.let { typed += uiMsg(K.DETAIL_DIRTY_RAW_FAILED_QUERY, argRaw(it)) }
            raw.rawResponse?.let { typed += uiMsg(K.DETAIL_DIRTY_RAW_RESPONSE, argRaw(it)) }
            raw.failureReason?.let { typed += uiRaw(it) }
            typed += uiMsg(K.DETAIL_DIRTY_RAW_TRANSPORT_NOTE)
            typed
        },
        details = buildList {
            val raw = snapshot.dirtySepolicyRaw
            add("Method=direct /sys/fs/selinux/access; replay of existing Dirty Policy rule queries")
            add("Transactions=${raw.observations.size}, distinct queries=${raw.observations.map { it.query }.distinct().size}")
            add("Six-field responses=${raw.observations.count { it.response != null && it.outcome != "INVALID_ACCESS_RESULT" }}")
            add("Invalid=${raw.observations.count { it.outcome == "INVALID_ACCESS_RESULT" }}")
            add("Unavailable=${raw.observations.count { it.outcome == "UNAVAILABLE" }}")
            add("Controls=${if (raw.controlsPassed) "passed" else "failed"}; stable=${raw.stable}")
            add("Access collection=${raw.state}; context collection=${raw.contextCollection}")
            add("DirtySepolicy 2.2 compatibility=${raw.compatibility.verdict}")
            if (raw.compatibility.reasons.isNotEmpty()) {
                add("DirtySepolicy original checks=${raw.compatibility.reasons.joinToString()}")
            }
            if (raw.allowedRules.isNotEmpty()) add("Trusted raw allows=${raw.allowedRules.joinToString()}")
            if (raw.warningRules.isNotEmpty()) add("Alert-eligible allowed rules=${raw.warningRules.joinToString()}")
            if (raw.apiDisagreements.isNotEmpty()) add("Raw vs Java disagreement=${raw.apiDisagreements.joinToString()}")
            if (raw.sameEpochDecisionSplits().isNotEmpty()) {
                add("Same-epoch repeated access disagreement=${raw.sameEpochDecisionSplits().joinToString()}")
            }
            add("Context controls=${if (raw.contextControlsPassed) "passed" else "not passed"}")
            add("Class=0 controls=${if (raw.classZeroControlsPassed) "passed" else "not passed"}")
            if (raw.recognizedContexts.isNotEmpty()) add("Context hits=${raw.recognizedContexts.joinToString()}")
            add("DirtySepolicy avdSeqNo=${raw.avdSeqno ?: "N/A"}; original query uses class=0")
            if (raw.epochDeviation) add("Non-initial avdSeqNo; may be a legitimate policy reload")
            if (raw.permissiveDecisionSeen) add("SELinux access permissive flags observed; API and raw decisions may differ normally")
            raw.statusEpoch?.let { add("Status baseline=$it") }
            if (raw.statusWarnings.isNotEmpty()) add("Status deviations=${raw.statusWarnings.joinToString()}")
            add("Context fallback=${raw.contextChecks.size} targets (context -> access -> controlled attr/current)")
            raw.contextChecks.forEach { context ->
                add("${context.context}: context=${context.contextNode}, access=${context.accessNode}, attr=${context.attrCurrent}, verdict=${context.verdict}")
            }
            raw.observations.groupBy { it.query }.forEach { (query, samples) ->
                add("$query: ${samples.joinToString("/") { it.outcome }}")
            }
            raw.failedQuery?.let { add("Failed query=$it") }
            raw.rawResponse?.let { add("Raw response=$it") }
            raw.failureReason?.let(::add)
            add("A valid response is transport evidence, not proof of a clean policy.")
        }.joinToString(" | "),
        oracle = com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle.DIRTY_SEPOLICY_RAW,
    )
