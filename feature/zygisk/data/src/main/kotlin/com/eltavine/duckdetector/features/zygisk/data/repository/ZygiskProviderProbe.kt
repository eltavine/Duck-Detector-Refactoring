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

package com.eltavine.duckdetector.features.zygisk.data.repository

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValiditySnapshot
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxDirtySepolicyRawState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.ZygoteAccessRule
import com.eltavine.duckdetector.capability.selinuxpolicy.data.hasConsistentAccessEpoch
import com.eltavine.duckdetector.features.zygisk.domain.ProviderPolicyFailure
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import kotlin.coroutines.cancellation.CancellationException

internal suspend fun providerObservation(
    bridge: Boolean?,
    collect: suspend () -> SelinuxContextValiditySnapshot,
): ZygiskProviderObservation {
    val base = ZygiskProviderObservation(requested = true, bridgePrefix = bridge)
    val snapshot = try {
        collect()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (error: Exception) {
        val message = error.message
        return base.copy(
            policyError = message ?: "Policy collection failed",
            policyFailure = if (message == null) ProviderPolicyFailure.COLLECTION_FAILED else null,
        )
    }
    val raw = snapshot.dirtySepolicyRaw
    val failure = when {
        !snapshot.available || !snapshot.carrierMatchesExpected ->
            snapshot.failureReason?.let { reason -> reason to null }
                ?: ("Unverified app zygote" to ProviderPolicyFailure.UNVERIFIED_APP_ZYGOTE)
        snapshot.selinuxEnforced != true || raw.permissiveDecisionSeen ->
            "Enforcement not verified" to ProviderPolicyFailure.ENFORCEMENT_NOT_VERIFIED
        !snapshot.dirtyPolicyTrusted && !snapshot.javaDirtyPolicyTrusted ->
            "Policy controls failed" to ProviderPolicyFailure.POLICY_CONTROLS_FAILED
        raw.state != SelinuxDirtySepolicyRawState.COMPLETE || !raw.controlsPassed || !raw.stable ->
            raw.failureReason?.let { reason -> reason to null }
                ?: ("Raw policy checks incomplete" to ProviderPolicyFailure.RAW_CHECKS_INCOMPLETE)
        !raw.hasConsistentAccessEpoch() ->
            "Inconsistent policy generation" to ProviderPolicyFailure.INCONSISTENT_GENERATION
        else -> null
    }
    if (failure != null) {
        return base.copy(policyError = failure.first, policyFailure = failure.second)
    }
    return base.copy(
        unshareLock = snapshot.rule(ZygoteAccessRule.UNSHARE_LOCK),
        zygiskSocket = snapshot.rule(ZygoteAccessRule.ZYGISK_SOCKET),
    )
}

private fun SelinuxContextValiditySnapshot.rule(rule: ZygoteAccessRule): ProviderRuleState {
    val key = rule.key
    val raw = dirtySepolicyRaw.observations.filter { it.query == rule.query }
    val oracle = listOfNotNull(
        dirtyPolicyAdditionalRules[key].takeIf { dirtyPolicyTrusted },
        javaDirtyPolicyAdditionalRules[key].takeIf { javaDirtyPolicyTrusted },
    )
    if (raw.size != 2 || oracle.isEmpty()) return ProviderRuleState.UNAVAILABLE
    if (raw[0].outcome != raw[1].outcome || key in dirtySepolicyRaw.apiDisagreements) return ProviderRuleState.CONFLICT
    val decision = when (raw.first().outcome) {
        "ALLOWED" -> ProviderRuleState.ALLOWED
        "DENIED" -> ProviderRuleState.DENIED
        "INVALID_CONTEXT_EINVAL" -> ProviderRuleState.INVALID_CONTEXT
        else -> return ProviderRuleState.UNAVAILABLE
    }
    val allowed = decision == ProviderRuleState.ALLOWED
    if ((key in dirtySepolicyRaw.allowedRules) != allowed || oracle.any { it != allowed }) return ProviderRuleState.CONFLICT
    return decision
}

private fun ZygiskProviderObservation.indicators() = buildList {
    if (bridgePrefix == true) add("Magisk-style bridge")
    if (unshareLock == ProviderRuleState.ALLOWED) add("Zygisk Next policy")
    if (zygiskSocket == ProviderRuleState.ALLOWED) add("ReZygisk / NeoZygisk policy")
}.joinToString()

private fun ZygiskProviderObservation.details() = buildString {
    appendLine("ro.dalvik.vm.native.bridge starts with libzygisk.so = ${bridgePrefix ?: "unknown"}")
    appendLine("zygote → unshare_lock_file:file lock = $unshareLock")
    appendLine("zygote → zygisk_file:sock_file write = $zygiskSocket")
    policyError?.let { appendLine(it) }
    append("Custom or residual rules and bridge settings can match without active injection.")
}

internal fun ZygiskProviderObservation.method() = ZygiskMethodResult(
    method = ZygiskMethod.PROVIDER_CONFIGURATION,
    summary = when {
        !requested -> "Not requested"
        hasEvidence && limited -> "${indicators()} · limited attribution"
        hasEvidence -> indicators()
        limited -> "Limited coverage"
        else -> "No match"
    },
    outcome = when {
        !requested || hasEvidence || limited -> ZygiskMethodOutcome.SUPPORT
        else -> ZygiskMethodOutcome.CLEAN
    },
    detail = details(),
    copySemantic = ZygiskMethodSemantic.ProviderConfiguration(this),
)
