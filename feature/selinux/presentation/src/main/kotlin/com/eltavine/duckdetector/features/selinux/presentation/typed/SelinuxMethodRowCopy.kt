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
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyRuleSet
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.SelinuxRuleVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.methodStatus
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxRowCopy

internal fun buildMethodRowsCopy(report: SelinuxReport): List<SelinuxRowCopy> {
    val msd = report.methods.filter { it.policyRule?.set == SelinuxPolicyRuleSet.MSD }
    val droidspaces = report.methods.filter { it.policyRule?.set == SelinuxPolicyRuleSet.DROIDSPACES }
    var msdAdded = false
    var droidspacesAdded = false
    return buildList {
        report.methods.forEach { result ->
            when (result.policyRule?.set) {
                SelinuxPolicyRuleSet.MSD -> if (!msdAdded) {
                    aggregateRowCopy(msd, SelinuxCommonCopyKey.RULE_AGGREGATE_MSD_LABEL)?.let(::add)
                    msdAdded = true
                }
                SelinuxPolicyRuleSet.DROIDSPACES -> if (!droidspacesAdded) {
                    aggregateRowCopy(droidspaces, SelinuxCommonCopyKey.RULE_AGGREGATE_DROIDSPACES_LABEL)?.let(::add)
                    droidspacesAdded = true
                }
                else -> add(methodRowCopy(result))
            }
        }
    }
}

internal fun methodRowCopy(result: SelinuxCheckResult): SelinuxRowCopy {
    if (result.oracle == SelinuxOracle.SIDTAB_CONSISTENCY && result.sidtab != null) return buildSidtabRowCopy(result)
    if (result.oracle == SelinuxOracle.APP_ZYGOTE_AVC_LOOKUPS && result.avcLookup != null) return buildAvcLookupRowCopy(result)
    if (result.oracle == SelinuxOracle.APP_ZYGOTE_ATTR_TIMING && result.avcLookup != null) return buildAppZygoteTimingRowCopy(result)
    val label: UiText = if (result.policyRule != null) result.typedRuleDisplay() else result.typedMethod()
    return SelinuxRowCopy(
        label = label,
        value = result.typedStatus(),
        status = methodStatus(result),
        detail = result.typedDetails(),
    )
}

private fun aggregateRowCopy(results: List<SelinuxCheckResult>, labelKey: SelinuxCommonCopyKey): SelinuxRowCopy? {
    if (results.isEmpty()) return null
    val allowed = results.edges(SelinuxRuleVerdict.ALLOWED)
    val denied = results.edges(SelinuxRuleVerdict.DENIED)
    val unavailable = results.edges(SelinuxRuleVerdict.UNAVAILABLE)
    val verdict = when {
        allowed.isNotEmpty() -> SelinuxRuleVerdict.ALLOWED
        unavailable.isNotEmpty() -> SelinuxRuleVerdict.UNAVAILABLE
        else -> SelinuxRuleVerdict.DENIED
    }
    val aggregate = SelinuxCheckResult(
        method = "",
        status = verdict.label,
        isSecure = when {
            allowed.isNotEmpty() -> false
            unavailable.isNotEmpty() -> null
            else -> true
        },
        permissionDenied = results.all { it.permissionDenied },
        details = null,
        dirtyPolicyTrusted = results.any { it.dirtyPolicyTrusted },
    )
    val parts = buildList {
        if (allowed.isNotEmpty()) add(selMsg(SelinuxRowsCopyKey.AGGREGATE_ALLOWED_COUNT, countArg(allowed.size)))
        if (denied.isNotEmpty()) add(selMsg(SelinuxRowsCopyKey.AGGREGATE_DENIED_COUNT, countArg(denied.size)))
        if (unavailable.isNotEmpty()) add(selMsg(SelinuxRowsCopyKey.AGGREGATE_UNAVAILABLE_COUNT, countArg(unavailable.size)))
    }
    val value: UiText = joined(parts)
    val detail = buildList {
        if (allowed.isNotEmpty()) add(selMsg(SelinuxRowsCopyKey.AGGREGATE_ALLOWED_DETAIL, rawArg(allowed.joinToString())))
        if (denied.isNotEmpty()) add(selMsg(SelinuxRowsCopyKey.AGGREGATE_DENIED_DETAIL, rawArg(denied.joinToString())))
        if (unavailable.isNotEmpty()) {
            add(selMsg(SelinuxRowsCopyKey.AGGREGATE_UNAVAILABLE_DETAIL, rawArg(unavailable.joinToString())))
        }
    }
    return SelinuxRowCopy(
        label = selMsg(labelKey),
        value = value,
        status = methodStatus(aggregate),
        detail = detail,
    )
}

/** Joins already-translated list fragments with the locale's list separator. */
internal fun joined(parts: List<UiText>): UiText {
    if (parts.isEmpty()) return selRaw("")
    if (parts.size == 1) return parts[0]
    var combined = parts[0]
    parts.drop(1).forEach { part ->
        combined = selMsg(SelinuxCommonCopyKey.JOIN_LIST, nestedArg(combined), nestedArg(part))
    }
    return combined
}

private fun List<SelinuxCheckResult>.edges(verdict: SelinuxRuleVerdict): List<String> =
    mapNotNull { it.policyRule }.filter { it.verdict == verdict }.map { it.edge }
