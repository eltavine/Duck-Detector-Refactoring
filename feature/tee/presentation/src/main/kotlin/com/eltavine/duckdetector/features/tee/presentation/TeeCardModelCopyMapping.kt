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

package com.eltavine.duckdetector.features.tee.presentation

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.domain.TeeGrantProbe
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeFindingCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.teeMessage

/**
 * Typed copies of header values and grant findings. Selection uses only domain enums, levels and
 * structured grant flags; canonical English helpers in TeeCardModelMapper remain for export.
 */
internal fun verdictValueCopy(report: TeeReport): UiText = when (report.verdict) {
    TeeVerdict.LOADING -> teeMessage(TeeHeaderValueCopyKey.VERDICT_SCANNING)
    TeeVerdict.CONSISTENT -> if (report.supplementaryIndicatorCount > 0) {
        teeMessage(TeeHeaderValueCopyKey.VERDICT_ALIGNED_LOCAL_REVIEW)
    } else {
        teeMessage(TeeHeaderValueCopyKey.VERDICT_ALIGNED)
    }
    TeeVerdict.SUSPICIOUS -> teeMessage(TeeHeaderValueCopyKey.VERDICT_REVIEW)
    TeeVerdict.TAMPERED -> teeMessage(TeeHeaderValueCopyKey.VERDICT_TAMPERED)
    TeeVerdict.BROKEN -> teeMessage(TeeHeaderValueCopyKey.VERDICT_BROKEN)
    TeeVerdict.INCONCLUSIVE -> teeMessage(TeeHeaderValueCopyKey.VERDICT_MIXED)
}

internal fun tierValueCopy(report: TeeReport): UiText = when (report.tier) {
    TeeTier.UNKNOWN -> teeMessage(TeeHeaderValueCopyKey.TIER_UNKNOWN)
    TeeTier.NONE -> teeMessage(TeeHeaderValueCopyKey.TIER_NONE)
    TeeTier.SOFTWARE -> teeMessage(TeeHeaderValueCopyKey.TIER_SOFTWARE)
    TeeTier.TEE -> teeMessage(TeeHeaderValueCopyKey.TIER_TEE)
    TeeTier.STRONGBOX -> teeMessage(TeeHeaderValueCopyKey.TIER_STRONGBOX)
}

internal fun trustRootValueCopy(report: TeeReport): UiText = when (report.trustRoot) {
    TeeTrustRoot.GOOGLE_RKP, TeeTrustRoot.GOOGLE ->
        teeMessage(TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE)
    TeeTrustRoot.AOSP -> teeMessage(TeeHeaderValueCopyKey.TRUST_ROOT_AOSP)
    TeeTrustRoot.FACTORY -> teeMessage(TeeHeaderValueCopyKey.TRUST_ROOT_FACTORY)
    TeeTrustRoot.UNKNOWN -> teeMessage(TeeHeaderValueCopyKey.TRUST_ROOT_UNKNOWN)
}

/**
 * Footer action labels that carry a counter reuse the typed `ACTION_WITH_COUNTER` wrapper, with the
 * surface label nested so neither the mapper nor the card has to format or look up English text.
 */
internal fun footerActionLabelCopy(key: TeeCardCopyKey, counter: String? = null): UiText {
    val label = teeMessage(key)
    if (counter == null) return label
    return UiText.Message(
        TeeUiCopyKey(TeeCardCopyKey.ACTION_WITH_COUNTER),
        listOf(TextArg.Nested(label), TextArg.Literal(counter)),
    )
}

internal fun TeeReport.topFindingDetailCopy(): UiText? {
    // Only a summary that quotes a grant probe's item leads to a grant finding.
    val summaryGrant = summaryGrant ?: return null
    val grantItems = sections.asSequence().flatMap { section -> section.items.asSequence() }
    val grantFailure = grantItems.firstOrNull { it.grant != null && it.level == TeeSignalLevel.FAIL }
        ?: grantItems.firstOrNull { it.grant != null && it.level == TeeSignalLevel.WARN }
        ?: return null
    val grant = checkNotNull(grantFailure.grant)
    val keyVisibilityDiverged =
        summaryGrant.namesKeyVisibility || grant.namesKeyVisibility || grant.namesMissingKey
    val key = when (grant.probe) {
        TeeGrantProbe.SELF_DOMAIN -> if (keyVisibilityDiverged) {
            TeeFindingCopyKey.GRANT_SELF_KEY
        } else {
            TeeFindingCopyKey.GRANT_SELF_CHAIN
        }
        TeeGrantProbe.ISOLATED_DOMAIN -> if (keyVisibilityDiverged) {
            TeeFindingCopyKey.GRANT_ISOLATED_KEY
        } else if (grantFailure.level == TeeSignalLevel.WARN) {
            TeeFindingCopyKey.GRANT_ISOLATED_CRASH
        } else {
            TeeFindingCopyKey.GRANT_ISOLATED_CHAIN
        }
        TeeGrantProbe.CALLER_BINDING -> TeeFindingCopyKey.GRANT_CALLER_BINDING
    }
    return teeMessage(key)
}
