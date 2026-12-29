/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeePluralCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

internal fun copyMessage(key: TeeCopyKey, vararg args: TeeTextArg): TeeText =
    DomainCopyText.Message(key, args.toList())

internal fun rowMessage(key: TeeCopyKey): TeeText = DomainCopyText.Message(key)

internal fun nested(text: TeeText): TeeTextArg = DomainCopyArg.Nested(text)

internal fun rawArg(value: String): TeeTextArg = DomainCopyArg.Literal(value)

internal fun countArg(value: Int): TeeTextArg = DomainCopyArg.Count(value.toLong())

internal fun countedMessage(key: TeeCopyKey, count: Int, vararg args: TeeTextArg): TeeText =
    DomainCopyText.Message(
        key,
        listOf<TeeTextArg>(DomainCopyArg.Count(count.toLong())) + args,
    )

internal fun countedPlural(
    key: TeePluralCopyKey,
    count: Int,
    vararg extraArgs: TeeTextArg,
): TeeText = DomainCopyText.Plural(
    key,
    count.toLong(),
    listOf<TeeTextArg>(DomainCopyArg.Count(count.toLong())) + extraArgs,
)

/**
 * Joins typed fragments with a localized bullet separator. Empty/null fragments are skipped so the
 * result reads as one sentence in every locale without concatenating translated fragments.
 */
internal fun joinCopy(vararg parts: TeeText?): TeeText {
    return joinWith(TeeValueCopyKey.VAL_LIST_PAIR, *parts)
}

internal fun joinWith(key: TeeCopyKey, vararg parts: TeeText?): TeeText {
    val present = parts.filterNotNull()
    return present.reduceOrNull { accumulator, next ->
        copyMessage(key, nested(accumulator), nested(next))
    } ?: DomainCopyText.Literal("")
}

internal fun joinCopy(parts: List<TeeText?>): TeeText = joinCopy(*parts.toTypedArray())

internal fun joinWith(key: TeeCopyKey, parts: List<TeeText?>): TeeText =
    joinWith(key, *parts.toTypedArray())

internal fun evidenceCopy(title: TeeRowCopyKey, body: TeeText): TeeEvidenceItemCopy =
    TeeEvidenceItemCopy(title = rowMessage(title), body = body)

internal fun prefixCopy(
    title: TeeRowCopyKey,
    prefix: TeeCopyKey,
    rawValue: String,
): TeeEvidenceItemCopy = TeeEvidenceItemCopy(
    title = rowMessage(title),
    body = joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, copyMessage(prefix), rawBody(rawValue)),
)

internal fun tierCopyKey(tier: TeeTier): TeeHeaderValueCopyKey = when (tier) {
    TeeTier.UNKNOWN -> TeeHeaderValueCopyKey.TIER_UNKNOWN
    TeeTier.NONE -> TeeHeaderValueCopyKey.TIER_NONE
    TeeTier.SOFTWARE -> TeeHeaderValueCopyKey.TIER_SOFTWARE
    TeeTier.TEE -> TeeHeaderValueCopyKey.TIER_TEE
    TeeTier.STRONGBOX -> TeeHeaderValueCopyKey.TIER_STRONGBOX
}

internal fun tierText(tier: TeeTier): TeeText = rowMessage(tierCopyKey(tier))

internal fun trustRootText(trustRoot: TeeTrustRoot): TeeText = rowMessage(
    when (trustRoot) {
        TeeTrustRoot.GOOGLE_RKP, TeeTrustRoot.GOOGLE -> TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE
        TeeTrustRoot.AOSP -> TeeHeaderValueCopyKey.TRUST_ROOT_AOSP
        TeeTrustRoot.FACTORY -> TeeHeaderValueCopyKey.TRUST_ROOT_FACTORY
        TeeTrustRoot.UNKNOWN -> TeeHeaderValueCopyKey.TRUST_ROOT_UNKNOWN
    },
)

internal fun rawBody(text: String): TeeText = DomainCopyText.Literal(text)

/** Uses typed skip copy only when the scan deliberately skipped deep probes; failures stay raw. */
internal fun skipDetailCopy(
    artifacts: TeeScanArtifacts,
    detail: String,
    skipKey: TeeSkipDetailCopyKey,
): TeeText = if (artifacts.deepChecksSkipped) copyMessage(skipKey) else rawBody(detail)
