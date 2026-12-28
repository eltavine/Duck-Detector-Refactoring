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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyRule
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.selUiMessage
import com.eltavine.duckdetector.features.selinux.presentation.copy.selUiPlural
import com.eltavine.duckdetector.features.selinux.presentation.copy.toUiText

internal fun selMsg(key: SelinuxCopyKey, vararg args: TextArg): UiText = selUiMessage(key, *args)

internal fun selPlural(key: SelinuxCopyKey, count: Long, vararg args: TextArg): UiText =
    selUiPlural(key, count, *args)

/** Raw evidence text such as a path, hash, errno, context, SID or policy name. */
internal fun selRaw(value: String): UiText = UiText.Literal(value)

internal fun rawArg(value: String): TextArg = TextArg.Literal(value)

internal fun countArg(value: Number): TextArg = TextArg.Count(value.toLong())

internal fun nestedArg(text: UiText): TextArg = TextArg.Nested(text)

/** Raw evidence shown as an argument of a translated sentence. */
internal fun rawText(value: String): UiText = selRaw(value)

/** The typed oracle name when the result came from a known oracle, else the canonical raw method. */
internal fun SelinuxCheckResult.typedMethod(): UiText =
    oracle?.copyLabel() ?: selRaw(method)

/** Typed status from the producer, or the structured verdict carried by the result. */
internal fun SelinuxCheckResult.typedStatus(): UiText =
    statusCopy?.toUiText()
        ?: contextValidity?.verdict?.copyLabel()
        ?: attrCurrentVerdict?.copyLabel()
        ?: statusAbi?.verdict?.copyLabel()
        ?: policyRule?.verdict?.copyLabel()
        ?: tiocstiBoundary?.verdict?.copyLabel()
        ?: isolatedBoundary?.verdict?.copyLabel()
        ?: selRaw(status)

/** Typed detail paragraphs from the producer; canonical raw detail is an export-only fallback. */
internal fun SelinuxCheckResult.typedDetails(): List<UiText> =
    detailCopy?.takeIf { it.isNotEmpty() }
        ?.map { it.toUiText() }
        ?: details?.takeIf { it.isNotBlank() }?.let { listOf(selRaw(it)) }.orEmpty()

/** Localized rule name while [SelinuxPolicyRule.method] keeps its canonical identity value. */
internal fun SelinuxCheckResult.typedRuleDisplay(): UiText =
    policyRule?.copyDisplayName(method) ?: selRaw(method)

internal fun SelinuxPolicyRule?.typedRuleDisplay(canonicalMethod: String): UiText =
    this?.copyDisplayName(canonicalMethod) ?: selRaw(canonicalMethod)
