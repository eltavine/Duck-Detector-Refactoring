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

package com.eltavine.duckdetector.features.tee.domain.copy

/**
 * Pure-JVM description of user-visible copy produced by TEE data/domain code.
 *
 * Mirrors the shape of `core.copy.UiText` without depending on it, because feature data and
 * domain modules may not depend on `core:copy`. Presentation converts every descriptor
 * losslessly to `UiText` and wraps each [TeeCopyKey] in a `CopyKey` before the UI resolves it.
 */
sealed interface TeeText {
    /** Raw content such as a certificate fingerprint, hash, package name or error text. */
    data class Literal(val value: String) : TeeText

    /** A message bound to [key]; [args] fill `%1$s`, `%2$s`, ... in order. */
    data class Message(
        val key: TeeCopyKey,
        val args: List<TeeTextArg> = emptyList(),
    ) : TeeText

    /** A pluralized message bound to [key]; include [TeeTextArg.Count] to print the number. */
    data class Plural(
        val key: TeeCopyKey,
        val count: Long,
        val args: List<TeeTextArg> = emptyList(),
    ) : TeeText
}

/** One positional argument of a [TeeText.Message] or [TeeText.Plural]. */
sealed interface TeeTextArg {
    /** A raw value shown exactly as collected. */
    data class Literal(val value: String) : TeeTextArg

    /** A number formatted for the active locale. */
    data class Count(val value: Long) : TeeTextArg

    /** Another descriptor resolved before the outer message is formatted. */
    data class Nested(val text: TeeText) : TeeTextArg
}

/**
 * Typed visible copy of a report. Every field is optional because producers are being migrated
 * surface by surface; a null field means "this producer is not migrated yet", never "look up the
 * canonical English". Untyped reports must not be displayed through a legacy translation table.
 */
data class TeeReportCopy(
    val headline: TeeText? = null,
    val summary: TeeText? = null,
    val trustSummary: TeeText? = null,
    val collapsedSummary: TeeText? = null,
    val failureMessage: TeeText? = null,
)

/** Typed visible label and value of a highlight signal. */
data class TeeSignalCopy(
    val label: TeeText,
    val value: TeeText,
)

/** Typed visible title and body of an evidence row. Technical raw values stay inside [TeeText]. */
data class TeeEvidenceItemCopy(
    val title: TeeText,
    val body: TeeText,
)
