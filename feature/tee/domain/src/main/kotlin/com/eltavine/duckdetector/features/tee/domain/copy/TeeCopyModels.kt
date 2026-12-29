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

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText

/**
 * TEE-owned descriptors; the pure-JVM shape lives in [DomainCopyText], keys stay feature-owned.
 */
typealias TeeText = DomainCopyText<TeeCopyKey>

typealias TeeTextArg = DomainCopyArg<TeeCopyKey>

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
