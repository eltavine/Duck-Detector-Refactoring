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

package com.eltavine.duckdetector.features.tee.presentation.model

import com.eltavine.duckdetector.capability.attestation.domain.TeeCertificateItem
import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline

enum class TeeFactIcon {
    TRUST,
    CERTIFICATE,
    NETWORK,
    RKP,
    KEY,
    BOOT,
    PATCH,
    DEVICE,
    APP,
    AUTH,
    KEYSTORE,
    TIMING,
    STRONGBOX,
    NATIVE,
    SOTER,
    WARNING,
}

/** The facts in the card's header, in the order the export lists them. */
enum class TeeHeaderFact(val label: String) {
    VERDICT("Verdict"),
    TIER("Tier"),
    TRUST("Trust"),
    SCORE("Score"),
}

data class TeeHeaderFactModel(
    val fact: TeeHeaderFact,
    val value: String,
    val status: DetectorStatus,
    /** Typed visible label/value; null only for legacy model fixtures. */
    val copy: TeeHeaderFactCopy? = null,
) {
    val label: String get() = fact.label
}

data class TeeHighlightSignalModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    /** Typed visible label/value; null only for legacy model fixtures. */
    val copy: TeeHighlightSignalCopy? = null,
)

data class TeeFactRowModel(
    val icon: TeeFactIcon,
    val label: String,
    val value: String,
    val status: DetectorStatus,
    // 只给实现层透传隐藏复制载荷，展示层看到 null 就表示该行没有任何额外交互。
    // Only carries hidden copy payload through the UI model layer; null means the row has no extra interaction.
    val hiddenCopyText: String? = null,
    /** Typed visible label/value; null only for legacy model fixtures. */
    val copy: TeeFactRowCopy? = null,
)

data class TeeFactGroupModel(
    val title: String,
    val rows: List<TeeFactRowModel>,
    /** Typed visible title; null only for legacy model fixtures. */
    val copy: TeeFactGroupCopy? = null,
)

data class TeeCertificateSummaryModel(
    val label: String,
    val count: String,
    val certificates: List<TeeCertificateItem>,
    /** Typed visible label/count; null only for legacy model fixtures. */
    val copy: TeeCertificateSummaryCopy? = null,
)

enum class TeeFooterActionId {
    RESCAN,
    DETAILS,
    CERTIFICATES,
}

data class TeeFooterActionModel(
    val id: TeeFooterActionId,
    val label: String,
    val counter: String? = null,
    val enabled: Boolean = true,
    /** Typed visible label; null only for legacy model fixtures. */
    val copy: TeeFooterActionCopy? = null,
)

data class TeeNetworkStateModel(
    val label: String,
    val summary: String,
    val status: DetectorStatus,
    /** Typed visible label/summary; null only for legacy model fixtures. */
    val copy: TeeNetworkStateCopy? = null,
)

data class TeeCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    // Compact top-finding copy only; the TEE card keeps the full reducer summary and hidden diagnostics.
    // 仅用于 Dashboard 顶层 finding 的短文案；TEE 卡片保留完整 reducer 摘要和隐藏诊断。
    override val findingDetail: String? = null,
    val isExpanded: Boolean,
    val headerFacts: List<TeeHeaderFactModel>,
    val highlightSignals: List<TeeHighlightSignalModel>,
    val factGroups: List<TeeFactGroupModel>,
    val certificateSummary: TeeCertificateSummaryModel,
    val actions: List<TeeFooterActionModel>,
    val networkState: TeeNetworkStateModel,
    val exportText: String,
    val rkpBadgeLabel: String? = null,
    val certificateDiagnostics: List<String> = emptyList(),
    /** Typed visible copy resolved by the UI; canonical fields above remain for export. */
    val copy: TeeCardCopy? = null,
) : DetectorHeadline, HasHeadlineCopy {
    /** Only a genuinely typed card copy is published; legacy canonical fallbacks stay null. */
    override val typedCopy: DetectorHeadlineCopy? get() = copy
}
