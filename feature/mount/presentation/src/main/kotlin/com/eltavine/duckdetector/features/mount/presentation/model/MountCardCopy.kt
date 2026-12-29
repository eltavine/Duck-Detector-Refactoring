package com.eltavine.duckdetector.features.mount.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/** Localized presentation of the mount card. Raw producer evidence stays [UiText.Literal]. */
data class MountCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<MountHeaderFactCopy>,
    val procMountViewRows: List<MountDetailRowCopy>,
    val artifactRows: List<MountDetailRowCopy>,
    val runtimeRows: List<MountDetailRowCopy>,
    val filesystemRows: List<MountDetailRowCopy>,
    val consistencyRows: List<MountDetailRowCopy>,
    val impactItems: List<MountImpactItemCopy>,
    val methodRows: List<MountDetailRowCopy>,
    val scanRows: List<MountDetailRowCopy>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class MountHeaderFactCopy(
    val fact: MountHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class MountDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
    val hiddenCopyText: String? = null,
)

data class MountImpactItemCopy(
    val text: UiText,
    val status: DetectorStatus,
)
