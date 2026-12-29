/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/**
 * Localizable copy for the Virtualization card, independent of the canonical English report.
 *
 * The card renders only this tree. Raw evidence, paths, errors and technical identifiers stay
 * [UiText.Literal]; controlled prose is addressed by semantic keys resolved from feature resources.
 */
data class VirtualizationCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<VirtualizationFactCopy>,
    val environmentTitle: UiText,
    val runtimeTitle: UiText,
    val consistencyTitle: UiText,
    val honeypotTitle: UiText,
    val hostAppsTitle: UiText,
    val impactTitle: UiText,
    val methodsTitle: UiText,
    val scanTitle: UiText,
    val referencesTitle: UiText,
    val environmentRows: List<VirtualizationRowCopy>,
    val runtimeRows: List<VirtualizationRowCopy>,
    val consistencyRows: List<VirtualizationRowCopy>,
    val honeypotRows: List<VirtualizationRowCopy>,
    val hostAppRows: List<VirtualizationRowCopy>,
    val impactItems: List<VirtualizationImpactCopy>,
    val methodRows: List<VirtualizationRowCopy>,
    val scanRows: List<VirtualizationRowCopy>,
    val references: List<UiText>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class VirtualizationFactCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class VirtualizationRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
)

data class VirtualizationImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)
