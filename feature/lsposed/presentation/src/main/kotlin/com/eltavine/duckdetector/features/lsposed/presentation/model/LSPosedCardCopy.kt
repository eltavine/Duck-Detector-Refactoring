/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText

/** Localizable copy for the card. Canonical English report fields stay untouched. */
data class LSPosedCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val sections: LSPosedSectionTitlesCopy,
    val headerFacts: List<LSPosedHeaderFactCopy>,
    val runtimeRows: List<LSPosedRowCopy>,
    val binderRows: List<LSPosedRowCopy>,
    val packageRows: List<LSPosedRowCopy>,
    val policyRows: List<LSPosedRowCopy>,
    val nativeRows: List<LSPosedRowCopy>,
    val impactItems: List<UiText>,
    val methodRows: List<LSPosedRowCopy>,
    val scanRows: List<LSPosedRowCopy>,
    val classLoader: LSPosedClassLoaderCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class LSPosedSectionTitlesCopy(
    val classLoaderCensus: UiText,
    val runtimeChecks: UiText,
    val binderServices: UiText,
    val packagesModules: UiText,
    val seLinuxPolicy: UiText,
    val nativeTraces: UiText,
    val impact: UiText,
    val detectionMethods: UiText,
    val scanSummary: UiText,
)

data class LSPosedHeaderFactCopy(
    val fact: LSPosedHeaderFact,
    val label: UiText,
    val value: UiText,
)

data class LSPosedRowCopy(
    val label: UiText,
    val value: UiText,
    val detail: UiText? = null,
)

data class LSPosedClassLoaderMetricCopy(
    val kind: LSPosedClassLoaderMetricKind,
    val label: UiText,
    val value: UiText,
)

data class LSPosedClassLoaderRowCopy(
    val groupLabel: UiText,
    val summary: UiText,
)

data class LSPosedClassLoaderCopy(
    val visible: Boolean,
    val counts: LSPosedClassLoaderCountsCopy,
    val showScopeVerificationHint: Boolean,
    val metrics: List<LSPosedClassLoaderMetricCopy>,
    val loaderRows: List<LSPosedClassLoaderRowCopy>,
    val scopeHintLabel: UiText,
    val scopeHintBody: UiText,
    val censusOpenAction: UiText,
    val dialog: LSPosedClassLoaderDialogCopy,
)

data class LSPosedClassLoaderCountsCopy(
    val artRegisteredCount: Int,
    val jvmReachableCount: Int,
    val censusGapCount: Int,
)

data class LSPosedClassLoaderDialogCopy(
    val title: UiText,
    val summary: UiText,
    val close: UiText,
    val overview: UiText,
    val emptyTitle: UiText,
    val emptySummary: UiText,
)
