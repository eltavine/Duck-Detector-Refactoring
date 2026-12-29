/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyArg
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationImpact
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationReport
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

internal fun readyReport(
    coverage: Boolean = true,
    signals: List<VirtualizationSignal> = emptyList(),
    methods: List<VirtualizationMethodResult> = emptyList(),
    impacts: List<VirtualizationImpact> = emptyList(),
): VirtualizationReport = VirtualizationReport.loading().copy(
    stage = VirtualizationStage.READY,
    nativeAvailable = coverage,
    startupPreloadAvailable = coverage,
    startupPreloadContextValid = coverage,
    crossProcessAvailable = coverage,
    isolatedProcessAvailable = coverage,
    asmSupported = coverage,
    eglAvailable = coverage,
    packageVisibility = if (coverage) InstalledPackageVisibility.FULL else InstalledPackageVisibility.UNKNOWN,
    mountNamespaceAvailable = coverage,
    syscallPackSupported = coverage,
    signals = signals,
    methods = methods,
    impacts = impacts,
)

internal fun signal(
    id: String = "signal",
    label: String = "Canonical label $id",
    value: String = "Canonical value $id",
    group: VirtualizationSignalGroup = VirtualizationSignalGroup.ENVIRONMENT,
    severity: VirtualizationSignalSeverity = VirtualizationSignalSeverity.SAFE,
    detail: String? = null,
    detailMonospace: Boolean = false,
    labelCopy: VirtualizationCopyText? = null,
    valueCopy: VirtualizationCopyText? = null,
    detailCopy: VirtualizationCopyText? = null,
): VirtualizationSignal = VirtualizationSignal(
    id = id,
    label = label,
    value = value,
    group = group,
    severity = severity,
    detail = detail,
    detailMonospace = detailMonospace,
    labelCopy = labelCopy,
    valueCopy = valueCopy,
    detailCopy = detailCopy,
)

internal fun method(
    label: String = "Canonical method",
    summary: String = "Canonical summary",
    outcome: VirtualizationMethodOutcome = VirtualizationMethodOutcome.CLEAN,
    detail: String? = null,
    labelCopy: VirtualizationCopyText? = null,
    summaryCopy: VirtualizationCopyText? = null,
    detailCopy: VirtualizationCopyText? = null,
): VirtualizationMethodResult = VirtualizationMethodResult(
    label = label,
    summary = summary,
    outcome = outcome,
    detail = detail,
    labelCopy = labelCopy,
    summaryCopy = summaryCopy,
    detailCopy = detailCopy,
)

internal fun impact(
    text: String = "Canonical impact",
    severity: VirtualizationSignalSeverity = VirtualizationSignalSeverity.INFO,
    copy: VirtualizationCopyText? = null,
): VirtualizationImpact = VirtualizationImpact(text, severity, copy)

internal fun labelText(
    id: com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId,
): DomainCopyText.Message<com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId> =
    DomainCopyText.Message(id)

internal fun copyMessage(
    id: com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId,
    vararg args: VirtualizationCopyArg,
): DomainCopyText.Message<com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId> =
    DomainCopyText.Message(id, args.toList())

internal fun copyPlural(
    id: com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId,
    count: Int,
    vararg args: VirtualizationCopyArg,
): DomainCopyText.Plural<com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId> =
    DomainCopyText.Plural(id, count.toLong(), args.toList())

internal fun copyJoin(
    separator: VirtualizationCopySeparator,
    vararg parts: VirtualizationCopyText,
): DomainCopyText.Join<com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId> =
    DomainCopyText.Join(parts.toList(), separator)

internal fun copyLiteral(value: String): DomainCopyText.Literal = DomainCopyText.Literal(value)

internal fun UiText.asMessage(): UiText.Message {
    assertTrue("Expected Message but was $this", this is UiText.Message)
    return this as UiText.Message
}

internal fun UiText.asPlural(): UiText.Plural {
    assertTrue("Expected Plural but was $this", this is UiText.Plural)
    return this as UiText.Plural
}

internal fun UiText.assertMessage(
    expected: VirtualizationCopyKey,
    expectedArgs: List<TextArg>? = null,
): UiText.Message {
    val message = asMessage()
    assertEquals(expected, message.key)
    if (expectedArgs != null) assertEquals(expectedArgs, message.args)
    return message
}

internal fun UiText.assertPlural(
    expected: VirtualizationCopyKey,
    expectedCount: Long,
    expectedArgs: List<TextArg>? = null,
): UiText.Plural {
    val plural = asPlural()
    assertEquals(expected, plural.key)
    assertEquals(expectedCount, plural.count)
    if (expectedArgs != null) assertEquals(expectedArgs, plural.args)
    return plural
}

internal fun UiText.assertLiteral(expected: String): UiText.Literal {
    assertTrue("Expected Literal but was $this", this is UiText.Literal)
    val literal = this as UiText.Literal
    assertEquals(expected, literal.value)
    return literal
}

internal fun UiText.nodes(): List<UiText> = when (this) {
    is UiText.Literal -> listOf(this)
    is UiText.Message -> listOf(this) + args.flatMap { (it as? TextArg.Nested)?.text?.nodes().orEmpty() }
    is UiText.Plural -> listOf(this) + args.flatMap { (it as? TextArg.Nested)?.text?.nodes().orEmpty() }
}

internal fun UiText.keysInOrder(): List<VirtualizationCopyKey> = nodes().mapNotNull {
    when (it) {
        is UiText.Message -> it.key as VirtualizationCopyKey
        is UiText.Plural -> it.key as VirtualizationCopyKey
        is UiText.Literal -> null
    }
}

internal fun assertStatus(actual: DetectorStatus, severity: DetectionSeverity, infoKind: InfoKind? = null) {
    assertEquals(severity, actual.severity)
    assertEquals(infoKind, actual.infoKind)
}

internal fun assertText(expected: String, actual: UiText) = actual.assertLiteral(expected)

internal fun countText(value: Long): TextArg.Count = TextArg.Count(value)
