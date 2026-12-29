/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationImpact
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationReport
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationStage
import com.eltavine.duckdetector.features.virtualization.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationCardCopy
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationFactCopy
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationImpactCopy

/** Builds every visible card string from typed report state and semantic copy keys. */
object VirtualizationCardCopyMapper {
    fun map(report: VirtualizationReport): VirtualizationCardCopy = VirtualizationCardCopy(
        title = text(VirtualizationCopyKey.TITLE),
        subtitle = buildSubtitle(report),
        verdict = buildVerdict(report),
        summary = buildSummary(report),
        headerFacts = buildHeaderFacts(report),
        environmentTitle = text(VirtualizationCopyKey.SECTION_ENVIRONMENT),
        runtimeTitle = text(VirtualizationCopyKey.SECTION_RUNTIME),
        consistencyTitle = text(VirtualizationCopyKey.SECTION_CONSISTENCY),
        honeypotTitle = text(VirtualizationCopyKey.SECTION_HONEYPOTS),
        hostAppsTitle = text(VirtualizationCopyKey.SECTION_HOST_APPS),
        impactTitle = text(VirtualizationCopyKey.SECTION_IMPACT),
        methodsTitle = text(VirtualizationCopyKey.SECTION_METHODS),
        scanTitle = text(VirtualizationCopyKey.SECTION_SCAN),
        referencesTitle = text(VirtualizationCopyKey.SECTION_REFERENCES),
        environmentRows = rows.signals(
            report,
            listOf(VirtualizationSignalGroup.ENVIRONMENT, VirtualizationSignalGroup.TRANSLATION),
            ENVIRONMENT_PLACEHOLDERS,
        ),
        runtimeRows = rows.signals(report, listOf(VirtualizationSignalGroup.RUNTIME), RUNTIME_PLACEHOLDERS),
        consistencyRows = rows.signals(
            report,
            listOf(VirtualizationSignalGroup.CONSISTENCY),
            CONSISTENCY_PLACEHOLDERS,
        ),
        honeypotRows = rows.signals(
            report,
            listOf(VirtualizationSignalGroup.HONEYPOT),
            HONEYPOT_PLACEHOLDERS,
        ),
        hostAppRows = rows.signals(report, listOf(VirtualizationSignalGroup.HOST_APPS), HOST_PLACEHOLDERS),
        impactItems = buildImpactItems(report),
        methodRows = rows.methods(report),
        scanRows = rows.scan(report),
        references = buildReferences(),
    )

    private fun buildSubtitle(report: VirtualizationReport): UiText = when (report.stage) {
        VirtualizationStage.LOADING -> text(VirtualizationCopyKey.SUBTITLE_LOADING)
        VirtualizationStage.FAILED -> text(VirtualizationCopyKey.SUBTITLE_FAILED)
        VirtualizationStage.READY -> {
            var combined = text(
                VirtualizationCopyKey.SUBTITLE_READY,
                count(report.environmentHitCount),
                count(report.translationHitCount),
                count(report.runtimeArtifactHitCount),
            )
            fun append(suffix: UiText) {
                combined = UiText.Message(
                    VirtualizationCopyKey.JOIN_INLINE,
                    listOf(virtualizationNested(combined), virtualizationNested(suffix)),
                )
            }
            if (report.dexPathHitCount > 0) {
                append(text(VirtualizationCopyKey.SUBTITLE_SUFFIX_DEX, count(report.dexPathHitCount)))
            }
            if (report.uidIdentityHitCount > 0) {
                append(text(VirtualizationCopyKey.SUBTITLE_SUFFIX_UID, count(report.uidIdentityHitCount)))
            }
            if (report.honeypotHitCount > 0) {
                append(
                    plural(
                        VirtualizationCopyKey.SUBTITLE_SUFFIX_TRAPS,
                        report.honeypotHitCount,
                        count(report.honeypotHitCount),
                    ),
                )
            }
            if (report.hostAppCorroborationCount > 0) {
                append(
                    plural(
                        VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS,
                        report.hostAppCorroborationCount,
                        count(report.hostAppCorroborationCount),
                    ),
                )
            }
            combined
        }
    }

    private fun buildVerdict(report: VirtualizationReport): UiText = when (report.stage) {
        VirtualizationStage.LOADING -> text(VirtualizationCopyKey.VERDICT_LOADING)
        VirtualizationStage.FAILED -> text(VirtualizationCopyKey.VERDICT_FAILED)
        VirtualizationStage.READY -> when {
            report.dangerSignals.isNotEmpty() -> plural(
                VirtualizationCopyKey.VERDICT_DANGER,
                report.dangerSignals.size,
                count(report.dangerSignals.size),
            )
            report.warningSignals.isNotEmpty() -> plural(
                VirtualizationCopyKey.VERDICT_WARNING,
                report.warningSignals.size,
                count(report.warningSignals.size),
            )
            report.onlyHostAppCorroboration -> plural(
                VirtualizationCopyKey.VERDICT_HOST_ONLY,
                report.hostAppCorroborationCount,
                count(report.hostAppCorroborationCount),
            )
            report.hasReducedCoverage() -> text(VirtualizationCopyKey.VERDICT_REDUCED)
            else -> text(VirtualizationCopyKey.VERDICT_CLEAR)
        }
    }

    private fun buildSummary(report: VirtualizationReport): UiText = when (report.stage) {
        VirtualizationStage.LOADING -> text(VirtualizationCopyKey.SUMMARY_LOADING)
        VirtualizationStage.FAILED -> report.errorMessage?.let(UiText::Literal)
            ?: report.failedSummaryCopy?.let(VirtualizationCopyMapper::toUiText)
            ?: text(VirtualizationCopyKey.SUMMARY_FAILED_FALLBACK)
        VirtualizationStage.READY -> when {
            report.dangerSignals.isNotEmpty() -> text(VirtualizationCopyKey.SUMMARY_DANGER)
            report.warningSignals.isNotEmpty() -> text(VirtualizationCopyKey.SUMMARY_WARNING)
            report.onlyHostAppCorroboration -> text(VirtualizationCopyKey.SUMMARY_HOST_ONLY)
            report.hasReducedCoverage() -> text(VirtualizationCopyKey.SUMMARY_REDUCED)
            else -> text(VirtualizationCopyKey.SUMMARY_CLEAR)
        }
    }

    private fun buildHeaderFacts(report: VirtualizationReport): List<VirtualizationFactCopy> =
        when (report.stage) {
            VirtualizationStage.LOADING -> placeholderFacts(
                text(VirtualizationCopyKey.VALUE_PENDING),
                DetectorStatus.info(InfoKind.SUPPORT),
            )
            VirtualizationStage.FAILED -> placeholderFacts(
                text(VirtualizationCopyKey.VALUE_ERROR),
                DetectorStatus.info(InfoKind.ERROR),
            )
            VirtualizationStage.READY -> listOf(
                fact(
                    VirtualizationCopyKey.FACT_DANGER,
                    virtualizationCountText(report.dangerSignals.size),
                    when {
                        report.dangerSignals.isNotEmpty() -> DetectorStatus.danger()
                        report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                fact(
                    VirtualizationCopyKey.FACT_REVIEW,
                    virtualizationCountText(report.warningSignals.size),
                    when {
                        report.warningSignals.isNotEmpty() -> DetectorStatus.warning()
                        report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                fact(
                    VirtualizationCopyKey.FACT_HOST,
                    virtualizationCountText(report.hostAppCorroborationCount),
                    if (report.hostAppCorroborationCount == 0) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                fact(
                    VirtualizationCopyKey.FACT_NATIVE,
                    text(
                        if (report.nativeAvailable) {
                            VirtualizationCopyKey.VALUE_LOADED
                        } else {
                            VirtualizationCopyKey.VALUE_NOT_AVAILABLE
                        },
                    ),
                    if (report.nativeAvailable) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
            )
        }

    private fun buildImpactItems(report: VirtualizationReport): List<VirtualizationImpactCopy> =
        when (report.stage) {
            VirtualizationStage.LOADING -> listOf(
                VirtualizationImpactCopy(
                    virtualizationText(VirtualizationCopyKey.IMPACT_LOADING),
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
            VirtualizationStage.FAILED -> listOf(
                VirtualizationImpactCopy(
                    report.errorMessage?.let(UiText::Literal)
                        ?: text(VirtualizationCopyKey.IMPACT_FAILED_FALLBACK),
                    DetectorStatus.info(InfoKind.ERROR),
                ),
            )
            VirtualizationStage.READY -> {
                if (
                    report.dangerSignals.isEmpty() &&
                    report.warningSignals.isEmpty() &&
                    !report.onlyHostAppCorroboration &&
                    report.hasReducedCoverage()
                ) {
                    listOf(
                        VirtualizationImpactCopy(
                            text(VirtualizationCopyKey.IMPACT_REDUCED_NO_SIGNAL),
                            DetectorStatus.info(InfoKind.SUPPORT),
                        ),
                        VirtualizationImpactCopy(
                            text(VirtualizationCopyKey.IMPACT_REDUCED_CONFIDENCE),
                            DetectorStatus.info(InfoKind.SUPPORT),
                        ),
                    )
                } else {
                    report.impacts.map { impact ->
                        VirtualizationImpactCopy(
                            text = VirtualizationCopyMapper.resolve(impact.copy, impact.text),
                            status = impact.toStatus(),
                        )
                    }
                }
            }
        }

    private fun buildReferences(): List<UiText> = REFERENCES.map { (key, url) ->
        text(
            VirtualizationCopyKey.REFERENCE_LINE,
            virtualizationNested(text(key, virtualizationRaw(url))),
        )
    }

    private fun placeholderFacts(value: UiText, status: DetectorStatus) = listOf(
        VirtualizationFactCopy(text(VirtualizationCopyKey.FACT_DANGER), value, status),
        VirtualizationFactCopy(text(VirtualizationCopyKey.FACT_REVIEW), value, status),
        VirtualizationFactCopy(text(VirtualizationCopyKey.FACT_HOST), value, status),
        VirtualizationFactCopy(text(VirtualizationCopyKey.FACT_NATIVE), value, status),
    )

    private fun fact(key: VirtualizationCopyKey, value: UiText, status: DetectorStatus) =
        VirtualizationFactCopy(text(key), value, status)

    private fun VirtualizationImpact.toStatus(): DetectorStatus = when (severity) {
        VirtualizationSignalSeverity.DANGER -> DetectorStatus.danger()
        VirtualizationSignalSeverity.WARNING -> DetectorStatus.warning()
        VirtualizationSignalSeverity.INFO -> DetectorStatus.info(InfoKind.SUPPORT)
        VirtualizationSignalSeverity.SAFE -> DetectorStatus.allClear()
    }

    private fun text(key: VirtualizationCopyKey, vararg args: com.eltavine.duckdetector.core.copy.TextArg) =
        virtualizationText(key, *args)

    private fun plural(key: VirtualizationCopyKey, amount: Int, vararg args: com.eltavine.duckdetector.core.copy.TextArg) =
        virtualizationPlural(key, amount, *args)

    private fun count(value: Int) = virtualizationCount(value)

    private val rows = VirtualizationCardRowsCopyMapper

    private val ENVIRONMENT_PLACEHOLDERS = listOf(
        UiText.Literal("ro.kernel.qemu"),
        text(VirtualizationCopyKey.PLACEHOLDER_BUILD_CLUSTER),
        text(VirtualizationCopyKey.PLACEHOLDER_QEMU_GUEST_PROPERTIES),
    )

    private val RUNTIME_PLACEHOLDERS = listOf(
        text(VirtualizationCopyKey.PLACEHOLDER_QEMU_SERVICE),
        text(VirtualizationCopyKey.PLACEHOLDER_AVF_RUNTIME),
        text(VirtualizationCopyKey.PLACEHOLDER_EMULATOR_DEVICE_NODE),
        text(VirtualizationCopyKey.PLACEHOLDER_HOST_DEX_PATH),
    )

    private val CONSISTENCY_PLACEHOLDERS = listOf(
        text(VirtualizationCopyKey.PLACEHOLDER_CLASSPATH_MISMATCH),
        text(VirtualizationCopyKey.PLACEHOLDER_CURRENT_PACKAGE_MISSING),
        text(VirtualizationCopyKey.PLACEHOLDER_CROSS_PROCESS_PATH_DRIFT),
    )

    private val HONEYPOT_PLACEHOLDERS = listOf(
        text(VirtualizationCopyKey.PLACEHOLDER_NATIVE_TIMING_TRAP),
        text(VirtualizationCopyKey.PLACEHOLDER_ASM_COUNTER_TRAP),
        text(VirtualizationCopyKey.PLACEHOLDER_SACRIFICIAL_OPENAT2),
    )

    private val HOST_PLACEHOLDERS = listOf(
        UiText.Literal("VMOS"),
        UiText.Literal("Parallel Space"),
        UiText.Literal("VirtualXposed"),
    )

    private val REFERENCES = listOf(
        VirtualizationCopyKey.REFERENCE_AVF to
            "https://source.android.com/docs/core/virtualization",
        VirtualizationCopyKey.REFERENCE_EMULATOR to
            "https://developer.android.com/studio/run/emulator",
        VirtualizationCopyKey.REFERENCE_PROPERTY_CONTEXTS to
            "https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/property_contexts",
    )
}
