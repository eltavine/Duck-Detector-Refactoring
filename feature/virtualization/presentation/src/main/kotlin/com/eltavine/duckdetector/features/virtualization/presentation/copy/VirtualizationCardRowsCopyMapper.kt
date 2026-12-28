/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationReport
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationStage
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationRowCopy

/** Maps groups, methods and scan status into resolver-ready copy without inspecting English. */
internal object VirtualizationCardRowsCopyMapper {
    fun signals(
        report: VirtualizationReport,
        groups: List<VirtualizationSignalGroup>,
        placeholders: List<UiText>,
    ): List<VirtualizationRowCopy> = when (report.stage) {
        VirtualizationStage.LOADING -> placeholders(
            placeholders,
            VirtualizationCopyKey.VALUE_PENDING,
            DetectorStatus.info(InfoKind.SUPPORT),
        )
        VirtualizationStage.FAILED -> placeholders(
            placeholders,
            VirtualizationCopyKey.VALUE_ERROR,
            DetectorStatus.info(InfoKind.ERROR),
        )
        VirtualizationStage.READY -> {
            val rows = report.signals.filter { it.group in groups }
            if (rows.isEmpty()) {
                listOf(
                    row(
                        virtualizationText(VirtualizationCopyKey.ROW_STATUS),
                        virtualizationText(VirtualizationCopyKey.ROW_CLEAN),
                        DetectorStatus.allClear(),
                        detail = virtualizationText(VirtualizationCopyKey.ROW_EMPTY_DETAIL),
                    ),
                )
            } else {
                rows.map(::signalRow)
            }
        }
    }

    fun methods(report: VirtualizationReport): List<VirtualizationRowCopy> = when (report.stage) {
        VirtualizationStage.LOADING -> placeholders(
            METHOD_LABEL_KEYS.map(::virtualizationText),
            VirtualizationCopyKey.VALUE_PENDING,
            DetectorStatus.info(InfoKind.SUPPORT),
        )
        VirtualizationStage.FAILED -> placeholders(
            METHOD_LABEL_KEYS.map(::virtualizationText),
            VirtualizationCopyKey.VALUE_FAILED,
            DetectorStatus.info(InfoKind.ERROR),
        )
        VirtualizationStage.READY -> report.methods.map(::methodRow)
    }

    fun scan(report: VirtualizationReport): List<VirtualizationRowCopy> = when (report.stage) {
        VirtualizationStage.LOADING -> placeholders(
            SCAN_LABEL_KEYS.map(::virtualizationText),
            VirtualizationCopyKey.VALUE_PENDING,
            DetectorStatus.info(InfoKind.SUPPORT),
        )
        VirtualizationStage.FAILED -> placeholders(
            SCAN_LABEL_KEYS.map(::virtualizationText),
            VirtualizationCopyKey.VALUE_ERROR,
            DetectorStatus.info(InfoKind.ERROR),
        )
        VirtualizationStage.READY -> scanRows(report)
    }

    private fun scanRows(report: VirtualizationReport): List<VirtualizationRowCopy> {
        val support = DetectorStatus.info(InfoKind.SUPPORT)
        fun availability(key: VirtualizationCopyKey, available: Boolean) = row(
            virtualizationText(key),
            virtualizationText(
                if (available) VirtualizationCopyKey.VALUE_READY else VirtualizationCopyKey.VALUE_UNAVAILABLE,
            ),
            if (available) DetectorStatus.allClear() else support,
        )
        fun count(key: VirtualizationCopyKey, value: Int, supportOnly: Boolean = true) = row(
            virtualizationText(key),
            virtualizationCountText(value),
            if (supportOnly) support else severityStatus(value),
        )
        return listOf(
            availability(VirtualizationCopyKey.SCAN_STARTUP_PRELOAD, report.startupPreloadAvailable),
            row(
                virtualizationText(VirtualizationCopyKey.SCAN_PRELOAD_CONTEXT),
                virtualizationText(
                    if (report.startupPreloadContextValid) {
                        VirtualizationCopyKey.VALUE_YES
                    } else {
                        VirtualizationCopyKey.VALUE_NO
                    },
                ),
                if (report.startupPreloadContextValid) DetectorStatus.allClear() else support,
            ),
            availability(VirtualizationCopyKey.SCAN_CROSS_PROCESS_HELPER, report.crossProcessAvailable),
            availability(VirtualizationCopyKey.SCAN_ISOLATED_HELPER, report.isolatedProcessAvailable),
            row(
                virtualizationText(VirtualizationCopyKey.SCAN_PACKAGE_VISIBILITY),
                virtualizationText(
                    when (report.packageVisibility) {
                        InstalledPackageVisibility.FULL -> VirtualizationCopyKey.VALUE_FULL
                        InstalledPackageVisibility.RESTRICTED -> VirtualizationCopyKey.VALUE_SCOPED
                        InstalledPackageVisibility.UNKNOWN -> VirtualizationCopyKey.VALUE_UNKNOWN
                    },
                ),
                if (report.packageVisibility == InstalledPackageVisibility.FULL) {
                    DetectorStatus.allClear()
                } else {
                    support
                },
            ),
            count(VirtualizationCopyKey.SCAN_MAPS_SCANNED, report.mapLineCount),
            count(VirtualizationCopyKey.SCAN_FD_ENTRIES, report.fdCount),
            count(VirtualizationCopyKey.SCAN_MOUNTINFO_LINES, report.mountInfoCount),
            availability(VirtualizationCopyKey.SCAN_EGL_RENDERER, report.eglAvailable),
            count(VirtualizationCopyKey.SCAN_DEX_PATHS, report.dexPathEntryCount),
            count(VirtualizationCopyKey.SCAN_DEX_PATH_HITS, report.dexPathHitCount, supportOnly = false),
            count(VirtualizationCopyKey.SCAN_UID_IDENTITY_HITS, report.uidIdentityHitCount, supportOnly = false),
            availability(VirtualizationCopyKey.SCAN_MOUNT_NAMESPACE, report.mountNamespaceAvailable),
            count(VirtualizationCopyKey.SCAN_MOUNT_ANCHOR_DRIFT, report.mountAnchorDriftCount, supportOnly = false),
            count(VirtualizationCopyKey.SCAN_ENVIRONMENT_HITS, report.environmentHitCount, supportOnly = false),
            count(VirtualizationCopyKey.SCAN_TRANSLATION_HITS, report.translationHitCount, supportOnly = false),
            count(VirtualizationCopyKey.SCAN_RUNTIME_HITS, report.runtimeArtifactHitCount, supportOnly = false),
            count(VirtualizationCopyKey.SCAN_CONSISTENCY_HITS, report.consistencyHitCount, supportOnly = false),
            count(
                VirtualizationCopyKey.SCAN_ISOLATED_CONSISTENCY,
                report.isolatedConsistencyHitCount,
                supportOnly = false,
            ),
            count(VirtualizationCopyKey.SCAN_HONEYPOT_HITS, report.honeypotHitCount, supportOnly = false),
            row(
                virtualizationText(VirtualizationCopyKey.SCAN_SYSCALL_PACK),
                virtualizationText(
                    if (report.syscallPackSupported) {
                        VirtualizationCopyKey.VALUE_READY
                    } else {
                        VirtualizationCopyKey.VALUE_UNSUPPORTED
                    },
                ),
                if (report.syscallPackSupported) DetectorStatus.allClear() else support,
            ),
            count(VirtualizationCopyKey.SCAN_SYSCALL_PACK_HITS, report.syscallPackHitCount, supportOnly = false),
        )
    }

    private fun placeholders(
        labels: List<UiText>,
        value: VirtualizationCopyKey,
        status: DetectorStatus,
    ): List<VirtualizationRowCopy> = labels.map { label ->
        row(label, virtualizationText(value), status)
    }

    private fun methodRow(method: VirtualizationMethodResult): VirtualizationRowCopy = row(
        label = VirtualizationCopyMapper.resolve(method.labelCopy, method.label),
        value = VirtualizationCopyMapper.resolve(method.summaryCopy, method.summary),
        status = method.toStatus(),
        detail = VirtualizationCopyMapper.resolveOptional(method.detailCopy, method.detail),
        detailMonospace = true,
    )

    private fun signalRow(signal: VirtualizationSignal): VirtualizationRowCopy = row(
        label = VirtualizationCopyMapper.resolve(signal.labelCopy, signal.label),
        value = VirtualizationCopyMapper.resolve(signal.valueCopy, signal.value),
        status = signal.toStatus(),
        detail = VirtualizationCopyMapper.resolveOptional(signal.detailCopy, signal.detail),
        detailMonospace = signal.detailMonospace,
    )

    private fun row(
        label: UiText,
        value: UiText,
        status: DetectorStatus,
        detail: UiText? = null,
        detailMonospace: Boolean = false,
    ) = VirtualizationRowCopy(label, value, status, detail, detailMonospace)

    private fun severityStatus(count: Int): DetectorStatus =
        if (count > 0) DetectorStatus.warning() else DetectorStatus.allClear()

    private fun VirtualizationSignal.toStatus(): DetectorStatus = when (severity) {
        VirtualizationSignalSeverity.DANGER -> DetectorStatus.danger()
        VirtualizationSignalSeverity.WARNING -> DetectorStatus.warning()
        VirtualizationSignalSeverity.INFO -> DetectorStatus.info(InfoKind.SUPPORT)
        VirtualizationSignalSeverity.SAFE -> DetectorStatus.allClear()
    }

    private fun VirtualizationMethodResult.toStatus(): DetectorStatus = when (outcome) {
        VirtualizationMethodOutcome.DANGER -> DetectorStatus.danger()
        VirtualizationMethodOutcome.WARNING -> DetectorStatus.warning()
        VirtualizationMethodOutcome.INFO -> DetectorStatus.info(InfoKind.SUPPORT)
        VirtualizationMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
        VirtualizationMethodOutcome.CLEAN -> DetectorStatus.allClear()
    }

    private val METHOD_LABEL_KEYS = listOf(
        VirtualizationCopyKey.METHOD_PROPERTIES_BUILD,
        VirtualizationCopyKey.METHOD_DEX_CLASSPATH,
        VirtualizationCopyKey.METHOD_UID_IDENTITY,
        VirtualizationCopyKey.METHOD_RUNTIME_ARTIFACTS,
        VirtualizationCopyKey.METHOD_GRAPHICS_RENDERER,
        VirtualizationCopyKey.METHOD_NATIVE_BRIDGE,
        VirtualizationCopyKey.METHOD_STARTUP_PRELOAD,
        VirtualizationCopyKey.METHOD_CROSS_PROCESS,
        VirtualizationCopyKey.METHOD_ISOLATED_PROCESS,
        VirtualizationCopyKey.METHOD_HOST_APPS,
        VirtualizationCopyKey.METHOD_NATIVE_HONEYPOTS,
        VirtualizationCopyKey.METHOD_ASM_HONEYPOTS,
        VirtualizationCopyKey.METHOD_SYSCALL_PACK,
    )

    private val SCAN_LABEL_KEYS = listOf(
        VirtualizationCopyKey.SCAN_STARTUP_PRELOAD,
        VirtualizationCopyKey.SCAN_PRELOAD_CONTEXT,
        VirtualizationCopyKey.SCAN_CROSS_PROCESS_HELPER,
        VirtualizationCopyKey.SCAN_ISOLATED_HELPER,
        VirtualizationCopyKey.SCAN_PACKAGE_VISIBILITY,
        VirtualizationCopyKey.SCAN_MAPS_SCANNED,
        VirtualizationCopyKey.SCAN_FD_ENTRIES,
        VirtualizationCopyKey.SCAN_MOUNTINFO_LINES,
        VirtualizationCopyKey.SCAN_EGL_RENDERER,
        VirtualizationCopyKey.SCAN_DEX_PATHS,
        VirtualizationCopyKey.SCAN_DEX_PATH_HITS,
        VirtualizationCopyKey.SCAN_UID_IDENTITY_HITS,
        VirtualizationCopyKey.SCAN_MOUNT_NAMESPACE,
        VirtualizationCopyKey.SCAN_MOUNT_ANCHOR_DRIFT,
        VirtualizationCopyKey.SCAN_ENVIRONMENT_HITS,
        VirtualizationCopyKey.SCAN_TRANSLATION_HITS,
        VirtualizationCopyKey.SCAN_RUNTIME_HITS,
        VirtualizationCopyKey.SCAN_CONSISTENCY_HITS,
        VirtualizationCopyKey.SCAN_ISOLATED_CONSISTENCY,
        VirtualizationCopyKey.SCAN_HONEYPOT_HITS,
        VirtualizationCopyKey.SCAN_SYSCALL_PACK,
        VirtualizationCopyKey.SCAN_SYSCALL_PACK_HITS,
    )
}
